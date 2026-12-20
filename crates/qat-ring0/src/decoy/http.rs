//! Minimal, strict HTTP/1.x server-side codec for the decoy mesh.
//!
//! Only what a decoy listener needs is parsed: a request line, header map,
//! `Content-Length` body (no chunked transfer encoding) and the path/query
//! split. Paths are percent-decoded and dot segments removed before lure
//! lookup so `/%61dmin/../env` resolves to `/env`. Responses are built with an
//! explicit `Content-Length` and `Connection: close`.
//!
//! This is intentionally not a general-purpose HTTP stack: it is bounded
//! (header/body limits, per-read timeout at the caller), refuses ambiguous
//! framing (`Transfer-Encoding`, duplicated/conflicting `Content-Length`) and
//! never panics on hostile bytes.

use std::collections::BTreeMap;

use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

/// Errors from HTTP request parsing / reading.
#[derive(Debug, Error)]
pub enum HttpError {
    /// Socket read/write failure.
    #[error("http i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// Connection closed before a complete header block arrived.
    #[error("connection closed before a complete http request was received")]
    ConnectionClosed,
    /// The header block exceeded the configured limit.
    #[error("http request header exceeds {0} bytes")]
    HeadersTooLarge(usize),
    /// The declared or received body exceeded the configured limit.
    #[error("http request body exceeds {0} bytes")]
    BodyTooLarge(usize),
    /// Request line was not `METHOD SP TARGET SP HTTP/x.y`.
    #[error("malformed http request line")]
    BadRequestLine,
    /// Version was not HTTP/1.0 or HTTP/1.1.
    #[error("unsupported http version: {0}")]
    UnsupportedVersion(String),
    /// A header line was malformed or contained non-printable bytes.
    #[error("malformed http header")]
    BadHeader,
    /// `Content-Length` was not a valid single decimal size.
    #[error("invalid http content-length")]
    BadContentLength,
    /// `Transfer-Encoding` other than identity was requested.
    #[error("unsupported http transfer-encoding")]
    UnsupportedTransferEncoding,
    /// Request target was not origin-form / absolute-form.
    #[error("invalid http request target")]
    BadTarget,
    /// Percent-encoding in the path was malformed.
    #[error("invalid percent-encoding in http request path")]
    BadPercentEncoding,
}

/// A parsed HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// HTTP method as sent (compared case-insensitively by the mesh).
    pub method: String,
    /// Raw request target (path + optional query, or absolute-form URL).
    pub target: String,
    /// Normalised, percent-decoded path (no query string).
    pub path: String,
    /// Raw query string without the leading `?`, when present.
    pub query: Option<String>,
    /// HTTP version (`HTTP/1.0` or `HTTP/1.1`).
    pub version: String,
    /// Lowercased header map; duplicate names are joined with `", "`.
    pub headers: BTreeMap<String, String>,
    /// Request body (at most the configured limit).
    pub body: Vec<u8>,
}

/// Parsed request line + headers (before body assembly).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestHead {
    /// HTTP method.
    pub method: String,
    /// Raw request target.
    pub target: String,
    /// HTTP version.
    pub version: String,
    /// Lowercased headers.
    pub headers: BTreeMap<String, String>,
    /// Declared body length (0 when absent).
    pub content_length: usize,
}

fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Index of the first `\r\n\r\n` (the end of the header block).
pub fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Parse a request line and headers from the header block (without the
/// terminating `\r\n\r\n`).
pub fn parse_request_head(head_bytes: &[u8]) -> Result<HttpRequestHead, HttpError> {
    let text = std::str::from_utf8(head_bytes).map_err(|_| HttpError::BadHeader)?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(HttpError::BadRequestLine)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(HttpError::BadRequestLine)?;
    let target = parts.next().ok_or(HttpError::BadRequestLine)?;
    let version = parts.next().ok_or(HttpError::BadRequestLine)?;
    if parts.next().is_some()
        || method.is_empty()
        || method.len() > 24
        || !method.bytes().all(is_token_char)
        || target.is_empty()
        || target.len() > 8192
    {
        return Err(HttpError::BadRequestLine);
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpError::UnsupportedVersion(version.to_string()));
    }

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(HttpError::BadHeader)?;
        let name = name.trim();
        if name.is_empty() || !name.bytes().all(is_token_char) {
            return Err(HttpError::BadHeader);
        }
        if !value
            .bytes()
            .all(|byte| byte == b'\t' || (0x20..=0x7E).contains(&byte))
        {
            return Err(HttpError::BadHeader);
        }
        let key = name.to_ascii_lowercase();
        let value = value.trim();
        match headers.get_mut(&key) {
            Some(existing) => {
                existing.push_str(", ");
                existing.push_str(value);
            }
            None => {
                headers.insert(key, value.to_string());
            }
        }
    }

    if let Some(transfer_encoding) = headers.get("transfer-encoding") {
        if !transfer_encoding.eq_ignore_ascii_case("identity") {
            return Err(HttpError::UnsupportedTransferEncoding);
        }
    }

    let content_length = match headers.get("content-length") {
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| HttpError::BadContentLength)?,
        None => 0,
    };

    Ok(HttpRequestHead {
        method: method.to_string(),
        target: target.to_string(),
        version: version.to_string(),
        headers,
        content_length,
    })
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode a path component (`+` is left as a literal plus, as required
/// for paths).
pub fn percent_decode_path(input: &str) -> Result<String, HttpError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let high = bytes.get(index + 1).and_then(|b| hex_value(*b));
                let low = bytes.get(index + 2).and_then(|b| hex_value(*b));
                let (Some(high), Some(low)) = (high, low) else {
                    return Err(HttpError::BadPercentEncoding);
                };
                out.push((high << 4) | low);
                index += 3;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| HttpError::BadTarget)
}

/// Normalise a request path: percent-decode, collapse duplicate slashes,
/// resolve `.`/`..` segments and reject control characters.
pub fn normalize_path(raw_path: &str) -> Result<String, HttpError> {
    let decoded = percent_decode_path(raw_path)?;
    if !decoded.starts_with('/') {
        return Err(HttpError::BadTarget);
    }
    if decoded
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, ' ' | '\t'))
    {
        return Err(HttpError::BadTarget);
    }
    let trailing_slash = decoded.len() > 1 && decoded.ends_with('/');
    let mut segments: Vec<&str> = Vec::new();
    for segment in decoded.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    let mut normalised = String::from("/");
    normalised.push_str(&segments.join("/"));
    if trailing_slash && normalised.len() > 1 {
        normalised.push('/');
    }
    Ok(normalised)
}

fn split_target(target: &str) -> Result<(&str, Option<&str>), HttpError> {
    let path_and_query = if target == "*" {
        return Ok(("*", None));
    } else if let Some(scheme_end) = target.find("://") {
        let authority_start = scheme_end + 3;
        match target[authority_start..].find(['/', '?']) {
            Some(offset) => {
                let rest = &target[authority_start + offset..];
                if rest.starts_with('?') {
                    return Err(HttpError::BadTarget);
                }
                rest
            }
            None => "/",
        }
    } else if target.starts_with('/') {
        target
    } else {
        return Err(HttpError::BadTarget);
    };
    match path_and_query.split_once('?') {
        Some((path, query)) => Ok((path, Some(query))),
        None => Ok((path_and_query, None)),
    }
}

/// Read and parse one HTTP request from `stream` with bounded header/body
/// sizes. The caller applies the overall timeout.
pub async fn read_request(
    stream: &mut TcpStream,
    max_header_bytes: usize,
    max_body_bytes: usize,
) -> Result<HttpRequest, HttpError> {
    let mut buffer: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(position) = find_header_end(&buffer) {
            break position;
        }
        if buffer.len() > max_header_bytes {
            return Err(HttpError::HeadersTooLarge(max_header_bytes));
        }
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(HttpError::ConnectionClosed);
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    if header_end > max_header_bytes {
        return Err(HttpError::HeadersTooLarge(max_header_bytes));
    }

    let head = parse_request_head(&buffer[..header_end])?;
    if head.content_length > max_body_bytes {
        return Err(HttpError::BodyTooLarge(max_body_bytes));
    }

    let body_start = header_end + 4;
    let mut body: Vec<u8> = buffer[body_start..].to_vec();
    while body.len() < head.content_length {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(HttpError::ConnectionClosed);
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(head.content_length);

    let (raw_path, query) = split_target(&head.target)?;
    let path = if raw_path == "*" {
        "*".to_string()
    } else {
        normalize_path(raw_path)?
    };
    let query = query
        .filter(|value| !value.is_empty())
        .map(|value| value.to_string());

    Ok(HttpRequest {
        method: head.method,
        target: head.target,
        path,
        query,
        version: head.version,
        headers: head.headers,
        body,
    })
}

/// Standard reason phrase for a status code.
pub fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

/// Serialise an HTTP/1.1 response with `Content-Length` and `Connection: close`.
///
/// `head_only` suppresses the body (for HEAD requests) while keeping the
/// `Content-Length` of the body that would have been sent.
pub fn build_response(
    status: u16,
    content_type: &str,
    extra_headers: &[(String, String)],
    body: &[u8],
    head_only: bool,
    server_name: &str,
) -> Vec<u8> {
    let mut out = String::with_capacity(body.len() + 256);
    out.push_str(&format!("HTTP/1.1 {status} {}\r\n", reason_phrase(status)));
    out.push_str(&format!("Server: {server_name}\r\n"));
    out.push_str(&format!("Content-Type: {content_type}\r\n"));
    out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    out.push_str("Connection: close\r\n");
    out.push_str("Cache-Control: no-store\r\n");
    for (name, value) in extra_headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    if !head_only {
        bytes.extend_from_slice(body);
    }
    bytes
}

/// Parse the status code from a raw HTTP response (`None` when malformed).
pub fn response_status(response: &[u8]) -> Option<u16> {
    let line_end = response
        .windows(2)
        .position(|window| window == b"\r\n")
        .unwrap_or(response.len().min(32));
    let line = std::str::from_utf8(response.get(..line_end)?).ok()?;
    let mut parts = line.split(' ');
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn header_end_is_found_and_absent_returns_none() {
        let data = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        assert_eq!(find_header_end(data), Some(data.len() - 4));
        assert_eq!(find_header_end(b"GET / HTTP/1.1\r\nHost: x\r\n"), None);
    }

    #[test]
    fn request_line_and_headers_parse() {
        let head = b"GET /admin/login?next=%2Fadmin HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Test: One\r\nX-Test: Two\r\nAuthorization: Bearer abc";
        let parsed = parse_request_head(head).expect("parse");
        assert_eq!(parsed.method, "GET");
        assert_eq!(parsed.target, "/admin/login?next=%2Fadmin");
        assert_eq!(parsed.version, "HTTP/1.1");
        assert_eq!(
            parsed.headers.get("host").map(String::as_str),
            Some("127.0.0.1")
        );
        assert_eq!(
            parsed.headers.get("x-test").map(String::as_str),
            Some("One, Two")
        );
        assert_eq!(parsed.content_length, 0);

        let post = b"POST /admin/login HTTP/1.0\r\nContent-Length: 12\r\nContent-Type: application/x-www-form-urlencoded";
        let parsed = parse_request_head(post).expect("parse post");
        assert_eq!(parsed.method, "POST");
        assert_eq!(parsed.content_length, 12);
    }

    #[test]
    fn malformed_requests_are_rejected() {
        assert!(matches!(
            parse_request_head(b"GET /\r\n"),
            Err(HttpError::BadRequestLine)
        ));
        assert!(matches!(
            parse_request_head(b"GET / HTTP/2.0\r\n"),
            Err(HttpError::UnsupportedVersion(_))
        ));
        assert!(matches!(
            parse_request_head(b"GET / HTTP/1.1\r\nBrokenHeader\r\n"),
            Err(HttpError::BadHeader)
        ));
        assert!(matches!(
            parse_request_head(b"GET / HTTP/1.1\r\nContent-Length: nope\r\n"),
            Err(HttpError::BadContentLength)
        ));
        assert!(matches!(
            parse_request_head(b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n"),
            Err(HttpError::UnsupportedTransferEncoding)
        ));
        assert!(matches!(
            parse_request_head(b"GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n"),
            Err(HttpError::BadContentLength)
        ));
        assert!(matches!(
            parse_request_head(&[0xFF, 0xFE]),
            Err(HttpError::BadHeader)
        ));
    }

    #[test]
    fn paths_are_decoded_and_normalised() {
        assert_eq!(normalize_path("/admin/../env").unwrap(), "/env");
        assert_eq!(normalize_path("/%61dmin/config").unwrap(), "/admin/config");
        assert_eq!(
            normalize_path("//admin//config/").unwrap(),
            "/admin/config/"
        );
        assert_eq!(normalize_path("/admin/./config").unwrap(), "/admin/config");
        assert_eq!(normalize_path("/../../etc/passwd").unwrap(), "/etc/passwd");
        assert_eq!(normalize_path("/admin%2Fconfig").unwrap(), "/admin/config");
        assert_eq!(normalize_path("/plus+kept").unwrap(), "/plus+kept");
        assert!(matches!(
            normalize_path("/bad%zz"),
            Err(HttpError::BadPercentEncoding)
        ));
        assert!(matches!(
            normalize_path("relative"),
            Err(HttpError::BadTarget)
        ));
        assert_eq!(percent_decode_path("/a%20b").unwrap(), "/a b");
    }

    #[test]
    fn target_forms_split() {
        assert_eq!(split_target("/x?y=1").unwrap(), ("/x", Some("y=1")));
        assert_eq!(split_target("/x").unwrap(), ("/x", None));
        assert_eq!(
            split_target("http://example.com/admin?q=1").unwrap(),
            ("/admin", Some("q=1"))
        );
        assert_eq!(split_target("http://example.com").unwrap(), ("/", None));
        assert_eq!(split_target("*").unwrap(), ("*", None));
        assert!(matches!(
            split_target("example.com:80"),
            Err(HttpError::BadTarget)
        ));
    }

    #[test]
    fn responses_have_content_length_and_head_has_no_body() {
        let response = build_response(
            200,
            "text/plain; charset=utf-8",
            &[("Set-Cookie".to_string(), "a=b; Path=/".to_string())],
            b"hello",
            false,
            "nginx/1.24.0",
        );
        let text = String::from_utf8(response.clone()).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Server: nginx/1.24.0\r\n"));
        assert!(text.contains("Content-Length: 5\r\n"));
        assert!(text.contains("Set-Cookie: a=b; Path=/\r\n"));
        assert!(text.ends_with("\r\n\r\nhello"));
        assert_eq!(response_status(&response), Some(200));

        let head = build_response(
            404,
            "text/html; charset=utf-8",
            &[],
            b"missing",
            true,
            "nginx/1.24.0",
        );
        let text = String::from_utf8(head.clone()).unwrap();
        assert!(text.contains("Content-Length: 7\r\n"));
        assert!(text.ends_with("\r\n\r\n"));
        assert_eq!(response_status(&head), Some(404));
    }

    #[tokio::test]
    async fn read_request_reads_headers_and_body_over_a_real_socket() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream, 4096, 1024).await
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                b"POST /admin/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 12\r\n\r\nuser=root%2F",
            )
            .await
            .unwrap();
        let request = server.await.unwrap().expect("request parsed");
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/admin/login");
        assert_eq!(request.query, None);
        assert_eq!(request.body, b"user=root%2F");
        assert_eq!(
            request.headers.get("host").map(String::as_str),
            Some("localhost")
        );
    }

    #[tokio::test]
    async fn read_request_enforces_limits() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream, 64, 4).await
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                b"GET / HTTP/1.1\r\nHost: a-very-long-host-name-that-overflows-the-limit\r\n\r\n",
            )
            .await
            .unwrap();
        assert!(matches!(
            server.await.unwrap(),
            Err(HttpError::HeadersTooLarge(_))
        ));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream, 4096, 4).await
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\n0123456789")
            .await
            .unwrap();
        assert!(matches!(
            server.await.unwrap(),
            Err(HttpError::BodyTooLarge(4))
        ));
    }
}
