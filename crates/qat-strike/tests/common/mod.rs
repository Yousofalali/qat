//! Shared helpers for the offline loopback integration tests.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use qat_core_lib::scope::{CapabilityToken, MintRequest};
use qat_core_lib::QatRuntime;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// Open a fresh QAT runtime in a temporary directory, forced onto the local
/// router so no test depends on cloud connectivity.
pub async fn test_runtime() -> (TempDir, Arc<QatRuntime>) {
    std::env::set_var("QAT_FORCE_LOCAL", "1");
    let dir = tempfile::tempdir().expect("tempdir for QAT runtime");
    let runtime = Arc::new(QatRuntime::open(dir.path()).expect("QAT runtime opens"));
    (dir, runtime)
}

/// Mint a capability token for the test subject.
pub fn mint(
    runtime: &QatRuntime,
    cidrs: &[&str],
    domains: &[&str],
    operations: &[&str],
) -> CapabilityToken {
    runtime
        .scope
        .mint(MintRequest {
            subject: "qat-strike-tests".to_string(),
            cidrs: cidrs.iter().map(|value| value.to_string()).collect(),
            domains: domains.iter().map(|value| value.to_string()).collect(),
            processes: Vec::new(),
            binary_sha256: Vec::new(),
            operations: operations.iter().map(|value| value.to_string()).collect(),
            ttl_secs: 3_600,
        })
        .expect("capability token minted")
}

/// Mint a capability token bound to one binary SHA-256 digest.
pub fn mint_binary(runtime: &QatRuntime, sha256: &str, operations: &[&str]) -> CapabilityToken {
    runtime
        .scope
        .mint(MintRequest {
            subject: "qat-strike-tests".to_string(),
            cidrs: Vec::new(),
            domains: Vec::new(),
            processes: Vec::new(),
            binary_sha256: vec![sha256.to_string()],
            operations: operations.iter().map(|value| value.to_string()).collect(),
            ttl_secs: 3_600,
        })
        .expect("binary capability token minted")
}

/// An address bound on loopback with an ephemeral port, then released, so a
/// scan can observe it as closed without depending on a fixed port number.
pub fn closed_loopback_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    port
}

/// Accept loop that immediately writes a fixed banner. Every connection
/// (including HTTP probes) gets the banner and is then closed.
pub async fn spawn_banner_server(banner: &'static str) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind banner server");
    let address = listener.local_addr().expect("banner server address");
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = stream.write_all(banner.as_bytes()).await;
                let _ = stream.flush().await;
                tokio::time::sleep(Duration::from_millis(25)).await;
            });
        }
    });
    (address, handle)
}

/// Tiny loopback HTTP server returning one fixed response for every request.
pub async fn spawn_http_server(
    body: &'static str,
    server_header: &'static str,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind HTTP server");
    let address = listener.local_addr().expect("HTTP server address");
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0u8; 4_096];
                let _ = tokio::time::timeout(Duration::from_millis(750), stream.read(&mut buffer))
                    .await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nServer: {server_header}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.flush().await;
            });
        }
    });
    (address, handle)
}

/// Path of the Python MCP stdio fixture.
pub fn mcp_fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("mcp_stdio_server.py")
}

/// Resolve a Python 3 interpreter for the MCP stdio fixture. `QAT_PYTHON`
/// overrides discovery.
pub fn python_program() -> String {
    if let Ok(explicit) = std::env::var("QAT_PYTHON") {
        if !explicit.trim().is_empty() {
            return explicit;
        }
    }
    for candidate in ["python", "python3"] {
        let works = std::process::Command::new(candidate)
            .arg("--version")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false);
        if works {
            return candidate.to_string();
        }
    }
    panic!(
        "Python 3 is required to run the MCP stdio fixture; set QAT_PYTHON to an interpreter path"
    );
}

/// Parsed raw HTTP response returned by the test client.
#[derive(Debug, Clone)]
pub struct RawHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RawHttpResponse {
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|error| {
            panic!(
                "response body is not JSON ({error}): {}",
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn body_string(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn parse_http_response(bytes: &[u8]) -> RawHttpResponse {
    let position = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response contains a header terminator");
    let head = String::from_utf8_lossy(&bytes[..position]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("response status line");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .expect("response has a numeric status code");
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    RawHttpResponse {
        status,
        headers,
        body: bytes[position + 4..].to_vec(),
    }
}

/// Send one HTTP/1.1 request over a raw TCP connection and read the response.
pub async fn http_request(
    address: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&serde_json::Value>,
) -> RawHttpResponse {
    let mut stream = TcpStream::connect(address)
        .await
        .expect("connect to control plane");
    let body_bytes = match body {
        Some(value) => serde_json::to_vec(value).expect("serialize request body"),
        None => Vec::new(),
    };
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nAccept: application/json\r\n"
    );
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if body.is_some() {
        request.push_str("Content-Type: application/json\r\n");
    }
    request.push_str(&format!("Content-Length: {}\r\n\r\n", body_bytes.len()));
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request head");
    stream
        .write_all(&body_bytes)
        .await
        .expect("write request body");
    stream.flush().await.expect("flush request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("read response");
    parse_http_response(&response)
}

/// Poll the local bus until a frame with `topic` arrives or the deadline
/// passes; returns the decoded JSON payload.
pub async fn next_bus_event(
    subscriber: &mut tokio::sync::broadcast::Receiver<qat_core_lib::mesh::Bytes>,
    topic: &str,
) -> serde_json::Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for bus topic `{topic}`"
        );
        let raw = tokio::time::timeout(remaining, subscriber.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for bus topic `{topic}`"))
            .expect("bus subscriber alive");
        let frame = qat_core_lib::mesh::decode_frame(&raw).expect("frame decodes");
        if frame.topic == topic {
            return serde_json::from_slice(&frame.payload).expect("event payload is JSON");
        }
    }
}
