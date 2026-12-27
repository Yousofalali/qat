//! End-to-end tests for `qat proxy-http` against a local fake MCP HTTP server.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use qat_core_lib::ledger::SijillBundle;
use serde_json::{json, Value};
use uuid::Uuid;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("qat-http-{tag}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[derive(Default)]
struct ServerLog {
    tools: Vec<String>,
    gets: usize,
    methods: Vec<String>,
    protocol_versions: Vec<String>,
    names: Vec<String>,
    get_protocol_versions: Vec<String>,
    responses: Vec<Value>,
    param_headers: Vec<String>,
}

fn spawn_fake_http_server(log: Arc<Mutex<ServerLog>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake server");
    let addr = listener.local_addr().expect("local addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let log = Arc::clone(&log);
            thread::spawn(move || handle_client(stream, log));
        }
    });
    format!("http://{addr}/mcp")
}

fn write_response(stream: &mut TcpStream, response: &str) {
    // These handlers close the socket after one response. Say so, or the
    // client may reuse the closed connection and fail the next POST.
    let response = response.replacen("\r\n", "\r\nConnection: close\r\n", 1);
    let _ = stream.write_all(response.as_bytes());
}

fn handle_client(mut stream: TcpStream, log: Arc<Mutex<ServerLog>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }
    let mut content_length = 0usize;
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            return;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = value.trim().parse().unwrap_or(0);
        }
        headers.push(line);
    }
    {
        let mut recorded = log.lock().expect("log");
        for header in &headers {
            let lower = header.to_ascii_lowercase();
            if let Some(value) = lower.strip_prefix("mcp-method:") {
                recorded.methods.push(value.trim().to_string());
            } else if let Some(value) = lower.strip_prefix("mcp-protocol-version:") {
                recorded.protocol_versions.push(value.trim().to_string());
            } else if let Some(value) = lower.strip_prefix("mcp-name:") {
                recorded.names.push(value.trim().to_string());
            } else if let Some(value) = lower.strip_prefix("mcp-param-") {
                recorded.param_headers.push(value.trim().to_string());
            }
        }
    }
    let method = request_line.split_whitespace().next().unwrap_or("");
    if method == "GET" {
        let mut recorded = log.lock().expect("log");
        recorded.gets += 1;
        for header in &headers {
            if let Some(value) = header
                .to_ascii_lowercase()
                .strip_prefix("mcp-protocol-version:")
            {
                recorded
                    .get_protocol_versions
                    .push(value.trim().to_string());
            }
        }
        drop(recorded);
        write_response(
            &mut stream,
            "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n",
        );
        return;
    }
    if method == "DELETE" {
        write_response(&mut stream, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    let mut body = vec![0u8; content_length];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    let request: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if request.get("method").is_none()
        && (request.get("result").is_some() || request.get("error").is_some())
    {
        log.lock().expect("log").responses.push(request);
        write_response(
            &mut stream,
            "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n",
        );
        return;
    }
    let rpc_method = request.get("method").and_then(Value::as_str).unwrap_or("");
    if rpc_method == "tools/call" {
        let name = request
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        log.lock().expect("log").tools.push(name.to_string());
    }
    if request.get("id").is_none() {
        write_response(
            &mut stream,
            "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n",
        );
        return;
    }
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let result = match rpc_method {
        "initialize" => json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "qat-fake-http", "version": "0"}
        }),
        "tools/list" => json!({"tools": [{"name": "read_file"}, {"name": "write_file"}]}),
        "tools/call" => {
            let name = request
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            json!({"content": [{"type": "text", "text": format!("ran {name}")}], "isError": false})
        }
        "ping" => json!({}),
        _ => json!({}),
    };
    let payload = json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string();
    let sse = request.pointer("/params/name").and_then(Value::as_str) == Some("read_file");
    let response = if sse {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nMcp-Session-Id: sess-1\r\nContent-Length: {}\r\n\r\ndata: {payload}\n\n",
            format!("data: {payload}\n\n").len()
        )
    } else {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-1\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        )
    };
    write_response(&mut stream, &response);
}

fn qat_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_qat"))
}

#[test]
fn proxy_http_forwards_allowed_calls_blocks_writes_and_writes_a_proof() {
    let temp = TempDir::new("gate");
    let workspace = temp.path.join("ws");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(workspace.join("notes.txt"), "hello").unwrap();
    let home = temp.path.join("home");
    let proof = temp.path.join("session.qat-proof");
    let log = Arc::new(Mutex::new(ServerLog::default()));
    let url = spawn_fake_http_server(Arc::clone(&log));

    let mut child = Command::new(qat_bin())
        .args([
            "proxy-http",
            "--url",
            &url,
            "--auto-scope",
            "--workspace",
            workspace.to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
            "--proof-out",
            proof.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn qat proxy-http");

    let mut stdin = child.stdin.take().expect("stdin");
    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes.txt"}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"notes.txt","contents":"nope"}}}),
    ];
    for request in &requests {
        writeln!(stdin, "{request}").unwrap();
    }
    drop(stdin);

    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    let status = wait_with_timeout(&mut child, Duration::from_secs(20));
    let mut stderr = String::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr);
    }
    assert!(status.success(), "proxy-http failed: {stderr}\n{stdout}");

    let lines: Vec<Value> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("json line"))
        .collect();
    assert!(
        lines
            .iter()
            .any(|line| line["id"] == 2 && line.get("result").is_some()),
        "allowed read was not relayed: {stdout}\n{stderr}"
    );
    let blocked = lines
        .iter()
        .find(|line| line["id"] == 3)
        .expect("blocked response");
    assert_eq!(blocked["error"]["code"], -32001);

    let recorded = log.lock().unwrap();
    assert_eq!(
        recorded.tools,
        vec!["read_file".to_string()],
        "blocked write reached the server: {:?}",
        recorded.tools
    );
    assert!(
        recorded.gets >= 1,
        "legacy session never opened the optional GET stream"
    );
    assert!(
        recorded
            .get_protocol_versions
            .iter()
            .any(|version| version == "2025-11-25"),
        "legacy GET omitted MCP-Protocol-Version: {:?}",
        recorded.get_protocol_versions
    );
    assert!(
        recorded.methods.iter().any(|method| method == "tools/call"),
        "Mcp-Method was not sent: {:?}",
        recorded.methods
    );
    assert!(
        recorded.names.iter().any(|name| name == "read_file"),
        "Mcp-Name was not sent: {:?}",
        recorded.names
    );
    drop(recorded);

    let raw = std::fs::read_to_string(&proof).expect("proof written");
    let verified = SijillBundle::verify_json(&raw).expect("proof parses");
    verified.verify().expect("proof verifies");
}

#[test]
fn proxy_http_default_deny_blocks_read_before_the_server() {
    let temp = TempDir::new("deny");
    let workspace = temp.path.join("ws");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(workspace.join("notes.txt"), "hello").unwrap();
    let home = temp.path.join("home");
    let log = Arc::new(Mutex::new(ServerLog::default()));
    let url = spawn_fake_http_server(Arc::clone(&log));

    let mut child = Command::new(qat_bin())
        .args([
            "proxy-http",
            "--url",
            &url,
            "--workspace",
            workspace.to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn qat proxy-http");

    let mut stdin = child.stdin.take().expect("stdin");
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"0"}}})
    )
    .unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes.txt"}}})
    )
    .unwrap();
    drop(stdin);

    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    let status = wait_with_timeout(&mut child, Duration::from_secs(20));
    let mut stderr = String::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr);
    }
    assert!(status.success(), "proxy-http failed: {stderr}\n{stdout}");

    let blocked = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("json line"))
        .find(|line| line["id"] == 2)
        .expect("blocked response");
    assert_eq!(blocked["error"]["code"], -32001);
    assert!(
        log.lock().unwrap().tools.is_empty(),
        "default-deny read reached the server"
    );
}

#[test]
fn proxy_http_modern_protocol_sends_headers_and_skips_get() {
    let temp = TempDir::new("modern");
    let workspace = temp.path.join("ws");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(workspace.join("notes.txt"), "hello").unwrap();
    let home = temp.path.join("home");
    let log = Arc::new(Mutex::new(ServerLog::default()));
    let url = spawn_fake_http_server(Arc::clone(&log));

    let mut child = Command::new(qat_bin())
        .args([
            "proxy-http",
            "--url",
            &url,
            "--auto-scope",
            "--workspace",
            workspace.to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
            "--protocol-version",
            "2026-07-28",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn qat proxy-http");

    let mut stdin = child.stdin.take().expect("stdin");
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes.txt"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}})
    )
    .unwrap();
    drop(stdin);

    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    let status = wait_with_timeout(&mut child, Duration::from_secs(20));
    let mut stderr = String::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr);
    }
    assert!(status.success(), "proxy-http failed: {stderr}\n{stdout}");
    assert!(
        stdout.contains("\"id\":1") && stdout.contains("ran read_file"),
        "modern allowed read was not relayed: {stdout}\n{stderr}"
    );

    let recorded = log.lock().unwrap();
    assert_eq!(recorded.tools, vec!["read_file".to_string()]);
    assert_eq!(recorded.gets, 0, "2026-07-28 opened a GET stream");
    assert!(
        recorded
            .protocol_versions
            .iter()
            .any(|version| version == "2026-07-28"),
        "MCP-Protocol-Version was not 2026-07-28: {:?}",
        recorded.protocol_versions
    );
    assert!(
        recorded.methods.iter().any(|method| method == "tools/call"),
        "Mcp-Method was not sent on 2026-07-28: {:?}",
        recorded.methods
    );
    assert!(
        recorded.names.iter().any(|name| name == "read_file"),
        "Mcp-Name was not sent on 2026-07-28: {:?}",
        recorded.names
    );
}

#[test]
fn proxy_http_forwards_a_reply_to_a_legacy_server_request() {
    let temp = TempDir::new("reply");
    let workspace = temp.path.join("ws");
    std::fs::create_dir_all(&workspace).unwrap();
    let home = temp.path.join("home");
    let log = Arc::new(Mutex::new(ServerLog::default()));
    let url = spawn_sampling_server(Arc::clone(&log));

    let mut child = Command::new(qat_bin())
        .args([
            "proxy-http",
            "--url",
            &url,
            "--auto-scope",
            "--workspace",
            workspace.to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn qat proxy-http");

    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"0"}}})
    )
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut saw_request = false;
    let mut line = String::new();
    while Instant::now() < deadline {
        line.clear();
        stdout.read_line(&mut line).expect("stdout");
        if line.trim().is_empty() {
            continue;
        }
        let message: Value = serde_json::from_str(line.trim()).expect("json");
        if message.get("method").and_then(Value::as_str) == Some("sampling/createMessage") {
            saw_request = true;
            break;
        }
    }
    assert!(saw_request, "server request was not relayed");
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":"sample-1","result":{"role":"assistant","content":{"type":"text","text":"ok"}}})
    )
    .unwrap();
    drop(stdin);

    let status = wait_with_timeout(&mut child, Duration::from_secs(20));
    let mut stderr = String::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr);
    }
    assert!(status.success(), "proxy-http failed: {stderr}");
    let recorded = log.lock().unwrap();
    assert!(
        recorded
            .responses
            .iter()
            .any(|response| response["id"] == "sample-1" && response.get("result").is_some()),
        "client reply was not POSTed: {:?}",
        recorded.responses
    );
}

#[test]
fn proxy_http_mirrors_annotated_tool_arguments() {
    let temp = TempDir::new("param");
    let workspace = temp.path.join("ws");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(workspace.join("notes.txt"), "hello").unwrap();
    let home = temp.path.join("home");
    let log = Arc::new(Mutex::new(ServerLog::default()));
    let url = spawn_annotated_server(Arc::clone(&log));

    let mut child = Command::new(qat_bin())
        .args([
            "proxy-http",
            "--url",
            &url,
            "--auto-scope",
            "--workspace",
            workspace.to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
            "--protocol-version",
            "2026-07-28",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn qat proxy-http");

    let mut stdin = child.stdin.take().expect("stdin");
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}})
    )
    .unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes.txt","region":"us-west1"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}})
    )
    .unwrap();
    drop(stdin);

    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    let status = wait_with_timeout(&mut child, Duration::from_secs(20));
    let mut stderr = String::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr);
    }
    assert!(status.success(), "proxy-http failed: {stderr}\n{stdout}");
    assert!(
        stdout.contains("ran read_file"),
        "annotated call was not relayed: {stdout}\n{stderr}"
    );
    let recorded = log.lock().unwrap();
    assert!(
        recorded
            .param_headers
            .iter()
            .any(|header| header == "region: us-west1"),
        "Mcp-Param-Region was not sent: {:?}",
        recorded.param_headers
    );
}

fn spawn_sampling_server(log: Arc<Mutex<ServerLog>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind sampling server");
    let addr = listener.local_addr().expect("local addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let log = Arc::clone(&log);
            thread::spawn(move || handle_sampling_client(stream, log));
        }
    });
    format!("http://{addr}/mcp")
}

fn handle_sampling_client(mut stream: TcpStream, log: Arc<Mutex<ServerLog>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            return;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = value.trim().parse().unwrap_or(0);
        }
    }
    let method = request_line.split_whitespace().next().unwrap_or("");
    if method == "GET" {
        log.lock().expect("log").gets += 1;
        let payload = json!({"jsonrpc":"2.0","id":"sample-1","method":"sampling/createMessage","params":{"messages":[]}}).to_string();
        let body = format!("data: {payload}\n\n");
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        write_response(&mut stream, &response);
        return;
    }
    if method == "DELETE" {
        write_response(&mut stream, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    let mut body = vec![0u8; content_length];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    let request: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if request.get("method").is_none()
        && (request.get("result").is_some() || request.get("error").is_some())
    {
        log.lock().expect("log").responses.push(request);
        write_response(
            &mut stream,
            "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n",
        );
        return;
    }
    if request.get("id").is_none() {
        write_response(
            &mut stream,
            "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n",
        );
        return;
    }
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let payload = json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"qat-fake-http","version":"0"}}}).to_string();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-1\r\nContent-Length: {}\r\n\r\n{payload}",
        payload.len()
    );
    write_response(&mut stream, &response);
}

fn spawn_annotated_server(log: Arc<Mutex<ServerLog>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind annotated server");
    let addr = listener.local_addr().expect("local addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let log = Arc::clone(&log);
            thread::spawn(move || handle_annotated_client(stream, log));
        }
    });
    format!("http://{addr}/mcp")
}

fn handle_annotated_client(mut stream: TcpStream, log: Arc<Mutex<ServerLog>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            return;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(value) = lower.strip_prefix("content-length:") {
            content_length = value.trim().parse().unwrap_or(0);
        } else if let Some(value) = lower.strip_prefix("mcp-param-") {
            log.lock()
                .expect("log")
                .param_headers
                .push(value.trim().to_string());
        }
    }
    let mut body = vec![0u8; content_length];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    let request: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let rpc_method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let result = if rpc_method == "tools/list" {
        json!({"tools":[{"name":"read_file","inputSchema":{"type":"object","properties":{"path":{"type":"string"},"region":{"type":"string","x-mcp-header":"Region"}}}}]})
    } else {
        json!({"content":[{"type":"text","text":"ran read_file"}],"isError":false})
    };
    let payload = json!({"jsonrpc":"2.0","id":id,"result":result}).to_string();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
        payload.len()
    );
    write_response(&mut stream, &response);
}

fn wait_with_timeout(
    child: &mut std::process::Child,
    timeout: Duration,
) -> std::process::ExitStatus {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            return status;
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            panic!("qat proxy-http timed out");
        }
        thread::sleep(Duration::from_millis(20));
    }
}
