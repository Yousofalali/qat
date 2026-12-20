//! Deterministic stdio MCP test double for the `qat proxy` integration tests.
//!
//! Speaks newline-delimited JSON-RPC 2.0 on stdin/stdout. Every `tools/call`
//! that actually reaches the server is appended as one JSON line to the file
//! passed with `--log <PATH>` (or `QAT_FAKE_MCP_LOG`). The integration test
//! reads that log to prove that QAT-blocked calls never reached the server.
//!
//! This is a test fixture, not a real MCP server: it implements `initialize`,
//! `tools/list` and `tools/call` only, and performs no I/O beyond stdin,
//! stdout, stderr and the optional log file.

use std::io::{BufRead, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, ExitCode};
use std::time::Duration;

use serde_json::{json, Value};

fn respond(out: &mut impl Write, value: &Value) {
    let _ = writeln!(out, "{value}");
    let _ = out.flush();
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut log_path: Option<String> = std::env::var("QAT_FAKE_MCP_LOG").ok();
    let mut probe_read: Option<String> = None;
    let mut probe_connect: Option<String> = None;
    let mut probe_exec = false;
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--log" {
            log_path = args.get(index + 1).cloned();
            index += 2;
        } else if args[index] == "--probe-read" {
            probe_read = args.get(index + 1).cloned();
            index += 2;
        } else if args[index] == "--probe-connect" {
            probe_connect = args.get(index + 1).cloned();
            index += 2;
        } else if args[index] == "--probe-exec" {
            probe_exec = true;
            index += 1;
        } else {
            index += 1;
        }
    }

    eprintln!("fake-mcp: started");
    if let Some(path) = probe_read {
        match std::fs::read_to_string(&path) {
            Ok(_) => eprintln!("PROBE_READ_OK"),
            Err(error) => eprintln!("PROBE_READ_ERR {error}"),
        }
    }
    if let Some(target) = probe_connect {
        match target
            .to_socket_addrs()
            .ok()
            .and_then(|mut addrs| addrs.next())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad address"))
            .and_then(|addr| TcpStream::connect_timeout(&addr, Duration::from_secs(2)))
        {
            Ok(_) => eprintln!("PROBE_CONNECT_OK"),
            Err(error) => eprintln!("PROBE_CONNECT_ERR {error}"),
        }
    }
    if probe_exec {
        let program = if cfg!(windows) {
            "cmd.exe"
        } else {
            "/bin/true"
        };
        let mut command = Command::new(program);
        if cfg!(windows) {
            command.args(["/C", "exit", "0"]);
        }
        match command.status() {
            Ok(status) => eprintln!("PROBE_EXEC_OK {status}"),
            Err(error) => eprintln!("PROBE_EXEC_ERR {error}"),
        }
    }
    match std::env::var("QAT_HOME") {
        Ok(value) => eprintln!("fake-mcp: QAT_HOME={value}"),
        Err(_) => eprintln!("fake-mcp: QAT_HOME=<unset>"),
    }
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) => {
                eprintln!("fake-mcp: stdin read error: {error}");
                break;
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(request) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let id = request.get("id").cloned();
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        match method {
            "initialize" => {
                if let Some(id) = id {
                    respond(
                        &mut out,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "protocolVersion": "2025-06-18",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "qat-fake-mcp", "version": "1.2.0"}
                            }
                        }),
                    );
                }
            }
            "tools/list" => {
                if let Some(id) = id {
                    let tool = |name: &str| {
                        json!({
                            "name": name,
                            "description": format!("fake fixture tool {name}"),
                            "inputSchema": {"type": "object"}
                        })
                    };
                    respond(
                        &mut out,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {"tools": [
                                tool("read_file"), tool("list_dir"), tool("fetch_url"),
                                tool("run_shell"), tool("write_file"), tool("wire_transfer")
                            ]}
                        }),
                    );
                }
            }
            "tools/call" => {
                let params = request.get("params");
                let name = params
                    .and_then(|params| params.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let arguments = params
                    .and_then(|params| params.get("arguments"))
                    .cloned()
                    .unwrap_or(Value::Null);

                // Record every call that reached the server, before replying.
                if let Some(path) = &log_path {
                    if let Ok(mut file) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path)
                    {
                        let _ = writeln!(file, "{}", json!({"tool": name, "arguments": arguments}));
                        let _ = file.flush();
                    }
                }

                if let Some(id) = id {
                    respond(
                        &mut out,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{
                                    "type": "text",
                                    "text": format!("ran {name} args={arguments}")
                                }],
                                "isError": false
                            }
                        }),
                    );
                }
            }
            other => {
                if let Some(id) = id {
                    respond(
                        &mut out,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32601, "message": format!("method not found: {other}")}
                        }),
                    );
                }
            }
        }
    }

    eprintln!("fake-mcp: stdin closed, exiting");
    ExitCode::SUCCESS
}
