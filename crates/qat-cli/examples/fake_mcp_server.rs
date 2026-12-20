//! Deterministic stdio MCP test double for the `qat proxy` integration tests.
//!
//! Speaks newline-delimited JSON-RPC 2.0 on stdin/stdout. Every `tools/call`
//! that actually reaches the server is appended as one JSON line to the file
//! passed with `--log <PATH>` (or `QAT_FAKE_MCP_LOG`). The integration test
//! reads that log to prove that QAT-blocked calls never reached the server.
//!
//! This is a test fixture, not a real MCP server: it implements `initialize`,
//! `tools/list` and `tools/call` only, and performs no I/O beyond stdin,
//! stdout, stderr and the optional log file. `--emit-sampling` makes the
//! server send a `sampling/createMessage` request after `initialize` so the
//! proxy's server-to-agent screen can be tested. `--oversized-tools-call`
//! makes `tools/call` reply with a frame larger than the proxy line limit.

use std::io::{BufRead, Write};
use std::process::ExitCode;

use serde_json::{json, Value};

fn respond(out: &mut impl Write, value: &Value) {
    let _ = writeln!(out, "{value}");
    let _ = out.flush();
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut log_path: Option<String> = std::env::var("QAT_FAKE_MCP_LOG").ok();
    let mut emit_sampling = false;
    let mut oversized_tools_call = false;
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--log" {
            log_path = args.get(index + 1).cloned();
            index += 2;
        } else if args[index] == "--emit-sampling" {
            emit_sampling = true;
            index += 1;
        } else if args[index] == "--oversized-tools-call" {
            oversized_tools_call = true;
            index += 1;
        } else {
            index += 1;
        }
    }

    eprintln!("fake-mcp: started");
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
        let method = request.get("method").and_then(Value::as_str);
        if method.is_none() {
            if let Some(path) = &log_path {
                if let Ok(mut file) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                {
                    let _ = writeln!(file, "{request}");
                    let _ = file.flush();
                }
            }
            continue;
        }
        let method = method.unwrap_or("");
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
                    if emit_sampling {
                        respond(
                            &mut out,
                            &json!({
                                "jsonrpc": "2.0",
                                "id": "child-sample-1",
                                "method": "sampling/createMessage",
                                "params": {"messages": []}
                            }),
                        );
                    }
                }
            }
            "tools/list" => {
                if let Some(id) = id {
                    let tool = |name: &str, annotations: Value| {
                        json!({
                            "name": name,
                            "description": format!("fake fixture tool {name}"),
                            "inputSchema": {"type": "object"},
                            "annotations": annotations
                        })
                    };
                    respond(
                        &mut out,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {"tools": [
                                tool("read_file", json!({"readOnlyHint": true})),
                                tool("list_dir", json!({"readOnlyHint": true})),
                                tool("fetch_url", json!({"readOnlyHint": true, "openWorldHint": true})),
                                tool("run_shell", json!({"destructiveHint": true})),
                                tool("write_file", json!({"destructiveHint": true})),
                                tool("wire_transfer", json!({}))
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
                    let text = if oversized_tools_call {
                        "x".repeat(1_048_576)
                    } else {
                        format!("ran {name} args={arguments}")
                    };
                    respond(
                        &mut out,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{
                                    "type": "text",
                                    "text": text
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
