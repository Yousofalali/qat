//! End-to-end MCP stdio tests: a real child process, newline-delimited
//! JSON-RPC, initialize handshake, notifications, ping, tools/list, tools/call,
//! a separate operator CLI response, tamper rejection, expiry, and error paths.

use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use qat_oracle::{
    mcp_tool_name_is_legal, now_unix, verifying_key_hex, OracleHome, TOOL_ESCALATE,
    TOOL_ESCALATE_ALIAS, TOOL_GET_DECISION, TOOL_VERIFY_DECISION,
};
use serde_json::{json, Value};
use tempfile::TempDir;

const RECV_TIMEOUT: Duration = Duration::from_secs(20);

struct McpSession {
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<String>,
    stderr: Arc<Mutex<String>>,
    stdout_thread: JoinHandle<()>,
    stderr_thread: JoinHandle<()>,
}

impl McpSession {
    fn start(home: &Path) -> Self {
        // Deliberately place --home after the subcommand, exercising the exact
        // documented invocation: `qat-oracle mcp --home DIR`.
        let mut child = Command::new(env!("CARGO_BIN_EXE_qat-oracle"))
            .arg("mcp")
            .arg("--home")
            .arg(home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn qat-oracle mcp");
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr_pipe = child.stderr.take().expect("piped stderr");
        let (tx, rx) = mpsc::channel();
        let stdout_thread = thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                match line {
                    Ok(line) => {
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        let stderr = Arc::new(Mutex::new(String::new()));
        let stderr_clone = Arc::clone(&stderr);
        let stderr_thread = thread::spawn(move || {
            let reader = BufReader::new(stderr_pipe);
            for line in reader.lines().map_while(Result::ok) {
                let mut buffer = stderr_clone.lock().expect("stderr lock");
                buffer.push_str(&line);
                buffer.push('\n');
            }
        });
        Self {
            child,
            stdin,
            rx,
            stderr,
            stdout_thread,
            stderr_thread,
        }
    }

    fn stderr_snapshot(&self) -> String {
        self.stderr.lock().expect("stderr lock").clone()
    }

    fn send_value(&mut self, value: &Value) {
        let text = serde_json::to_string(value).expect("serialize MCP message");
        self.send_raw(&text);
    }

    fn send_raw(&mut self, line: &str) {
        writeln!(self.stdin, "{line}").expect("write MCP message");
        self.stdin.flush().expect("flush MCP stdin");
    }

    fn recv(&mut self) -> Value {
        match self.rx.recv_timeout(RECV_TIMEOUT) {
            Ok(line) => serde_json::from_str(&line).unwrap_or_else(|error| {
                panic!(
                    "MCP stdout line is not JSON ({error}): {line:?}\n--- stderr ---\n{}",
                    self.stderr_snapshot()
                )
            }),
            Err(error) => panic!(
                "timed out/failed waiting for MCP response: {error}\n--- stderr ---\n{}",
                self.stderr_snapshot()
            ),
        }
    }

    fn request(&mut self, id: i64, method: &str, params: Value) -> Value {
        self.send_value(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        let response = self.recv();
        assert_eq!(response["jsonrpc"], "2.0", "response envelope: {response}");
        assert_eq!(response["id"], id, "response id mismatch: {response}");
        response
    }

    fn call_tool(&mut self, id: i64, name: &str, arguments: Value) -> Value {
        let response = self.request(
            id,
            "tools/call",
            json!({"name": name, "arguments": arguments}),
        );
        assert!(
            response.get("error").is_none(),
            "tools/call {name} returned a protocol error: {response}"
        );
        let result = response["result"].clone();
        assert!(result["content"].is_array(), "missing content: {result}");
        assert!(
            result["content"][0]["text"].is_string(),
            "missing text content: {result}"
        );
        assert!(
            result["structuredContent"].is_object(),
            "missing structuredContent: {result}"
        );
        result
    }

    fn finish(self) -> std::process::ExitStatus {
        let McpSession {
            mut child,
            stdin,
            rx,
            stderr,
            stdout_thread,
            stderr_thread,
        } = self;
        drop(stdin);
        let status = child.wait().expect("wait for MCP server");
        drop(rx);
        let _ = stdout_thread.join();
        let _ = stderr_thread.join();
        let stderr_text = stderr.lock().expect("stderr lock").clone();
        assert!(
            status.success(),
            "MCP server exited with {status:?}\n--- stderr ---\n{stderr_text}"
        );
        assert!(
            !stderr_text.contains("panicked"),
            "MCP server panicked:\n{stderr_text}"
        );
        status
    }
}

fn run_cli<I, S>(home: &Path, args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    Command::new(env!("CARGO_BIN_EXE_qat-oracle"))
        .arg("--home")
        .arg(home)
        .args(args)
        .output()
        .expect("run qat-oracle CLI")
}

fn respond_cli(home: &Path, request_id: &str) -> Output {
    run_cli(
        home,
        [
            "respond",
            "--request-id",
            request_id,
            "--decision",
            "approved",
            "--operator-name",
            "Dana",
            "--operator-role",
            "bench owner",
            "--reason",
            "Reviewed the MCP request and approved this build.",
            "--json",
        ],
    )
}

fn setup_home() -> (TempDir, OracleHome) {
    let dir = tempfile::tempdir().unwrap();
    let home = OracleHome::new(dir.path());
    home.init().unwrap();
    (dir, home)
}

fn structured(result: &Value) -> &Value {
    &result["structuredContent"]
}

fn issue_codes(report: &Value) -> Vec<String> {
    report["issues"]
        .as_array()
        .map(|issues| {
            issues
                .iter()
                .filter_map(|issue| issue["code"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn mcp_handshake_escalate_operator_response_get_and_verify() {
    let (_dir, home) = setup_home();
    let home_path = home.base().to_path_buf();
    let mut mcp = McpSession::start(&home_path);

    // 1. initialize
    let init = mcp.request(
        1,
        "initialize",
        json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "oracle-mcp-test", "version": "0.1.0"}
        }),
    );
    let init_result = &init["result"];
    assert_eq!(init_result["protocolVersion"], "2025-11-25");
    assert!(init_result["capabilities"]["tools"].is_object());
    assert_eq!(init_result["serverInfo"]["name"], "qat-oracle");
    assert_eq!(
        init_result["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    let instructions = init_result["instructions"].as_str().unwrap();
    assert!(instructions.contains("not proof of competence"));
    assert!(instructions.contains("final: true"));

    // 2. notifications/initialized gets no response; ping immediately after
    //    must be the next line, proving the notification was silent.
    mcp.send_value(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    let ping = mcp.request(2, "ping", json!({}));
    assert_eq!(ping["result"], json!({}));

    // 3. tools/list: exact canonical name plus alias and the two underscore tools.
    let listed = mcp.request(3, "tools/list", json!({}));
    let tools = listed["result"]["tools"].as_array().expect("tools array");
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            TOOL_ESCALATE,
            TOOL_ESCALATE_ALIAS,
            TOOL_GET_DECISION,
            TOOL_VERIFY_DECISION
        ]
    );
    for name in &names {
        assert!(
            mcp_tool_name_is_legal(name),
            "{name} must satisfy MCP 2025-11-25 tool-name rules"
        );
    }
    let escalate_tool = tools
        .iter()
        .find(|tool| tool["name"] == TOOL_ESCALATE)
        .expect("human.escalate_signed listed");
    let required = escalate_tool["inputSchema"]["required"].as_array().unwrap();
    for field in ["question", "action", "risk"] {
        assert!(
            required.iter().any(|value| value == field),
            "required {field}"
        );
    }
    assert!(
        escalate_tool["description"]
            .as_str()
            .unwrap()
            .contains("does NOT approve"),
        "tool description must clearly deny that a request is an approval"
    );
    let get_tool = tools
        .iter()
        .find(|tool| tool["name"] == TOOL_GET_DECISION)
        .unwrap();
    assert_eq!(get_tool["annotations"]["readOnlyHint"], true);
    let verify_tool = tools
        .iter()
        .find(|tool| tool["name"] == TOOL_VERIFY_DECISION)
        .unwrap();
    assert_eq!(verify_tool["annotations"]["readOnlyHint"], true);
    // The MCP server exposes no tool that can sign a decision.
    assert!(!names
        .iter()
        .any(|name| name.contains("respond") || name.contains("sign_decision")));

    // 4. tools/call human.escalate_signed. This only creates a request.
    let escalate = mcp.call_tool(
        4,
        TOOL_ESCALATE,
        json!({
            "question": "Deploy build mcp-1 to bench-os?",
            "action": {"kind": "deploy", "build": "mcp-1", "target": "bench-os"},
            "context": {"env": "mcp-test", "ticket": "QAT-MCP"},
            "risk": "R2",
            "ttl_seconds": 300,
            "requester": "agent:mcp-test"
        }),
    );
    assert_eq!(escalate["isError"], false);
    let payload = structured(&escalate);
    assert_eq!(payload["status"], "pending");
    assert_eq!(payload["final"], false);
    assert_eq!(payload["approved"], false);
    assert_eq!(payload["queue"], "bench-os");
    assert_eq!(payload["risk"], "R2");
    assert_eq!(payload["request"]["schema"], "qat-oracle.request/1");
    assert_eq!(
        payload["request"]["service_key"],
        verifying_key_hex(&home.service_public_key().unwrap())
    );
    let request_id = payload["request_id"].as_str().unwrap().to_string();
    assert!(request_id.starts_with("req-"));
    let request_digest = payload["request_digest"].as_str().unwrap().to_string();
    assert_eq!(
        request_digest,
        qat_oracle::load_request_file(&home.request_path(&request_id).unwrap())
            .unwrap()
            .digest()
    );
    let stored_request: qat_oracle::Request =
        serde_json::from_slice(&fs::read(home.request_path(&request_id).unwrap()).unwrap())
            .unwrap();
    assert_eq!(stored_request.question, "Deploy build mcp-1 to bench-os?");
    assert!(stored_request.verify_signature().is_ok());
    assert!(!home.response_path(&request_id).unwrap().exists());

    // 5. get_decision is pending before any human acts.
    let pending = mcp.call_tool(5, TOOL_GET_DECISION, json!({"request_id": request_id}));
    assert_eq!(pending["isError"], false);
    let pending = structured(&pending);
    assert_eq!(pending["status"], "pending");
    assert_eq!(pending["final"], false);
    assert_eq!(pending["approved"], false);
    assert!(pending["decision"].is_null());
    assert!(pending["response"].is_null());
    assert_eq!(pending["verification"]["valid"], true);
    assert_eq!(pending["verification"]["verification_mode"], "pinned");

    // 6. The human operator signs with the separate CLI, not through MCP.
    let responded = respond_cli(&home_path, &request_id);
    assert!(
        responded.status.success(),
        "operator respond failed:\n{}\n{}",
        String::from_utf8_lossy(&responded.stdout),
        String::from_utf8_lossy(&responded.stderr)
    );
    assert!(home.response_path(&request_id).unwrap().is_file());

    // 7. get_decision now reports the final, approved, pinned decision.
    let decided_result = mcp.call_tool(6, TOOL_GET_DECISION, json!({"request_id": request_id}));
    assert_eq!(decided_result["isError"], false);
    let decided = structured(&decided_result);
    assert_eq!(decided["status"], "decided");
    assert_eq!(decided["final"], true);
    assert_eq!(decided["approved"], true);
    assert_eq!(decided["decision"], "approved");
    assert_eq!(decided["operator_name"], "Dana");
    assert_eq!(decided["operator_role"], "bench owner");
    assert_eq!(
        decided["reason"],
        "Reviewed the MCP request and approved this build."
    );
    assert_eq!(decided["response"]["schema"], "qat-oracle.response/1");
    assert_eq!(decided["response"]["decision"], "approved");
    assert_eq!(decided["response"]["request_digest"], request_digest);
    assert_eq!(decided["verification"]["valid"], true);
    assert_eq!(decided["verification"]["pinned"], true);
    assert_eq!(decided["verification"]["verification_mode"], "pinned");
    assert_eq!(decided["verification"]["decision"], "approved");

    // 8. human_verify_decision verifies the same stored receipts.
    let verified = mcp.call_tool(7, TOOL_VERIFY_DECISION, json!({"request_id": request_id}));
    assert_eq!(verified["isError"], false);
    let report = structured(&verified);
    assert_eq!(report["valid"], true);
    assert_eq!(report["pinned"], true);
    assert_eq!(report["verification_mode"], "pinned");
    assert_eq!(report["decision"], "approved");
    assert_eq!(report["request_id"], request_id);
    assert_eq!(report["request_digest"], request_digest);
    assert!(report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .all(|check| check["passed"] == true));

    // Historical verification of the same receipts after expiry is invalid.
    let expires_at = payload["expires_at"].as_i64().unwrap();
    let expired = mcp.call_tool(
        8,
        TOOL_VERIFY_DECISION,
        json!({"request_id": request_id, "at": expires_at + 1}),
    );
    assert_eq!(expired["isError"], false);
    let expired_report = structured(&expired);
    assert_eq!(expired_report["valid"], false);
    assert_eq!(expired_report["expired"], true);
    assert_eq!(expired_report["decision"], "approved");
    assert!(issue_codes(expired_report).contains(&"request_expired".to_string()));

    // 9. The underscore compatibility alias works identically. Omit `requester`
    //    to exercise the clientInfo-derived default.
    let alias = mcp.call_tool(
        9,
        TOOL_ESCALATE_ALIAS,
        json!({
            "question": "Run the one-second expiry check?",
            "action": {"kind": "test", "expiry": true},
            "risk": "R1",
            "ttl_seconds": 1
        }),
    );
    assert_eq!(alias["isError"], false);
    let alias_payload = structured(&alias);
    assert_eq!(alias_payload["status"], "pending");
    assert_eq!(alias_payload["request"]["requester"], "mcp:oracle-mcp-test");
    let second_id = alias_payload["request_id"].as_str().unwrap().to_string();
    let second_expires = alias_payload["expires_at"].as_i64().unwrap();
    let start = Instant::now();
    while now_unix() < second_expires {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for the second request to expire"
        );
        thread::sleep(Duration::from_millis(50));
    }
    let expired_pending = mcp.call_tool(10, TOOL_GET_DECISION, json!({"request_id": second_id}));
    assert_eq!(expired_pending["isError"], false);
    let expired_pending = structured(&expired_pending);
    assert_eq!(expired_pending["status"], "expired");
    assert_eq!(expired_pending["final"], false);
    assert_eq!(expired_pending["approved"], false);
    assert!(expired_pending["decision"].is_null());
    assert!(expired_pending["response"].is_null());

    // The operator CLI refuses to answer the expired request.
    let late = respond_cli(&home_path, &second_id);
    assert!(!late.status.success(), "late approval must fail");
    assert!(String::from_utf8_lossy(&late.stderr).contains("expired"));
    assert!(!home.response_path(&second_id).unwrap().exists());

    // verify_decision on an unanswered request is a tool error, not a report.
    let no_response = mcp.call_tool(11, TOOL_VERIFY_DECISION, json!({"request_id": second_id}));
    assert_eq!(no_response["isError"], true);
    assert_eq!(
        structured(&no_response)["error"]["code"],
        "response_not_found"
    );

    // 10. Tamper the stored response for the first request: get_decision and
    //     verify_decision both reject it and hide the decision.
    let response_path = home.response_path(&request_id).unwrap();
    let mut response_value: Value =
        serde_json::from_str(&fs::read_to_string(&response_path).unwrap()).unwrap();
    response_value["operator_name"] = json!("Mallory");
    fs::write(
        &response_path,
        serde_json::to_string_pretty(&response_value).unwrap(),
    )
    .unwrap();
    let tampered = mcp.call_tool(12, TOOL_GET_DECISION, json!({"request_id": request_id}));
    assert_eq!(tampered["isError"], false);
    let tampered = structured(&tampered);
    assert_eq!(tampered["status"], "invalid");
    assert_eq!(tampered["final"], false);
    assert_eq!(tampered["approved"], false);
    assert!(tampered["decision"].is_null());
    assert!(tampered["response"].is_null());
    assert_eq!(tampered["verification"]["valid"], false);
    assert!(
        issue_codes(&tampered["verification"]).contains(&"response_signature_invalid".to_string())
    );
    let tampered_verify =
        mcp.call_tool(13, TOOL_VERIFY_DECISION, json!({"request_id": request_id}));
    assert_eq!(tampered_verify["isError"], false);
    let tampered_report = structured(&tampered_verify);
    assert_eq!(tampered_report["valid"], false);
    assert!(tampered_report["decision"].is_null());
    assert!(issue_codes(tampered_report).contains(&"response_signature_invalid".to_string()));

    // 11. Protocol and argument errors.
    let unknown_tool = mcp.request(
        14,
        "tools/call",
        json!({"name": "human_sign_decision", "arguments": {}}),
    );
    assert_eq!(unknown_tool["error"]["code"], -32602);
    assert!(unknown_tool["error"]["message"]
        .as_str()
        .unwrap()
        .contains("Unknown tool"));
    assert!(unknown_tool["error"]["data"]["available_tools"].is_array());

    let missing_action = mcp.call_tool(
        15,
        TOOL_ESCALATE,
        json!({"question": "No action supplied?", "risk": "R1"}),
    );
    assert_eq!(missing_action["isError"], true);
    assert_eq!(
        structured(&missing_action)["error"]["code"],
        "invalid_arguments"
    );
    // There is no way to smuggle an approval through an extra argument.
    let self_approve = mcp.call_tool(
        16,
        TOOL_ESCALATE,
        json!({
            "question": "Approve myself?",
            "action": {"kind": "self-approve"},
            "risk": "R1",
            "approved": true
        }),
    );
    assert_eq!(self_approve["isError"], true);
    assert_eq!(
        structured(&self_approve)["error"]["code"],
        "invalid_arguments"
    );
    let traversal = mcp.call_tool(
        17,
        TOOL_GET_DECISION,
        json!({"request_id": "../oracle/requests"}),
    );
    assert_eq!(traversal["isError"], true);
    assert_eq!(structured(&traversal)["error"]["code"], "invalid_arguments");

    // Unknown method is a JSON-RPC method-not-found error.
    let unknown_method = mcp.request(18, "resources/list", json!({}));
    assert_eq!(unknown_method["error"]["code"], -32601);

    // Server still answers ping after all the errors.
    let ping = mcp.request(19, "ping", json!({}));
    assert_eq!(ping["result"], json!({}));

    // EOF on stdin terminates the server cleanly.
    mcp.finish();
}

#[test]
fn mcp_initialize_negotiates_versions_and_ignores_unknown_notifications() {
    let (_dir, home) = setup_home();
    let home_path = home.base().to_path_buf();
    let mut mcp = McpSession::start(&home_path);

    // No params: server replies with its latest supported revision.
    let response = mcp.request(1, "initialize", json!({}));
    assert_eq!(response["result"]["protocolVersion"], "2025-11-25");

    // A supported older revision is echoed.
    let response = mcp.request(
        2,
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "older", "version": "0"}}),
    );
    assert_eq!(response["result"]["protocolVersion"], "2025-06-18");

    // An unsupported revision falls back to the latest supported revision.
    let response = mcp.request(
        3,
        "initialize",
        json!({"protocolVersion": "1999-01-01", "capabilities": {}, "clientInfo": {"name": "future", "version": "0"}}),
    );
    assert_eq!(response["result"]["protocolVersion"], "2025-11-25");

    // Unknown notifications get no response. The next id must come back next.
    mcp.send_value(&json!({"jsonrpc": "2.0", "method": "notifications/unknown", "params": {}}));
    mcp.send_value(&json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 99}}));
    let ping = mcp.request(4, "ping", json!({}));
    assert_eq!(ping["id"], 4);
    assert_eq!(ping["result"], json!({}));

    // Ping works before any initialize too (lenient lifecycle).
    let mut fresh = McpSession::start(&home_path);
    let ping = fresh.request(1, "ping", json!({}));
    assert_eq!(ping["result"], json!({}));
    fresh.finish();
    mcp.finish();
}

#[test]
fn mcp_parse_errors_and_malformed_requests_are_json_rpc_errors() {
    let (_dir, home) = setup_home();
    let home_path = home.base().to_path_buf();
    let mut mcp = McpSession::start(&home_path);

    // Invalid JSON -> parse error with id null, server stays alive.
    mcp.send_raw("{not json");
    let error = mcp.recv();
    assert_eq!(error["jsonrpc"], "2.0");
    assert!(error["id"].is_null());
    assert_eq!(error["error"]["code"], -32700);

    // Non-object JSON-RPC message -> invalid request, id null.
    mcp.send_raw("[1,2,3]");
    let error = mcp.recv();
    assert!(error["id"].is_null());
    assert_eq!(error["error"]["code"], -32600);
    assert!(error["error"]["message"]
        .as_str()
        .unwrap()
        .contains("Invalid Request"));

    // Missing method -> invalid request.
    mcp.send_raw(r#"{"jsonrpc":"2.0","id":7}"#);
    let error = mcp.recv();
    assert_eq!(error["id"], 7);
    assert_eq!(error["error"]["code"], -32600);

    // Wrong JSON-RPC version -> invalid request with the supplied id.
    mcp.send_raw(r#"{"jsonrpc":"1.0","id":"abc","method":"ping"}"#);
    let error = mcp.recv();
    assert_eq!(error["id"], "abc");
    assert_eq!(error["error"]["code"], -32600);

    // tools/call without object params -> invalid params.
    let error = mcp.request(8, "tools/call", json!([]));
    assert_eq!(error["error"]["code"], -32602);

    // tools/call with non-object arguments -> invalid params.
    let error = mcp.request(
        9,
        "tools/call",
        json!({"name": TOOL_GET_DECISION, "arguments": "not-an-object"}),
    );
    assert_eq!(error["error"]["code"], -32602);

    // Blank lines are ignored and do not produce output.
    mcp.send_raw("   ");
    mcp.send_raw("");
    let response = mcp.request(10, "ping", json!({}));
    assert_eq!(response["id"], 10);
    assert_eq!(response["result"], json!({}));

    mcp.finish();
}

#[test]
fn mcp_refuses_to_start_in_an_uninitialized_home() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_qat-oracle"))
        .arg("mcp")
        .arg("--home")
        .arg(dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run uninitialized MCP server");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("init"),
        "startup failure should point at init; stderr: {stderr}"
    );
    assert!(
        output.stdout.is_empty(),
        "startup failure must not write to stdout"
    );
}
