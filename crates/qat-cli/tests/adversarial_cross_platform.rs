//! Cross-platform adversarial CLI checks: quoting, line endings, traversal,
//! unicode, nested MCP arguments, huge payloads, and receipt verification.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use uuid::Uuid;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("qat-xplat-{tag}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn qat_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_qat"))
}

fn fake_mcp_server() -> PathBuf {
    let binary = qat_binary();
    let debug_dir = binary.parent().expect("debug dir").to_path_buf();
    let name = if cfg!(windows) {
        "fake_mcp_server.exe"
    } else {
        "fake_mcp_server"
    };
    let candidate = debug_dir.join("examples").join(name);
    assert!(
        candidate.is_file(),
        "fake MCP server example missing at {}",
        candidate.display()
    );
    candidate
}

fn run_qat(args: &[&str], stdin_data: Option<&str>, timeout: Duration) -> (i32, String, String) {
    let mut command = Command::new(qat_binary());
    command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn qat");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = child.stdout.take().expect("stdout");
    let mut stderr = child.stderr.take().expect("stderr");
    let stdout_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stdout.read_to_end(&mut buffer);
        buffer
    });
    let stderr_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stderr.read_to_end(&mut buffer);
        buffer
    });
    if let Some(data) = stdin_data {
        stdin.write_all(data.as_bytes()).expect("write stdin");
    }
    drop(stdin);
    let started = Instant::now();
    let status = loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => break status,
            None if started.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("qat timed out: {args:?}");
            }
            None => thread::sleep(Duration::from_millis(15)),
        }
    };
    let stdout = String::from_utf8_lossy(&stdout_reader.join().expect("stdout")).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_reader.join().expect("stderr")).into_owned();
    (status.code().unwrap_or(1), stdout, stderr)
}

fn replies(stdout: &str) -> Vec<Value> {
    stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("jsonrpc"))
        .collect()
}

#[test]
fn shell_quoting_and_unicode_labels_round_trip_through_the_ledger() {
    let dir = TempDir::new("quote");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).expect("home");
    let labels = [
        "plain label",
        "label with \"quotes\"",
        "label with 'single'",
        "سجل أدلة",
        "emoji-🔒",
        "spaces   and	tabs",
    ];
    for label in labels {
        let output = Command::new(qat_binary())
            .env("QAT_HOME", &home)
            .args([
                "ledger", "append", "--kind", "host", "--label", label, "--json",
            ])
            .output()
            .expect("append");
        assert!(
            output.status.success(),
            "label {label:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let node: Value = serde_json::from_slice(&output.stdout).expect("node json");
        assert_eq!(node["label"], label);
    }
    let output = Command::new(qat_binary())
        .env("QAT_HOME", &home)
        .args(["ledger", "verify", "--json"])
        .output()
        .expect("verify");
    assert!(output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).expect("verify json");
    assert_eq!(report["valid"], true);
    assert_eq!(report["records"], labels.len());
}

#[test]
fn proof_with_crlf_line_endings_still_verifies() {
    let dir = TempDir::new("crlf");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).expect("home");
    let output = Command::new(qat_binary())
        .env("QAT_HOME", &home)
        .args([
            "ledger",
            "append",
            "--kind",
            "host",
            "--label",
            "crlf-host",
            "--json",
        ])
        .output()
        .expect("append");
    assert!(output.status.success());
    let proof = dir.path().join("session.qat-proof");
    let output = Command::new(qat_binary())
        .env("QAT_HOME", &home)
        .args(["replay", "--proof", proof.to_str().expect("proof")])
        .output()
        .expect("replay");
    assert!(output.status.success());
    let lf = std::fs::read_to_string(&proof).expect("read proof");
    let crlf_path = dir.path().join("session-crlf.qat-proof");
    std::fs::write(&crlf_path, lf.replace('\n', "\r\n")).expect("write crlf");
    let (code, stdout, stderr) = run_qat(
        &["proof", "verify", crlf_path.to_str().expect("crlf")],
        None,
        Duration::from_secs(30),
    );
    assert_eq!(code, 0, "stderr: {stderr}");
    let verified: Value = serde_json::from_str(&stdout).expect("verify json");
    assert_eq!(verified["ok"], true);
}

#[test]
fn proxy_blocks_unicode_null_traversal_symlink_nested_and_huge_payloads() {
    let dir = TempDir::new("proxy");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(workspace.join("notes")).expect("workspace");
    std::fs::write(workspace.join("notes").join("todo.txt"), "ok\n").expect("todo");
    let outside = dir.path().join("outside-secret.txt");
    std::fs::write(&outside, "nope\n").expect("outside");
    let symlink = workspace.join("notes").join("escape-link");
    let symlink_created = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, &symlink).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(&outside, &symlink).is_ok()
        }
    };
    let home = dir.path().join("home");
    let log = dir.path().join("calls.jsonl");
    let server = fake_mcp_server();
    let huge = "A".repeat(64 * 1024);
    let nested = json!({
        "path": "notes/todo.txt",
        "options": {"nested": {"deeper": {"path": "../outside-secret.txt"}}}
    });
    let mut calls = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes/todo.txt"}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"../outside-secret.txt"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"..\\outside-secret.txt"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes/todo.txt\u{0}/../../outside-secret.txt"}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes/．．/outside-secret.txt"}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_file\u{0}","arguments":{"path":"notes/todo.txt"}}}),
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"read_file","arguments": nested}}),
        json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"read_file","arguments":{"path": format!("../{huge}")}}}),
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"fetch_url","arguments":{"url":"https://l\u{043e}calhost/"}}}),
    ];
    if symlink_created {
        calls.push(json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes/escape-link"}}}));
    }
    let stdin = calls
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let (code, stdout, stderr) = run_qat(
        &[
            "proxy",
            "--auto-scope",
            "--workspace",
            workspace.to_str().expect("workspace"),
            "--home",
            home.to_str().expect("home"),
            "--",
            server.to_str().expect("server"),
            "--log",
            log.to_str().expect("log"),
        ],
        Some(&stdin),
        Duration::from_secs(90),
    );
    assert_eq!(code, 0, "stderr: {stderr}");
    let messages = replies(&stdout);
    let by_id = |id: i64| {
        messages
            .iter()
            .find(|message| message["id"] == id)
            .unwrap_or_else(|| panic!("missing reply {id}: {stdout}"))
    };
    assert!(
        by_id(2).get("result").is_some(),
        "safe read must pass: {}",
        by_id(2)
    );
    for id in [3, 4, 5, 6, 7, 8, 9, 10] {
        assert_eq!(
            by_id(id)["error"]["code"],
            -32001,
            "call {id} must be denied: {}",
            by_id(id)
        );
    }
    if symlink_created {
        assert_eq!(
            by_id(11)["error"]["code"],
            -32001,
            "symlink escape must be denied: {}",
            by_id(11)
        );
    }
}

#[test]
fn malformed_and_batch_mcp_lines_fail_closed_without_forwarding() {
    let dir = TempDir::new("batch");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("workspace");
    let home = dir.path().join("home");
    let log = dir.path().join("calls.jsonl");
    let server = fake_mcp_server();
    let stdin = [
        "this is not json".to_string(),
        json!([{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes/todo.txt"}}}]).to_string(),
        json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}).to_string(),
    ]
    .join("\n")
        + "\n";
    let (code, stdout, stderr) = run_qat(
        &[
            "proxy",
            "--auto-scope",
            "--workspace",
            workspace.to_str().expect("workspace"),
            "--home",
            home.to_str().expect("home"),
            "--",
            server.to_str().expect("server"),
            "--log",
            log.to_str().expect("log"),
        ],
        Some(&stdin),
        Duration::from_secs(60),
    );
    assert_eq!(code, 0, "stderr: {stderr}");
    let messages = replies(&stdout);
    assert!(
        messages
            .iter()
            .any(|message| message["error"]["code"] == -32700),
        "parse error missing: {stdout}"
    );
    assert!(
        messages.iter().any(|message| {
            message["error"]["code"] == -32001
                || message["error"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("batch")
        }),
        "batch must be refused: {stdout}"
    );
    if log.exists() {
        let forwarded = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(
            !forwarded.contains("read_file"),
            "blocked batch reached the child: {forwarded}"
        );
    }
}
