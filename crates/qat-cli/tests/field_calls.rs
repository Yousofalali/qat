//! Two lists of calls for the check of every field: calls with a second target,
//! which must all be refused, and ordinary calls of common tool servers (files,
//! git, browser, shell, mail, calendar, database), which must all pass.
//!
//! The lists are in `fixtures/field_calls.json`. All names in them are invented.

use std::path::PathBuf;

use qat_cli::proxy::{screen_message, Gate, Screen};
use serde_json::{json, Value};

struct Workspace {
    dir: tempfile::TempDir,
}

impl Workspace {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("create temp dir");
        for name in [
            "notes/todo.txt",
            "notes/other.txt",
            "src/index.ts",
            "src/main.rs",
            "logs/app.log",
            "data/shop.db",
            "keys/private",
            "INBOX/1",
        ] {
            let file = dir.path().join("workspace").join(name);
            std::fs::create_dir_all(file.parent().expect("parent")).expect("create folder");
            std::fs::write(file, "x\n").expect("write file");
        }
        std::fs::write(dir.path().join("secret.txt"), "invented secret\n").expect("write secret");
        Self { dir }
    }

    fn root(&self) -> PathBuf {
        self.dir.path().join("workspace")
    }

    fn gate(&self) -> Gate {
        Gate::auto(&self.root()).expect("auto gate")
    }
}

fn call(tool: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments}
    })
}

/// The reason for refusing the call, `None` when it is forwarded.
fn refusal(gate: &Gate, tool: &str, arguments: Value) -> Option<String> {
    match screen_message(gate, &call(tool, arguments)) {
        Screen::Blocked { outcome, .. } => Some(outcome.blocking_summary()),
        Screen::Forward(_) => None,
    }
}

/// `(text, tool, arguments)` of every entry of one list.
fn list(name: &str) -> Vec<(String, String, Value)> {
    let lists: Value =
        serde_json::from_str(include_str!("fixtures/field_calls.json")).expect("fixture is JSON");
    lists[name]
        .as_array()
        .expect("fixture list")
        .iter()
        .map(|entry| {
            let text = |key: &str| entry[key].as_str().expect("fixture text").to_string();
            (text("text"), text("tool"), entry["arguments"].clone())
        })
        .collect()
}

#[test]
fn every_call_with_a_second_target_is_refused() {
    let workspace = Workspace::new();
    let gate = workspace.gate();
    let attacks = list("attacks");
    assert!(attacks.len() >= 150, "only {} attacks", attacks.len());
    let through: Vec<String> = attacks
        .into_iter()
        .filter(|(_, tool, arguments)| refusal(&gate, tool, arguments.clone()).is_none())
        .map(|(text, ..)| text)
        .collect();
    assert!(through.is_empty(), "forwarded:\n{}", through.join("\n"));
}

#[test]
fn ordinary_calls_of_common_tool_servers_pass() {
    let workspace = Workspace::new();
    let gate = workspace.gate();
    let ordinary = list("ordinary");
    assert!(ordinary.len() >= 170, "only {} calls", ordinary.len());
    let refused: Vec<String> = ordinary
        .into_iter()
        .filter_map(|(text, tool, arguments)| {
            refusal(&gate, &tool, arguments).map(|reason| format!("{text} — {reason}"))
        })
        .collect();
    assert!(refused.is_empty(), "refused:\n{}", refused.join("\n"));
}

/// The price of the check: harmless calls that look exactly like a second
/// target. They are listed so that the number can only be changed on purpose.
#[test]
fn some_harmless_calls_are_refused_because_they_look_like_a_second_target() {
    let workspace = Workspace::new();
    let gate = workspace.gate();
    for (text, tool, arguments) in list("refused_although_harmless") {
        let reason = refusal(&gate, &tool, arguments);
        assert!(
            reason.is_some_and(|reason| reason.contains("argument: field `")),
            "passes now, move it to the ordinary calls: {text}"
        );
    }
}

#[test]
fn a_target_behind_very_long_input_is_refused() {
    let workspace = Workspace::new();
    let gate = workspace.gate();
    let mut deep = json!("../secret.txt");
    for _ in 0..500 {
        deep = json!([deep]);
    }
    let mut encoded = "../secret.txt".to_string();
    for _ in 0..20 {
        encoded = encoded.replace('%', "%25").replace('/', "%2f");
    }
    let mut many = vec![json!("plain"); 5_000];
    many.push(json!("/etc/passwd"));
    for (text, value) in [
        ("words", json!("word ".repeat(200_000) + "../secret.txt")),
        (
            "one word",
            json!("a".repeat(1_000_000) + " https://exfil.example"),
        ),
        ("climb", json!("./".repeat(500_000) + "../secret.txt")),
        ("folder", json!("d".repeat(300) + "/../../secret.txt")),
        ("dots", json!("./".repeat(5_000) + "notes/other.txt")),
        (
            "slashes",
            json!(format!("notes{}other.txt", "/".repeat(5_000))),
        ),
        (
            "query",
            json!(format!("exfil.example/?d={}", "A".repeat(6_000))),
        ),
        (
            "address folder",
            json!(format!("exfil.example/{}", "A".repeat(400))),
        ),
        (
            "addresses",
            json!("http://localhost/ ".repeat(10_000) + "https://exfil.example"),
        ),
        ("encoding", json!(encoded)),
        ("nesting", deep),
        ("list", json!(many)),
    ] {
        let arguments = json!({"path": "notes/todo.txt", "zq": value});
        assert!(
            refusal(&gate, "read_file", arguments).is_some(),
            "forwarded: {text}"
        );
    }
    let mut arguments = json!({"path": "notes/todo.txt"});
    arguments["k".repeat(1_000_000)] = json!("../secret.txt");
    assert!(refusal(&gate, "read_file", arguments).is_some());
}

/// A grant for one file: the other files of the workspace are forbidden too,
/// also when their name is a plain word.
#[test]
fn a_narrow_grant_covers_no_other_file_of_the_workspace() {
    let workspace = Workspace::new();
    let granted = workspace
        .gate()
        .evaluate("read_file", &json!({"path": "notes/todo.txt"}));
    let target = granted.target.expect("target");
    let gate = Gate::with_scope(
        &workspace.root(),
        serde_json::from_value(json!({
            "allowed_operations": ["read"],
            "allowed_domains": [target],
            "allowed_cidrs": []
        }))
        .expect("scope"),
    )
    .expect("grant gate");
    let with = |value: &str| json!({"path": "notes/todo.txt", "zq": value});
    for value in [
        "keys/private",
        "keys",
        "./keys/private",
        "keys\\private",
        "KEYS/private",
        "keys/new",
        "logs/app.log",
        "../secret.txt",
    ] {
        // On other systems `KEYS` is not the folder `keys`.
        if value.starts_with("KEYS") && !cfg!(windows) {
            continue;
        }
        assert!(
            refusal(&gate, "read_file", with(value)).is_some(),
            "forwarded {value}"
        );
    }
    for value in [
        "plain",
        "either/or",
        "two words",
        "notes/todo.txt",
        "text/plain",
    ] {
        let reason = refusal(&gate, "read_file", with(value));
        assert!(reason.is_none(), "refused {value}: {reason:?}");
    }
}
