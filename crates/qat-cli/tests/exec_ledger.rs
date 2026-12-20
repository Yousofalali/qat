//! `qat exec` must record a signed ledger node; a missing module must fail
//! without writing a successful evidence record.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn qat() -> Command {
    Command::new(env!("CARGO_BIN_EXE_qat"))
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../qat-exec/tests/fixtures")
        .join(name)
}

#[test]
fn qat_exec_records_the_report_in_the_ledger() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let output = qat()
        .args([
            "exec",
            "--wasm",
            fixture("cap_constant.wat").to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
        ])
        .output()
        .expect("spawn qat exec");
    assert!(
        output.status.success(),
        "qat exec failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("exec JSON");
    assert_eq!(report["ok"], true);
    let node_id = report["ledger_node"].as_str().expect("ledger node id");
    assert!(!node_id.is_empty());
    assert_eq!(
        report["report"]["module_sha256"].as_str().unwrap().len(),
        64
    );

    let list = qat()
        .env("QAT_HOME", &home)
        .args(["ledger", "list", "--json"])
        .output()
        .expect("ledger list");
    assert!(
        list.status.success(),
        "ledger list failed\n{}",
        String::from_utf8_lossy(&list.stderr)
    );
    let listed = String::from_utf8_lossy(&list.stdout);
    assert!(
        listed.contains(node_id),
        "ledger list did not show the exec record {node_id}:\n{listed}"
    );
    let verify = qat()
        .env("QAT_HOME", &home)
        .args(["ledger", "verify"])
        .output()
        .expect("ledger verify");
    assert!(
        verify.status.success(),
        "ledger verify failed after exec record\n{}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn qat_exec_propagates_a_nonzero_guest_exit_and_still_records_the_ledger() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let output = qat()
        .args([
            "exec",
            "--wasm",
            fixture("fs_probe.wat").to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
        ])
        .output()
        .expect("spawn qat exec");
    assert_eq!(
        output.status.code(),
        Some(8),
        "fs_probe must keep the WASI errno exit\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("exec JSON");
    assert_eq!(report["ok"], false);
    assert_eq!(report["report"]["outcome"]["kind"], "exit");
    assert_eq!(report["report"]["outcome"]["code"], 8);
    let node_id = report["ledger_node"].as_str().expect("ledger node id");
    let list = qat()
        .env("QAT_HOME", &home)
        .args(["ledger", "list", "--json"])
        .output()
        .expect("ledger list");
    assert!(
        String::from_utf8_lossy(&list.stdout).contains(node_id),
        "nonzero guest exit must still be recorded as evidence"
    );
}

#[test]
fn qat_exec_missing_module_does_not_succeed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("no-such.wasm");
    let output = qat()
        .args([
            "exec",
            "--wasm",
            missing.to_str().unwrap(),
            "--home",
            dir.path().join("home").to_str().unwrap(),
        ])
        .output()
        .expect("spawn qat exec");
    assert!(!output.status.success());
    let _ = fs::read_to_string(&missing);
}
