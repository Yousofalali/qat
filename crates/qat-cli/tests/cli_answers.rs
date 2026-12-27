//! What a script gets back from the program: end codes and required fields.
use std::process::{Command, Output};

fn qat(home: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qat"))
        .env("QAT_HOME", home)
        .args(args)
        .output()
        .expect("qat starts")
}

#[test]
fn a_record_without_its_evidence_class_is_not_written() {
    let home = tempfile::tempdir().unwrap();
    let missing = qat(
        home.path(),
        &["ledger", "append", "--kind", "host", "--label", "x"],
    );
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--evidence"));
    let named = qat(
        home.path(),
        &[
            "ledger",
            "append",
            "--kind",
            "host",
            "--label",
            "x",
            "--evidence",
            "inferred",
        ],
    );
    assert!(named.status.success(), "{named:?}");
    let verify = qat(home.path(), &["ledger", "verify", "--json"]);
    let report: serde_json::Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(report["records"], 1);
}

#[test]
fn scope_check_can_end_with_three_on_a_denial() {
    let home = tempfile::tempdir().unwrap();
    let check = [
        "scope",
        "check",
        "--operation",
        "recon",
        "--target",
        "10.0.0.1",
    ];
    let plain = qat(home.path(), &check);
    assert_eq!(plain.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&plain.stdout).contains("DENY"));
    let strict = qat(home.path(), &[&check[..], &["--exit-code"]].concat());
    assert_eq!(strict.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&strict.stdout).contains("DENY"));
}
