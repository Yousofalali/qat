//! End-to-end tests of the qat-verify binary against a real qat binary.
//!
//! Set QAT_BIN to a qat build that includes the `aegis` subcommand. When no
//! binary is found the tests are skipped, unless QAT_REQUIRE_INTEGRATION=1.

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_qat-verify"))
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(4)
        .expect("crate sits at packaging/aegis/crates/qat-verify")
        .to_path_buf()
}

fn qat_candidate() -> Option<PathBuf> {
    if let Some(value) = env::var_os("QAT_BIN") {
        let path = PathBuf::from(value);
        if path.is_file() {
            return Some(path);
        }
    }
    let name = if cfg!(windows) { "qat.exe" } else { "qat" };
    for ancestor in Path::new(env!("CARGO_MANIFEST_DIR")).ancestors() {
        for profile in ["debug", "release"] {
            let candidate = ancestor.join("target").join(profile).join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn require_qat() -> Option<PathBuf> {
    match qat_candidate() {
        Some(path) => Some(path),
        None => {
            if env::var("QAT_REQUIRE_INTEGRATION").as_deref() == Ok("1") {
                panic!("QAT_REQUIRE_INTEGRATION=1 but no qat binary was found; set QAT_BIN");
            }
            eprintln!("skipping: qat binary not found (set QAT_BIN)");
            None
        }
    }
}

fn run(args: &[&str], qat: &Path) -> Output {
    Command::new(binary())
        .args(args)
        .env("QAT_BIN", qat)
        .output()
        .expect("run qat-verify")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn help_and_version() {
    let help = Command::new(binary()).arg("--help").output().expect("run help");
    assert!(help.status.success());
    assert!(stdout(&help).contains("Usage: qat-verify"));
    let version = Command::new(binary())
        .arg("--version")
        .output()
        .expect("run version");
    assert!(version.status.success());
    assert_eq!(stdout(&version).trim(), format!("qat-verify {}", env!("CARGO_PKG_VERSION")));
}

#[test]
fn verify_allowed_blocked_and_tampered() {
    let Some(qat) = require_qat() else { return };
    let root = repo_root();
    let allowed = root.join("examples/aegis-demo/allowed.aegis.json");
    let blocked = root.join("examples/aegis-demo/blocked.aegis.json");
    let tampered = root.join("docs/wasm/sample-tampered.aegis.json");
    let allowed_out = run(&["verify", allowed.to_str().unwrap()], &qat);
    assert!(allowed_out.status.success(), "{}", stderr(&allowed_out));
    assert!(stdout(&allowed_out).contains("\"valid\": true"));
    let blocked_out = run(&["verify", blocked.to_str().unwrap()], &qat);
    assert!(blocked_out.status.success(), "{}", stderr(&blocked_out));
    let tampered_out = run(&["verify", tampered.to_str().unwrap()], &qat);
    assert_eq!(tampered_out.status.code(), Some(1));
    assert!(stdout(&tampered_out).contains("\"valid\": false"));
}

#[test]
fn compose_allowed_and_blocked() {
    let Some(qat) = require_qat() else { return };
    let root = repo_root();
    let allowed = root.join("examples/aegis-demo/allowed.aegis.json");
    let tampered = root.join("docs/wasm/sample-tampered.aegis.json");
    let allowed_s = allowed.to_str().unwrap();
    let out = run(&["compose", allowed_s, allowed_s], &qat);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("\"outcome\": \"allow\""));
    let blocked = run(&["compose", tampered.to_str().unwrap()], &qat);
    assert_eq!(blocked.status.code(), Some(2));
    assert!(stdout(&blocked).contains("\"outcome\": \"block\""));
}

#[test]
fn proof_accepted_and_wrong_key_rejected() {
    let Some(qat) = require_qat() else { return };
    let root = repo_root();
    let proof = root.join("examples/aegis-demo/allowed.qat-proof");
    let proof_s = proof.to_str().unwrap();
    let ok = run(&["proof", proof_s], &qat);
    assert!(ok.status.success(), "{}", stderr(&ok));
    assert!(stdout(&ok).contains("\"ok\": true"));
    let zero = "0".repeat(64);
    let rejected = run(&["proof", proof_s, "--public-key", &zero], &qat);
    assert_eq!(rejected.status.code(), Some(1));
    assert!(stdout(&rejected).contains("\"ok\": false"));
}

#[test]
fn missing_qat_bin_fails_closed() {
    let missing = env::temp_dir().join("qat-verify-missing-qat-binary");
    let output = Command::new(binary())
        .args(["verify", "unused.aegis.json"])
        .env("QAT_BIN", &missing)
        .output()
        .expect("run qat-verify");
    assert_eq!(output.status.code(), Some(1));
    let message = stderr(&output);
    assert!(message.contains("QAT_BIN"), "stderr: {message}");
}

#[test]
fn usage_errors_exit_two() {
    let output = Command::new(binary())
        .args(["verify"])
        .output()
        .expect("run qat-verify");
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("verify requires a bundle path"));
}

