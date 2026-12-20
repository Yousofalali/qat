//! CLI smoke tests: keygen -> mint-cert -> run, plus denial paths.

use std::fs;
use std::process::Command;

use qat_exec::{ACTION_CONSTANT, CAP_CONSTANT};

const CAP_CONSTANT_WAT: &str = include_str!("fixtures/cap_constant.wat");
const FS_PROBE_WAT: &str = include_str!("fixtures/fs_probe.wat");

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_qat-exec")
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("spawn qat-exec")
}

#[test]
fn cli_keygen_mint_and_run_allows_capability() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("issuer.key");
    let keygen = run(&["keygen", "--out", key_path.to_str().unwrap()]);
    assert!(
        keygen.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&keygen.stderr)
    );
    let keygen_json: serde_json::Value = serde_json::from_slice(&keygen.stdout).unwrap();
    let public_key = keygen_json["public_key"].as_str().unwrap().to_string();
    assert_eq!(public_key.len(), 64);
    // Existing seed files are never overwritten.
    let second = run(&["keygen", "--out", key_path.to_str().unwrap()]);
    assert!(!second.status.success());
    assert_eq!(fs::read_to_string(&key_path).unwrap().trim().len(), 64);

    let guest_path = dir.path().join("guest.wat");
    fs::write(&guest_path, CAP_CONSTANT_WAT).unwrap();
    let cert_path = dir.path().join("cert.json");
    let mint = run(&[
        "mint-cert",
        "--key",
        key_path.to_str().unwrap(),
        "--wasm",
        guest_path.to_str().unwrap(),
        "--action",
        ACTION_CONSTANT,
        "--ttl-secs",
        "60",
        "--out",
        cert_path.to_str().unwrap(),
    ]);
    assert!(
        mint.status.success(),
        "mint-cert failed: {}",
        String::from_utf8_lossy(&mint.stderr)
    );
    let minted: serde_json::Value = serde_json::from_slice(&fs::read(&cert_path).unwrap()).unwrap();
    assert_eq!(minted["version"], "qat-exec.decision.v1");
    assert_eq!(minted["allowed_actions"][0], "constant");
    assert_eq!(minted["issuer_public_key"], public_key);

    let result = run(&[
        "run",
        "--wasm",
        guest_path.to_str().unwrap(),
        "--cert",
        cert_path.to_str().unwrap(),
        "--issuer-key",
        &public_key,
    ]);
    assert!(
        result.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["outcome"]["kind"], "return");
    assert_eq!(report["outcome"]["result"], CAP_CONSTANT);
    assert_eq!(report["certificate"], "valid");
    assert_eq!(report["capabilities"][0]["allowed"], true);
    assert_eq!(report["capabilities"][0]["returned"], CAP_CONSTANT);
    assert!(report["fuel_consumed"].as_u64().unwrap() > 0);
}

#[test]
fn cli_denies_without_certificate_and_fs_probe_exits_with_errno() {
    let dir = tempfile::tempdir().unwrap();
    let guest_path = dir.path().join("guest.wat");
    fs::write(&guest_path, CAP_CONSTANT_WAT).unwrap();

    let result = run(&["run", "--wasm", guest_path.to_str().unwrap()]);
    assert!(
        result.status.success(),
        "a guest that observes a denial still runs to completion; stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["outcome"]["result"], -1);
    assert_eq!(report["certificate"], "missing_cert");
    assert_eq!(report["capabilities"][0]["allowed"], false);
    assert_eq!(report["capabilities"][0]["deny_code"], "missing_cert");
    assert_eq!(report["capabilities"][0]["returned"], -1);

    let fs_path = dir.path().join("fs.wat");
    fs::write(&fs_path, FS_PROBE_WAT).unwrap();
    let fs_run = run(&["run", "--wasm", fs_path.to_str().unwrap()]);
    assert_eq!(
        fs_run.status.code(),
        Some(8),
        "path_open with no preopens should exit with WASI EBADF (8); stderr: {}",
        String::from_utf8_lossy(&fs_run.stderr)
    );
    let fs_report: serde_json::Value = serde_json::from_slice(&fs_run.stdout).unwrap();
    assert_eq!(fs_report["outcome"]["kind"], "exit");
    assert_eq!(fs_report["outcome"]["code"], 8);
}

#[test]
fn cli_denies_certificate_with_untrusted_issuer() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("issuer.key");
    let other_key_path = dir.path().join("other.key");
    let keygen = run(&["keygen", "--out", key_path.to_str().unwrap()]);
    assert!(keygen.status.success());
    let keygen_json: serde_json::Value = serde_json::from_slice(&keygen.stdout).unwrap();
    let public_key = keygen_json["public_key"].as_str().unwrap().to_string();
    let other = run(&["keygen", "--out", other_key_path.to_str().unwrap()]);
    assert!(other.status.success());
    let other_json: serde_json::Value = serde_json::from_slice(&other.stdout).unwrap();
    let other_public = other_json["public_key"].as_str().unwrap().to_string();

    let guest_path = dir.path().join("guest.wat");
    fs::write(&guest_path, CAP_CONSTANT_WAT).unwrap();
    let cert_path = dir.path().join("cert.json");
    let mint = run(&[
        "mint-cert",
        "--key",
        key_path.to_str().unwrap(),
        "--wasm",
        guest_path.to_str().unwrap(),
        "--action",
        ACTION_CONSTANT,
        "--out",
        cert_path.to_str().unwrap(),
    ]);
    assert!(mint.status.success());

    // Pin a different issuer key than the one that signed the certificate.
    let result = run(&[
        "run",
        "--wasm",
        guest_path.to_str().unwrap(),
        "--cert",
        cert_path.to_str().unwrap(),
        "--issuer-key",
        &other_public,
    ]);
    assert!(result.status.success());
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["outcome"]["result"], -3);
    assert_eq!(report["certificate"], "untrusted_issuer");
    assert_eq!(report["capabilities"][0]["deny_code"], "untrusted_issuer");

    // Sanity: the certificate really was signed by the first key.
    let ok = run(&[
        "run",
        "--wasm",
        guest_path.to_str().unwrap(),
        "--cert",
        cert_path.to_str().unwrap(),
        "--issuer-key",
        &public_key,
    ]);
    assert!(ok.status.success());
    let ok_report: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(ok_report["outcome"]["result"], CAP_CONSTANT);
}
