//! End-to-end CLI tests for `qat-zk prove` / `qat-zk verify`, driven by the
//! real `qat-sijill/1` fixture shipped with `qat-verify-wasm`.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use ed25519_dalek::SigningKey;
use serde_json::Value;

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../qat-verify-wasm/tests/fixtures/smoke-05-proof.qat-proof")
}

fn bin(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qat-zk"))
        .args(args)
        .output()
        .expect("qat-zk binary runs")
}

fn write_policy(dir: &std::path::Path, min_records: u64) -> PathBuf {
    let path = dir.join("policy.json");
    let policy = format!(
        r#"{{"format":"qat-compliance-policy/1","id":"observed-host-min-{}","min_records":{},"require_all_observed":true,"allowed_kinds":["host"],"max_out_of_scope":0}}"#,
        min_records, min_records
    );
    fs::write(&path, policy).unwrap();
    path
}

fn issuer_seed(dir: &std::path::Path) -> PathBuf {
    let path = dir.join("issuer.hex");
    fs::write(&path, "22".repeat(32)).unwrap();
    path
}

fn issuer_public_hex() -> String {
    let signing = SigningKey::from_bytes(&[0x22u8; 32]);
    hex::encode(signing.verifying_key().to_bytes())
}

fn stdout_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout is not JSON ({error}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn prove_then_verify_all_modes() {
    let dir = tempfile::tempdir().unwrap();
    let policy = write_policy(dir.path(), 1);
    let receipt = dir.path().join("zk-receipt.json");
    let proof = fixture();

    // Fully disclosed receipt: all counts are recomputed from openings.
    let out = bin(&[
        "prove",
        "--proof",
        proof.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--out",
        receipt.to_str().unwrap(),
        "--reveal",
        "all",
        "--sign-key",
        issuer_seed(dir.path()).to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "prove failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let receipt_value: Value =
        serde_json::from_str(&fs::read_to_string(&receipt).unwrap()).unwrap();
    assert_eq!(receipt_value["format"], "qat-zk-receipt/1");
    assert_eq!(receipt_value["kind"], "selective-disclosure-commitment");
    assert_eq!(receipt_value["zero_knowledge"], false);
    assert_eq!(receipt_value["policy_hash"].as_str().unwrap().len(), 64);
    assert_eq!(receipt_value["commitments"].as_array().unwrap().len(), 1);
    assert_eq!(receipt_value["disclosures"].as_array().unwrap().len(), 1);
    assert_eq!(receipt_value["claims"]["compliant"], true);

    // Offline verification without the source proof.
    let issuer = issuer_public_hex();
    let out = bin(&[
        "verify",
        "--receipt",
        receipt.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--issuer-public-key",
        &issuer,
    ]);
    assert!(
        out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    // Unsigned or unpinned verification must not read as a pass.
    let unsigned_path = dir.path().join("unsigned.json");
    let unsigned = bin(&[
        "prove",
        "--proof",
        proof.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--out",
        unsigned_path.to_str().unwrap(),
        "--reveal",
        "all",
    ]);
    assert!(unsigned.status.success());
    let unpinned = bin(&[
        "verify",
        "--receipt",
        receipt.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
    ]);
    assert_eq!(unpinned.status.code(), Some(1));
    let unpinned_report = stdout_json(&unpinned);
    assert_eq!(unpinned_report["ok"], false);
    let unsigned_verify = bin(&[
        "verify",
        "--receipt",
        unsigned_path.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--issuer-public-key",
        &issuer,
    ]);
    assert_eq!(unsigned_verify.status.code(), Some(1));
    assert_eq!(stdout_json(&unsigned_verify)["ok"], false);
    let report = stdout_json(&out);
    assert_eq!(report["ok"], true);
    assert_eq!(report["verdict"], "verified-full-disclosure");
    assert_eq!(report["zero_knowledge"], false);
    assert_eq!(report["disclosures_verified"], 1);

    // Verification against the original proof: strongest honest mode.
    let out = bin(&[
        "verify",
        "--receipt",
        receipt.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--proof",
        proof.to_str().unwrap(),
        "--issuer-public-key",
        &issuer,
    ]);
    assert!(out.status.success());
    let report = stdout_json(&out);
    assert_eq!(report["verdict"], "verified-against-source");
    assert!(report["cryptographically_verified"]
        .as_array()
        .unwrap()
        .iter()
        .any(|line| line.as_str().unwrap().contains("source proof")));

    // Partial disclosure: claims about hidden records are explicitly trusted.
    let partial = dir.path().join("zk-receipt-partial.json");
    let seed = dir.path().join("seed.hex");
    fs::write(&seed, "11".repeat(32)).unwrap();
    let out = bin(&[
        "prove",
        "--proof",
        proof.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--out",
        partial.to_str().unwrap(),
        "--reveal",
        "none",
        "--salt-seed",
        seed.to_str().unwrap(),
        "--sign-key",
        issuer_seed(dir.path()).to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "prove failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = bin(&[
        "verify",
        "--receipt",
        partial.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--issuer-public-key",
        &issuer,
    ]);
    assert!(out.status.success());
    let report = stdout_json(&out);
    assert_eq!(report["verdict"], "verified-claims-trusted");
    assert!(report["trusted_issuer_claims"]
        .as_array()
        .unwrap()
        .iter()
        .any(|line| line.as_str().unwrap().contains("undisclosed")));
}

#[test]
fn tampered_receipt_and_wrong_policy_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let policy = write_policy(dir.path(), 1);
    let receipt = dir.path().join("zk-receipt.json");
    let proof = fixture();
    let out = bin(&[
        "prove",
        "--proof",
        proof.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--out",
        receipt.to_str().unwrap(),
        "--reveal",
        "all",
        "--sign-key",
        issuer_seed(dir.path()).to_str().unwrap(),
    ]);
    assert!(out.status.success());

    // Tamper with a disclosed record: the commitment no longer opens.
    let mut value: Value = serde_json::from_str(&fs::read_to_string(&receipt).unwrap()).unwrap();
    value["disclosures"][0]["record"]["label"] = Value::from("tampered label");
    let tampered = dir.path().join("tampered.json");
    fs::write(&tampered, serde_json::to_string_pretty(&value).unwrap()).unwrap();
    let out = bin(&[
        "verify",
        "--receipt",
        tampered.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--issuer-public-key",
        &issuer_public_hex(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report = stdout_json(&out);
    assert_eq!(report["ok"], false);
    assert_eq!(report["verdict"], "invalid");

    // A different policy (higher minimum) no longer matches policy_hash.
    let other_policy = write_policy(dir.path(), 2);
    let out = bin(&[
        "verify",
        "--receipt",
        receipt.to_str().unwrap(),
        "--policy",
        other_policy.to_str().unwrap(),
        "--issuer-public-key",
        &issuer_public_hex(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report = stdout_json(&out);
    assert_eq!(report["ok"], false);
    assert!(report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|check| check["id"] == "policy-hash" && check["ok"] == false));
}

#[test]
fn signed_receipt_pins_issuer() {
    let dir = tempfile::tempdir().unwrap();
    let policy = write_policy(dir.path(), 1);
    let receipt = dir.path().join("signed-receipt.json");
    let proof = fixture();
    let seed_path = dir.path().join("issuer.hex");
    fs::write(&seed_path, "22".repeat(32)).unwrap();
    let out = bin(&[
        "prove",
        "--proof",
        proof.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--out",
        receipt.to_str().unwrap(),
        "--reveal",
        "none",
        "--sign-key",
        seed_path.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "signed prove failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: Value = serde_json::from_str(&fs::read_to_string(&receipt).unwrap()).unwrap();
    assert_eq!(value["attestation"]["alg"], "ed25519");

    let signing = SigningKey::from_bytes(&[0x22u8; 32]);
    let public_hex = hex::encode(signing.verifying_key().to_bytes());

    let out = bin(&[
        "verify",
        "--receipt",
        receipt.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--issuer-public-key",
        &public_hex,
    ]);
    assert!(
        out.status.success(),
        "pinned verify failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let report = stdout_json(&out);
    assert_eq!(report["issuer"]["pinned"], true);
    assert_eq!(report["issuer"]["signature_valid"], true);

    let wrong = "00".repeat(32);
    let out = bin(&[
        "verify",
        "--receipt",
        receipt.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--issuer-public-key",
        &wrong,
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report = stdout_json(&out);
    assert_eq!(report["ok"], false);
}

#[test]
fn noncompliant_trace_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let policy = write_policy(dir.path(), 99);
    let receipt = dir.path().join("must-not-exist.json");
    let proof = fixture();
    let out = bin(&[
        "prove",
        "--proof",
        proof.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--out",
        receipt.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(!receipt.exists());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("refusing to issue"), "stderr: {stderr}");
}
