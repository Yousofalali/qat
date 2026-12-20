//! End-to-end tests for `qat certify issue` and `qat certify verify`.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn qat() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_qat"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(qat()).args(args).output().expect("spawn qat");
    (
        output.status.code().unwrap_or(1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn demo_proof(dir: &Path) -> (PathBuf, String) {
    let home = dir.join("home");
    let proof = dir.join("demo.qat-proof");
    let (code, stdout, stderr) = run(&[
        "demo",
        "--catch-escape",
        "--home",
        &home.to_string_lossy(),
        "--proof-out",
        &proof.to_string_lossy(),
    ]);
    assert_eq!(code, 0, "demo failed: {stdout}\n{stderr}");
    let raw = std::fs::read_to_string(&proof).expect("proof");
    let value: Value = serde_json::from_str(&raw).expect("proof json");
    let key = value["ledger_public_key"]
        .as_str()
        .expect("ledger key")
        .to_string();
    (proof, key)
}

#[test]
fn self_attested_report_verifies_offline_and_names_the_attestor() {
    let dir = std::env::temp_dir().join(format!("qat-certify-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (proof, ledger_key) = demo_proof(&dir);
    let report = dir.join("report.json");
    let home = dir.join("cert-home");
    let (code, stdout, stderr) = run(&[
        "certify",
        "issue",
        "--proof",
        &proof.to_string_lossy(),
        "--public-key",
        &ledger_key,
        "--attestation",
        "self",
        "--attestor",
        "Example Operator",
        "--subject",
        "demo deployment",
        "--repo",
        &repo_root().to_string_lossy(),
        "--wargame-iterations",
        "8",
        "--home",
        &home.to_string_lossy(),
        "--out",
        &report.to_string_lossy(),
    ]);
    assert!(
        code == 0 || code == 1,
        "issue failed unexpectedly: {stdout}\n{stderr}"
    );
    let value: Value = serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(value["payload"]["attestation_kind"], "self");
    let checks = value["payload"]["checks"].as_array().expect("checks");
    let proof = checks
        .iter()
        .find(|check| check["id"] == "proof-pinned-verify")
        .expect("proof check");
    assert_eq!(proof["status"], "pass");
    let conformance = checks
        .iter()
        .find(|check| check["id"] == "conformance-suite")
        .expect("conformance check");
    assert_ne!(conformance["status"], "not_run");
    let overall = value["payload"]["overall"].as_str().unwrap();
    if conformance["status"] == "pass" {
        assert_eq!(overall, "pass");
        assert_eq!(code, 0);
    } else {
        assert_eq!(overall, "fail");
        assert_eq!(code, 1);
    }
    assert!(value["payload"]["attestation_statement"]
        .as_str()
        .unwrap()
        .contains("Self-attestation"));
    let attestor_key = value["attestor_public_key"].as_str().unwrap().to_string();

    let (code, stdout, stderr) = run(&[
        "certify",
        "verify",
        "--report",
        &report.to_string_lossy(),
        "--public-key",
        &attestor_key,
    ]);
    assert_eq!(code, 0, "verify failed: {stdout}\n{stderr}");
    assert!(stdout.contains("PASSED"));
    assert!(stdout.contains("self"));

    let mut tampered = value.clone();
    tampered["payload"]["attestation_kind"] = Value::String("third-party".into());
    let tampered_path = dir.join("tampered.json");
    std::fs::write(
        &tampered_path,
        serde_json::to_vec_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let (code, _, stderr) = run(&[
        "certify",
        "verify",
        "--report",
        &tampered_path.to_string_lossy(),
        "--public-key",
        &attestor_key,
    ]);
    assert_ne!(code, 0, "tampered report must fail");
    assert!(stderr.contains("signature does not verify"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn third_party_report_is_labelled_as_an_outside_assessment() {
    let dir = std::env::temp_dir().join(format!("qat-certify-third-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (proof, ledger_key) = demo_proof(&dir);
    let report = dir.join("report.json");
    let (code, stdout, stderr) = run(&[
        "certify",
        "issue",
        "--proof",
        &proof.to_string_lossy(),
        "--public-key",
        &ledger_key,
        "--attestation",
        "third-party",
        "--attestor",
        "Example Assessor",
        "--subject",
        "demo deployment",
        "--home",
        &dir.join("cert-home").to_string_lossy(),
        "--wargame-iterations",
        "4",
        "--out",
        &report.to_string_lossy(),
    ]);
    // No --repo, so conformance is not_run and overall cannot be pass.
    assert_eq!(code, 2, "expected incomplete: {stdout}\n{stderr}");
    let value: Value = serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(value["payload"]["attestation_kind"], "third-party");
    assert_eq!(value["payload"]["overall"], "incomplete");
    assert!(value["payload"]["attestation_statement"]
        .as_str()
        .unwrap()
        .contains("Outside assessment"));
    let (code, stdout, stderr) = run(&["certify", "verify", "--report", &report.to_string_lossy()]);
    assert_eq!(
        code, 0,
        "incomplete report should still verify: {stdout}\n{stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn issue_without_a_matching_pin_does_not_pass() {
    let dir = std::env::temp_dir().join(format!("qat-certify-pin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (proof, _) = demo_proof(&dir);
    let report = dir.join("report.json");
    let (code, stdout, stderr) = run(&[
        "certify",
        "issue",
        "--proof",
        &proof.to_string_lossy(),
        "--public-key",
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "--attestation",
        "self",
        "--attestor",
        "Example Operator",
        "--subject",
        "demo deployment",
        "--home",
        &dir.join("cert-home").to_string_lossy(),
        "--wargame-iterations",
        "4",
        "--out",
        &report.to_string_lossy(),
    ]);
    assert_eq!(code, 1, "wrong pin must fail: {stdout}\n{stderr}");
    let value: Value = serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(value["payload"]["overall"], "fail");
    let _ = std::fs::remove_dir_all(&dir);
}
