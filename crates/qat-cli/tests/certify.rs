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
    let (proof_path, ledger_key) = demo_proof(&dir);
    let report = dir.join("report.json");
    let home = dir.join("cert-home");
    let (code, stdout, stderr) = run(&[
        "certify",
        "issue",
        "--proof",
        &proof_path.to_string_lossy(),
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
    let proof_bytes = std::fs::read(&proof_path).unwrap();
    assert_eq!(
        value["payload"]["proof_blake3"].as_str().unwrap(),
        blake3::hash(&proof_bytes).to_hex().as_str()
    );
    assert!(!value["payload"]["proof_bundle_hash"]
        .as_str()
        .unwrap()
        .is_empty());
    assert!(!value["payload"]["proof_head"].as_str().unwrap().is_empty());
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

#[test]
fn certify_wargame_does_not_write_the_conformance_fixture() {
    let dir = std::env::temp_dir().join(format!("qat-certify-fixture-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (proof, ledger_key) = demo_proof(&dir);
    let fixture = repo_root().join("dist/wargame-v1.2.0.qat-proof");
    let before = std::fs::read(&fixture).ok();
    let report = dir.join("report.json");
    let home = dir.join("cert-home");
    let output = Command::new(qat())
        .current_dir(repo_root())
        .args([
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
            "--home",
            &home.to_string_lossy(),
            "--wargame-iterations",
            "4",
            "--out",
            &report.to_string_lossy(),
        ])
        .output()
        .expect("spawn qat");
    let code = output.status.code().unwrap_or(1);
    assert!(
        code == 1 || code == 2,
        "issue without --repo should not pass: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read(&fixture).ok(), before);
    assert!(home
        .join("certify-wargame")
        .join("wargame.qat-proof")
        .is_file());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn certify_key_is_owner_readable_only() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("qat-certify-key-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (proof, ledger_key) = demo_proof(&dir);
    let home = dir.join("cert-home");
    let key_path = home.join("keys").join("certify.ed25519");
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();
    std::fs::write(&key_path, format!("{}\n", "11".repeat(32))).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let report = dir.join("report.json");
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
        "--home",
        &home.to_string_lossy(),
        "--wargame-iterations",
        "4",
        "--out",
        &report.to_string_lossy(),
    ]);
    assert_eq!(code, 2, "expected incomplete: {stdout}\n{stderr}");
    let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let _ = std::fs::remove_dir_all(&dir);
}
