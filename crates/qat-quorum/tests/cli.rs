//! End-to-end tests for the `qat-quorum` binary.

use std::process::{Command, Output};

use qat_quorum::{
    demo_certificate, demo_policy, verify_quorum, QuorumCertificate, VerificationReport, Violation,
};
use tempfile::tempdir;

const NOW: i64 = 1_800_000_000;
const NOW_TEXT: &str = "1800000000";

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_qat-quorum"))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "expected success, got {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        text(&output.stdout),
        text(&output.stderr)
    );
}

#[test]
fn gen_demo_writes_cert_prints_json_and_verifies() {
    let dir = tempdir().unwrap();
    let out = dir.path().join("quorum-cert.json");
    let output = bin()
        .args([
            "--gen-demo",
            "--out",
            out.to_str().unwrap(),
            "--now",
            NOW_TEXT,
        ])
        .output()
        .unwrap();
    assert_success(&output);

    // stdout is one pure JSON certificate.
    let stdout_text = text(&output.stdout);
    let cert: QuorumCertificate = serde_json::from_str(&stdout_text).unwrap();
    let file_text = std::fs::read_to_string(&out).unwrap();
    let file_cert: QuorumCertificate = serde_json::from_str(&file_text).unwrap();
    assert_eq!(cert, file_cert);
    assert_eq!(cert.policy.k, 2);
    assert_eq!(cert.policy.n, 3);
    assert_eq!(cert.attestations.len(), 3);
    let ids: Vec<&str> = cert
        .attestations
        .iter()
        .map(|att| att.verifier_id.as_str())
        .collect();
    assert_eq!(ids, vec!["T0", "classifier", "critic"]);
    assert!(verify_quorum(&cert, &demo_policy(), NOW).valid);

    // The demo self-verification summary is on stderr; stdout stays JSON.
    let stderr = text(&output.stderr);
    assert!(stderr.contains("valid=true"), "stderr: {stderr}");
    assert!(stderr.contains("allow=3"), "stderr: {stderr}");
    assert!(stderr.contains("quorum-cert.json"), "stderr: {stderr}");

    // --verify reads the same file and emits a JSON report on stdout.
    let verify = bin()
        .args(["--verify", out.to_str().unwrap(), "--now", NOW_TEXT])
        .output()
        .unwrap();
    assert_success(&verify);
    let report: VerificationReport = serde_json::from_str(&text(&verify.stdout)).unwrap();
    assert!(report.valid);
    assert_eq!(report.allow_count, 3);
    assert!(report.violations.is_empty());
    assert!(text(&verify.stderr).contains("VALID 2-of-3"));
}

#[test]
fn verify_rejects_a_tampered_signature_with_exit_1() {
    let dir = tempdir().unwrap();
    let cert_path = dir.path().join("tampered.json");
    let mut cert = demo_certificate(NOW).certificate;
    cert.attestations[0].sig = "00".repeat(64);
    std::fs::write(&cert_path, serde_json::to_string_pretty(&cert).unwrap()).unwrap();
    let policy_path = dir.path().join("policy.json");
    std::fs::write(
        &policy_path,
        serde_json::to_string_pretty(&demo_policy()).unwrap(),
    )
    .unwrap();

    let output = bin()
        .args([
            "--verify",
            cert_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--now",
            NOW_TEXT,
        ])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        text(&output.stderr)
    );
    let report: VerificationReport = serde_json::from_str(&text(&output.stdout)).unwrap();
    assert!(!report.valid);
    assert!(report.has_code("invalid_signature"));
    // The other two attestations still count, but a bad signature poisons the
    // certificate regardless of the threshold.
    assert_eq!(report.allow_count, 2);
    assert_eq!(report.invalid_count, 1);
    assert_eq!(report.violations.len(), 1);
    assert!(report.violations.contains(&Violation::InvalidSignature {
        verifier_id: "T0".to_string()
    }));
    assert!(text(&output.stderr).contains("REJECTED"));
}

#[test]
fn verify_pins_the_trusted_policy() {
    let dir = tempdir().unwrap();
    let cert_path = dir.path().join("quorum-cert.json");
    let cert = demo_certificate(NOW).certificate;
    std::fs::write(&cert_path, serde_json::to_string_pretty(&cert).unwrap()).unwrap();

    let mut policy = demo_policy();
    policy.k = 3;
    let policy_path = dir.path().join("pinned-policy.json");
    std::fs::write(&policy_path, serde_json::to_string_pretty(&policy).unwrap()).unwrap();

    let output = bin()
        .args([
            "--verify",
            cert_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--now",
            NOW_TEXT,
        ])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        text(&output.stderr)
    );
    let report: VerificationReport = serde_json::from_str(&text(&output.stdout)).unwrap();
    assert!(!report.valid);
    assert_eq!(report.violations, vec![Violation::PolicyMismatch]);

    // With the matching policy verification succeeds.
    let good_policy_path = dir.path().join("good-policy.json");
    std::fs::write(
        &good_policy_path,
        serde_json::to_string_pretty(&demo_policy()).unwrap(),
    )
    .unwrap();
    let ok = bin()
        .args([
            "--verify",
            cert_path.to_str().unwrap(),
            "--policy",
            good_policy_path.to_str().unwrap(),
            "--now",
            NOW_TEXT,
        ])
        .output()
        .unwrap();
    assert_success(&ok);
    let report: VerificationReport = serde_json::from_str(&text(&ok.stdout)).unwrap();
    assert!(report.valid);
}

#[test]
fn verify_reports_expired_certificate_as_json_and_exit_1() {
    let dir = tempdir().unwrap();
    let cert_path = dir.path().join("quorum-cert.json");
    let cert = demo_certificate(NOW).certificate;
    std::fs::write(&cert_path, serde_json::to_string_pretty(&cert).unwrap()).unwrap();

    let expired_now = (NOW + demo_policy().ttl as i64).to_string();
    let output = bin()
        .args([
            "--verify",
            cert_path.to_str().unwrap(),
            "--now",
            &expired_now,
        ])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        text(&output.stderr)
    );
    let report: VerificationReport = serde_json::from_str(&text(&output.stdout)).unwrap();
    assert!(!report.valid);
    assert_eq!(report.allow_count, 0);
    assert_eq!(report.invalid_count, 3);
    assert!(report.has_code("attestation_expired"));
    assert!(report.has_code("insufficient_quorum"));
    assert!(text(&output.stderr).contains("EMBEDDED IN THE CERTIFICATE"));
}
