//! CLI integration test using the real compiled `qat-attest` binary and
//! SOFTWARE TEST ATTESTER fixtures only (NOT hardware TEE).

mod common;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use common::*;
use qat_attest::sha256_hex;
use serde_json::Value;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_qat-attest")
}

fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after Unix epoch")
            .as_secs(),
    )
    .unwrap()
}

#[test]
fn cli_verify_bind_and_reject_use_real_binary() {
    let now = now();
    let (claims, _, _, _) = valid_fixture(now);
    let attester = SoftwareAttester::es256([0x55; 32]);
    let token = attester.sign_token(&claims, TokenTag::Tag61Tag18);

    let temp = tempfile::tempdir().unwrap();
    let token_path = temp.path().join("eat.cbor");
    let key_path = temp.path().join("trust-key.hex");
    fs::write(&token_path, &token).unwrap();
    fs::write(&key_path, format!("{}\n", attester.public_key_hex())).unwrap();

    let nonce_hex = hex::encode(&claims.nonce);
    let measurement_hex = hex::encode(&claims.measurement);
    let subject_digest_hex = hex::encode(&claims.subject_digest);

    // verify --json against a trust-key file, requiring secure debug state.
    let verify = Command::new(bin())
        .arg("verify")
        .arg("--token")
        .arg(&token_path)
        .arg("--trust-key")
        .arg(&key_path)
        .arg("--algorithm")
        .arg("es256")
        .arg("--expect-nonce")
        .arg(&nonce_hex)
        .arg("--expect-measurement")
        .arg(&measurement_hex)
        .arg("--expect-subject-digest")
        .arg(&subject_digest_hex)
        .arg("--require-secure")
        .arg("--json")
        .output()
        .expect("run qat-attest verify");
    assert!(
        verify.status.success(),
        "verify failed: {:?} stderr={}",
        verify.status.code(),
        String::from_utf8_lossy(&verify.stderr)
    );
    let stdout = String::from_utf8(verify.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "compact JSON is one line");
    assert!(stdout.ends_with('\n'));
    let stdout_trimmed = stdout.trim_end_matches('\n');
    let appraisal: Value = serde_json::from_str(stdout_trimmed).unwrap();
    assert_eq!(appraisal["schema"], "qat-eat-appraisal/1");
    assert_eq!(appraisal["verdict"], "APPRAISED");
    assert_eq!(appraisal["algorithm"], "es256");
    assert_eq!(appraisal["signature_valid"], true);
    assert_eq!(appraisal["nonce_matches"], true);
    assert_eq!(appraisal["measurement_matches"], true);
    assert_eq!(appraisal["subject_digest_matches"], true);
    assert_eq!(appraisal["time_valid"], true);
    assert_eq!(appraisal["debug_disabled"], true);
    assert_eq!(appraisal["issues"], serde_json::json!([]));
    assert_eq!(appraisal["claims"]["nonce"], nonce_hex);
    assert_eq!(appraisal["claims"]["dbgstat"], 2);
    assert_eq!(appraisal["evidence_sha256"], sha256_hex(&token));

    // bind with trust-key passed as inline hex emits qat-attestation-binding/1.
    let bind = Command::new(bin())
        .arg("bind")
        .arg("--token")
        .arg(&token_path)
        .arg("--trust-key")
        .arg(attester.public_key_hex())
        .arg("--algorithm")
        .arg("es256")
        .arg("--expect-nonce")
        .arg(&nonce_hex)
        .arg("--expect-measurement")
        .arg(&measurement_hex)
        .arg("--expect-subject-digest")
        .arg(&subject_digest_hex)
        .arg("--require-secure")
        .output()
        .expect("run qat-attest bind");
    assert!(
        bind.status.success(),
        "bind failed: {:?} stderr={}",
        bind.status.code(),
        String::from_utf8_lossy(&bind.stderr)
    );
    let bind_stdout = String::from_utf8(bind.stdout).unwrap();
    let binding: Value = serde_json::from_str(bind_stdout.trim_end()).unwrap();
    assert_eq!(binding["schema"], "qat-attestation-binding/1");
    assert_eq!(binding["evidence_format"], "cose-sign1-cwt");
    assert_eq!(binding["evidence_base64"], STANDARD.encode(&token));
    assert_eq!(binding["alg"], "es256");
    assert_eq!(binding["evidence_sha256"], sha256_hex(&token));
    assert_eq!(binding["nonce"], nonce_hex);
    assert_eq!(binding["expected_nonce"], nonce_hex);
    assert_eq!(binding["expected_measurement"], measurement_hex);
    assert_eq!(binding["expected_subject_digest"], subject_digest_hex);
    assert_eq!(binding["measurement"], measurement_hex);
    assert_eq!(binding["subject_digest"], subject_digest_hex);
    assert_eq!(binding["require_secure"], true);
    assert_eq!(binding["appraisal"]["schema"], "qat-eat-appraisal/1");
    assert_eq!(binding["appraisal"]["verdict"], "APPRAISED");
    assert_eq!(binding["appraised"]["signature_valid"], true);
    assert_eq!(binding["appraised"]["debug_disabled"], true);
    assert_eq!(binding["appraiser_version"], qat_attest::APPRAISER_VERSION);
    assert_eq!(
        binding["appraisal_digest"],
        sha256_hex(stdout_trimmed.as_bytes())
    );

    // verify-binding works offline from the binding file alone: default
    // re-appraises at the embedded evaluation time.
    let binding_path = temp.path().join("binding.json");
    fs::write(&binding_path, bind_stdout.as_bytes()).unwrap();
    let verify_binding = Command::new(bin())
        .arg("verify-binding")
        .arg("--binding")
        .arg(&binding_path)
        .output()
        .expect("run qat-attest verify-binding");
    assert!(
        verify_binding.status.success(),
        "verify-binding failed: {:?} stderr={}",
        verify_binding.status.code(),
        String::from_utf8_lossy(&verify_binding.stderr)
    );
    let report: Value =
        serde_json::from_str(String::from_utf8(verify_binding.stdout).unwrap().trim_end()).unwrap();
    assert_eq!(report["schema"], "qat-attestation-binding-verification/1");
    assert_eq!(report["valid"], true);
    assert_eq!(report["time_basis"], "embedded");
    assert_eq!(
        report["reappraised_at_unix_secs"],
        binding["evaluated_at_unix_secs"]
    );
    assert_eq!(
        report["binding_appraisal_digest"],
        binding["appraisal_digest"]
    );
    assert_eq!(report["reappraisal_digest"], binding["appraisal_digest"]);
    assert_eq!(report["appraisal"]["verdict"], "APPRAISED");
    assert_eq!(report["appraisal"]["evidence_sha256"], sha256_hex(&token));
    assert_eq!(report["appraisal"]["claims"]["nonce"], nonce_hex);

    // --fresh re-appraises at the current system clock (fixture is valid for
    // one hour from now).
    let fresh = Command::new(bin())
        .arg("verify-binding")
        .arg("--binding")
        .arg(&binding_path)
        .arg("--fresh")
        .output()
        .expect("run qat-attest verify-binding --fresh");
    assert!(
        fresh.status.success(),
        "verify-binding --fresh failed: {:?} stderr={}",
        fresh.status.code(),
        String::from_utf8_lossy(&fresh.stderr)
    );
    let fresh_report: Value =
        serde_json::from_str(String::from_utf8(fresh.stdout).unwrap().trim_end()).unwrap();
    assert_eq!(fresh_report["time_basis"], "fresh");
    assert_eq!(fresh_report["appraisal"]["verdict"], "APPRAISED");
    assert!(fresh_report["reappraised_at_unix_secs"].as_i64().unwrap() >= now);

    // Re-appraising later after expiry rejects with exit code 1.
    let expired = Command::new(bin())
        .arg("verify-binding")
        .arg("--binding")
        .arg(&binding_path)
        .arg("--at")
        .arg((now + 4000).to_string())
        .output()
        .expect("run qat-attest verify-binding --at after expiry");
    assert_eq!(expired.status.code(), Some(1));
    assert!(expired.stdout.is_empty());
    assert!(String::from_utf8(expired.stderr)
        .unwrap()
        .contains("TOKEN_EXPIRED"));

    // A tampered embedded expected_nonce is rejected without the token file.
    let mut tampered_binding: Value = binding.clone();
    tampered_binding["expected_nonce"] = serde_json::json!("77".repeat(32));
    let tampered_path = temp.path().join("binding-tampered.json");
    fs::write(&tampered_path, tampered_binding.to_string()).unwrap();
    let tampered_verify = Command::new(bin())
        .arg("verify-binding")
        .arg("--binding")
        .arg(&tampered_path)
        .output()
        .expect("run qat-attest verify-binding on tampered binding");
    assert_eq!(tampered_verify.status.code(), Some(1));
    assert!(tampered_verify.stdout.is_empty());
    assert!(String::from_utf8(tampered_verify.stderr)
        .unwrap()
        .contains("mismatch"));

    // Wrong nonce: typed REJECTED JSON on stdout and exit code 1.
    let wrong_nonce = Command::new(bin())
        .arg("verify")
        .arg("--token")
        .arg(&token_path)
        .arg("--trust-key")
        .arg(&key_path)
        .arg("--algorithm")
        .arg("es256")
        .arg("--expect-nonce")
        .arg("77".repeat(32))
        .arg("--expect-measurement")
        .arg(&measurement_hex)
        .arg("--expect-subject-digest")
        .arg(&subject_digest_hex)
        .arg("--json")
        .output()
        .expect("run qat-attest verify with wrong nonce");
    assert_eq!(wrong_nonce.status.code(), Some(1));
    let rejected: Value =
        serde_json::from_str(String::from_utf8(wrong_nonce.stdout).unwrap().trim_end()).unwrap();
    assert_eq!(rejected["verdict"], "REJECTED");
    assert_eq!(rejected["nonce_matches"], false);
    assert_eq!(rejected["signature_valid"], true);
    assert!(rejected["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|issue| issue["code"] == "NONCE_MISMATCH"));

    // Rejected appraisal must not emit a binding.
    let rejected_bind = Command::new(bin())
        .arg("bind")
        .arg("--token")
        .arg(&token_path)
        .arg("--trust-key")
        .arg(&key_path)
        .arg("--algorithm")
        .arg("es256")
        .arg("--expect-nonce")
        .arg(&nonce_hex)
        .arg("--expect-measurement")
        .arg("77".repeat(32))
        .arg("--expect-subject-digest")
        .arg(&subject_digest_hex)
        .output()
        .expect("run qat-attest bind with wrong measurement");
    assert_eq!(rejected_bind.status.code(), Some(1));
    assert!(rejected_bind.stdout.is_empty());
    let stderr = String::from_utf8(rejected_bind.stderr).unwrap();
    let rejected_from_stderr: Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(rejected_from_stderr["verdict"], "REJECTED");
    assert_eq!(rejected_from_stderr["measurement_matches"], false);
    assert!(rejected_from_stderr["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|issue| issue["code"] == "MEASUREMENT_MISMATCH"));
}
