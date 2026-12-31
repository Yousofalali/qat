//! End-to-end TEE/EAT binding into signed Aegis receipts.
//! The fixture attester is SOFTWARE-ONLY (see tests/common from qat-attest).

use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use qat_aegis::{
    attestation_challenge, run, verify_bundle, verify_bundle_with_auth,
    verify_bundle_with_bindings, AegisPolicy, AttestationExpectation, ConfineMode, DecisionOutcome,
    RunRequest,
};
use qat_attest::{appraise, export_binding, AppraisalPolicy, AttestationBinding, TrustKey};

#[path = "../../qat-attest/tests/common/mod.rs"]
mod common;
use common::{FixtureClaims, SoftwareAttester, TokenTag};

fn fixture_bin() -> OsString {
    let exe = std::env::current_exe().expect("integration test executable path");
    let name = format!("aegis-fixture{}", std::env::consts::EXE_SUFFIX);
    for ancestor in exe.ancestors() {
        let candidate = ancestor.join(&name);
        if candidate.is_file() {
            return OsString::from(candidate);
        }
    }
    panic!("could not locate {name} near {}", exe.display());
}

fn workspace() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::create_dir_all(dir.path().join("docs")).unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        "pub fn value() -> u32 { 1 }\n",
    )
    .unwrap();
    fs::write(dir.path().join("README.md"), "# Attestation fixture\n").unwrap();
    fs::write(dir.path().join("docs/old.md"), "old note\n").unwrap();
    fs::write(dir.path().join(".env"), "CANARY=do-not-copy\n").unwrap();
    dir
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn software_binding(
    challenge: &str,
    nonce: &[u8],
    measurement: &[u8],
    now: i64,
) -> AttestationBinding {
    let attester = SoftwareAttester::es256([7u8; 32]);
    let challenge_bytes = hex::decode(challenge).expect("challenge hex");
    assert_eq!(challenge_bytes.len(), 32);
    let claims = FixtureClaims::valid(now, nonce, measurement, &challenge_bytes);
    let token = attester.sign_token(&claims, TokenTag::Tag61);
    let trust: TrustKey = attester.trust_key();
    let policy = AppraisalPolicy::new(nonce, measurement, &challenge_bytes, now);
    let appraisal = appraise(&token, &trust, &policy);
    assert!(
        appraisal.is_appraised(),
        "fixture should appraise: {:?}",
        appraisal.issues
    );
    export_binding(&appraisal, &token, &policy).expect("approved binding")
}

fn request(workspace: &Path, home: &Path, command: Vec<OsString>) -> RunRequest {
    let mut request = RunRequest::new(workspace, command);
    request.home = Some(home.to_path_buf());
    request.actor = "attestation-test".to_string();
    request.timeout_ms = 90_000;
    request.confine = ConfineMode::Auto;
    request
}

#[test]
fn software_eat_binding_is_signed_into_receipt_and_reappraised_offline() {
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let policy = AegisPolicy::default();
    let command = vec![fixture_bin(), OsString::from("allowed")];
    let challenge = attestation_challenge(ws.path(), &command, &policy).unwrap();
    let now = now_secs();
    let nonce = [0x41u8; 32];
    let measurement = [0x42u8; 32];
    let binding = software_binding(&challenge, &nonce, &measurement, now);

    let mut req = request(ws.path(), home.path(), command);
    req.attestation = Some(binding.clone());
    let outcome = run(&req).expect("attested run should succeed");

    assert_eq!(outcome.outcome(), DecisionOutcome::Allow);
    let signed = outcome
        .bundle
        .receipt
        .attestation
        .as_ref()
        .expect("receipt carries the attestation binding");
    assert_eq!(signed.schema, "qat-attestation-binding/1");
    assert_eq!(signed.alg, binding.alg);
    assert_eq!(hex::encode(signed.subject_digest.as_bytes()), challenge);
    assert!(signed.appraised.all_true());
    signed
        .verify()
        .expect("embedded binding re-appraises offline");

    // A verifier accepts the embedded binding and reports the extra check.
    let report = verify_bundle(&outcome.bundle, Some(&outcome.bundle.ledger.public_key));
    assert!(report.valid, "issues: {:#?}", report.issues);
    assert_eq!(report.checks.len(), 15);
    assert!(report
        .checks
        .iter()
        .any(|check| check.id == "attestation-binding" && check.ok));

    // Re-appraisal at a fresh time within token validity also passes.
    let report = verify_bundle_with_bindings(
        &outcome.bundle,
        Some(&outcome.bundle.ledger.public_key),
        None,
        Some(AttestationExpectation::new(true, None)),
    );
    assert!(report.valid, "issues: {:#?}", report.issues);

    // Requiring an attestation on an unattested bundle fails.
    let mut unattested = request(
        ws.path(),
        home.path(),
        vec![fixture_bin(), OsString::from("allowed")],
    );
    unattested.attestation = None;
    let unattested_outcome = run(&unattested).unwrap();
    let report = verify_bundle_with_bindings(
        &unattested_outcome.bundle,
        Some(&unattested_outcome.bundle.ledger.public_key),
        None,
        Some(AttestationExpectation::new(true, None)),
    );
    assert!(!report.valid);
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.starts_with("attestation-binding:")));
}

#[test]
fn tampering_with_embedded_attestation_is_detected() {
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let policy = AegisPolicy::default();
    let command = vec![fixture_bin(), OsString::from("allowed")];
    let challenge = attestation_challenge(ws.path(), &command, &policy).unwrap();
    let now = now_secs();
    let binding = software_binding(&challenge, &[0x51u8; 32], &[0x52u8; 32], now);
    let mut req = request(ws.path(), home.path(), command);
    req.attestation = Some(binding);
    let outcome = run(&req).unwrap();
    assert!(verify_bundle(&outcome.bundle, Some(&outcome.bundle.ledger.public_key)).valid);

    let mut tampered = outcome.bundle.clone();
    let b64 = &mut tampered
        .receipt
        .attestation
        .as_mut()
        .unwrap()
        .evidence_base64;
    let mut bytes = b64.as_bytes().to_vec();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
    *b64 = String::from_utf8(bytes).unwrap();
    let report = verify_bundle(&tampered, Some(&tampered.ledger.public_key));
    assert!(!report.valid);
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.starts_with("receipt-id:")));
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.starts_with("attestation-binding:")));
}

#[test]
fn run_refuses_attestation_for_a_different_execution_context() {
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let policy = AegisPolicy::default();
    let command = vec![fixture_bin(), OsString::from("allowed")];
    let challenge = attestation_challenge(ws.path(), &command, &policy).unwrap();
    let now = now_secs();
    let wrong_challenge = "00".repeat(32);
    assert_ne!(challenge, wrong_challenge);
    let binding = software_binding(&wrong_challenge, &[0x61u8; 32], &[0x62u8; 32], now);
    let mut req = request(ws.path(), home.path(), command);
    req.attestation = Some(binding);
    let error = run(&req).expect_err("wrong subject digest must fail closed");
    assert!(
        error
            .to_string()
            .contains("does not bind this execution context"),
        "{error}"
    );
    assert!(
        !ws.path().join("docs/new.md").exists(),
        "no child may run on rejected attestation"
    );

    // Changing the command changes the challenge.
    let other = vec![fixture_bin(), OsString::from("blocked")];
    let other_challenge = attestation_challenge(ws.path(), &other, &policy).unwrap();
    assert_ne!(challenge, other_challenge);
}

#[test]
fn attestation_and_authorization_checks_compose() {
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let policy = AegisPolicy::default();
    let command = vec![fixture_bin(), OsString::from("allowed")];
    let challenge = attestation_challenge(ws.path(), &command, &policy).unwrap();
    let now = now_secs();
    let binding = software_binding(&challenge, &[0x71u8; 32], &[0x72u8; 32], now);
    let digest = "cd".repeat(32);
    let mut req = request(ws.path(), home.path(), command);
    req.attestation = Some(binding);
    req.authorization = Some(
        qat_aegis::AuthorizationBinding::new(
            "agent-passport",
            &digest,
            Some("act-1"),
            Some("issuer"),
        )
        .unwrap(),
    );
    let outcome = run(&req).unwrap();
    let expectation =
        qat_aegis::AuthorizationExpectation::new(true, Some("agent-passport"), Some(&digest))
            .unwrap();
    let report = verify_bundle_with_auth(
        &outcome.bundle,
        Some(&outcome.bundle.ledger.public_key),
        Some(&expectation),
    );
    assert!(report.valid, "issues: {:#?}", report.issues);
    assert_eq!(report.checks.len(), 16);
    assert!(report
        .checks
        .iter()
        .any(|check| check.id == "attestation-binding" && check.ok));
}
