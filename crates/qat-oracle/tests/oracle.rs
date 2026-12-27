//! In-process integration tests for the QAT Oracle receipts and verification.

use std::fs;

use ed25519_dalek::SigningKey;
use qat_oracle::{
    action_digest, build_request, build_response, canonical_json, context_digest, create_request,
    generate_signing_key, known_check_names, now_unix, public_key_hex, respond_request, sha256_hex,
    status_report, verify_receipt, verify_request_only, verify_stored, verifying_key_hex, Decision,
    Escalation, KeyPins, OperatorStatement, OracleError, OracleHome, Request, Response, Risk,
    VerificationReport, DISCLAIMER_PINNED, DISCLAIMER_SELF_CONSISTENT, ORACLE_QUEUE,
    REQUEST_SCHEMA, RESPONSE_SCHEMA,
};
use serde_json::{json, Value};
use tempfile::TempDir;

const T0: i64 = 1_800_000_000;

fn setup() -> (TempDir, OracleHome, KeyPins) {
    let dir = tempfile::tempdir().unwrap();
    let home = OracleHome::new(dir.path());
    home.init().unwrap();
    let pins = KeyPins::Pinned(home.pinned_keys().unwrap());
    (dir, home, pins)
}

fn escalation() -> Escalation {
    Escalation::new(
        "Deploy build 123 to bench-os?",
        json!({"kind": "deploy", "build": 123, "target": "bench-os"}),
        Risk::R2,
    )
    .context(json!({"env": "bench", "ticket": "QAT-123"}))
    .ttl_seconds(300)
    .requester("agent:test")
}

fn approved() -> OperatorStatement {
    OperatorStatement::new(
        Decision::Approved,
        "Dana",
        "bench owner",
        "Reviewed build 123 and the deploy window.",
    )
}

fn denied() -> OperatorStatement {
    OperatorStatement::new(
        Decision::Denied,
        "Dana",
        "bench owner",
        "Build 123 has not passed the bench check.",
    )
}

fn make_request(home: &OracleHome, t0: i64) -> Request {
    create_request(home, escalation(), t0).unwrap()
}

fn signed_response(home: &OracleHome, request: &Request, at: i64) -> Response {
    let operator = home.load_operator_key().unwrap();
    build_response(request, &approved(), at, &operator).unwrap()
}

fn check<'a>(report: &'a VerificationReport, name: &str) -> &'a qat_oracle::Check {
    report
        .checks
        .iter()
        .find(|check| check.name == name)
        .unwrap_or_else(|| {
            panic!(
                "missing check {name}; present: {:?}",
                report
                    .checks
                    .iter()
                    .map(|check| &check.name)
                    .collect::<Vec<_>>()
            )
        })
}

fn codes(report: &VerificationReport) -> Vec<&str> {
    report
        .issues
        .iter()
        .map(|issue| issue.code.as_str())
        .collect()
}

fn assert_issue(report: &VerificationReport, code: &str) {
    assert!(
        report.issues.iter().any(|issue| issue.code == code),
        "expected issue {code}, got {:?}",
        codes(report)
    );
}

fn seed_hex(path: &std::path::Path) -> String {
    fs::read_to_string(path).unwrap().trim().to_string()
}

#[test]
fn request_response_roundtrip_verifies_offline_with_pins() {
    let (_dir, home, pins) = setup();
    let service_public = home.service_public_key().unwrap();
    let operator_public = home.operator_public_key().unwrap();
    let service_seed = seed_hex(&home.service_key_path());
    let operator_seed = seed_hex(&home.operator_key_path());
    assert_ne!(service_seed, operator_seed);
    assert_ne!(
        verifying_key_hex(&service_public),
        verifying_key_hex(&operator_public)
    );

    let request = make_request(&home, T0);
    assert_eq!(request.schema, REQUEST_SCHEMA);
    assert_eq!(request.queue, ORACLE_QUEUE);
    assert_eq!(request.risk, Risk::R2);
    assert_eq!(request.created_at, T0);
    assert_eq!(request.expires_at, T0 + 300);
    assert_eq!(request.action_digest, action_digest(&request.action));
    assert_eq!(request.context_digest, context_digest(&request.context));
    assert_eq!(request.service_key, verifying_key_hex(&service_public));
    assert!(request.verify_signature().is_ok());
    let request_path = home.request_path(&request.request_id).unwrap();
    assert!(request_path.is_file());
    let request_text = fs::read_to_string(&request_path).unwrap();
    assert!(
        !request_text.contains(&service_seed),
        "request must not leak the seed"
    );
    assert!(
        !request_text.contains(&operator_seed),
        "request must not leak the seed"
    );

    let response = respond_request(&home, &request, &approved(), &service_public, T0 + 5).unwrap();
    assert_eq!(response.schema, RESPONSE_SCHEMA);
    assert_eq!(response.request_id, request.request_id);
    assert_eq!(response.request_digest, request.digest());
    assert_eq!(response.action_digest, request.action_digest);
    assert_eq!(response.decision, Decision::Approved);
    assert_eq!(response.operator_name, "Dana");
    assert_eq!(response.operator_role, "bench owner");
    assert_eq!(response.reason, "Reviewed build 123 and the deploy window.");
    assert_eq!(response.decided_at, T0 + 5);
    assert_eq!(response.operator_key, verifying_key_hex(&operator_public));
    assert!(response.verify_signature().is_ok());
    let response_path = home.response_path(&request.request_id).unwrap();
    assert!(response_path.is_file());
    let response_text = fs::read_to_string(&response_path).unwrap();
    assert!(!response_text.contains(&service_seed));
    assert!(!response_text.contains(&operator_seed));

    let report = verify_receipt(&request, &response, &pins, T0 + 10);
    assert!(report.valid, "unexpected issues: {:?}", report.issues);
    assert!(report.pinned);
    assert_eq!(report.verification_mode, "pinned");
    assert_eq!(report.decision.as_deref(), Some("approved"));
    assert!(report.response_present);
    assert!(!report.expired);
    assert!(report.issues.is_empty());
    assert_eq!(report.request_digest, request.digest());
    assert_eq!(
        report.request_service_key,
        verifying_key_hex(&service_public)
    );
    assert_eq!(
        report.response_operator_key.as_deref(),
        Some(verifying_key_hex(&operator_public).as_str())
    );
    assert_eq!(report.disclaimer, DISCLAIMER_PINNED);
    let names: Vec<&str> = report
        .checks
        .iter()
        .map(|check| check.name.as_str())
        .collect();
    let known = known_check_names();
    assert_eq!(names.len(), known.len());
    for name in &names {
        assert!(known.contains(name), "unknown check name {name}");
    }
    assert!(report.checks.iter().all(|check| check.passed));

    // The same receipts verify offline from explicit files, without a home.
    let offline_request = qat_oracle::load_request_file(&request_path).unwrap();
    let offline_response = qat_oracle::load_response_file(&response_path).unwrap();
    let offline = verify_receipt(&offline_request, &offline_response, &pins, T0 + 10);
    assert!(offline.valid);

    // Self-consistent mode verifies but is explicitly labelled unpinned.
    let self_report = verify_receipt(&request, &response, &KeyPins::SelfConsistent, T0 + 10);
    assert!(self_report.valid);
    assert!(!self_report.pinned);
    assert_eq!(self_report.verification_mode, "self-consistent");
    assert_eq!(self_report.disclaimer, DISCLAIMER_SELF_CONSISTENT);
    assert!(self_report.pinned_service_key.is_none());
    assert!(!self_report
        .checks
        .iter()
        .any(|check| check.name == "service_key_pin"));
    assert!(!self_report
        .checks
        .iter()
        .any(|check| check.name == "operator_key_pin"));

    // Stored verification by id.
    let stored = verify_stored(&home, &request.request_id, &pins, T0 + 10).unwrap();
    assert!(stored.valid);
    assert_eq!(stored.decision.as_deref(), Some("approved"));
}

#[test]
fn independent_preimages_match_the_documented_construction() {
    let service_key = SigningKey::from_bytes(&[7u8; 32]);
    let operator_key = SigningKey::from_bytes(&[9u8; 32]);
    let request_id = "req-0123456789abcdef0123456789abcdef";
    let request = build_request(request_id, &escalation(), T0, &service_key).unwrap();

    // Action/context digests, computed here independently of the library helpers.
    let action = format!(
        "sha256:{}",
        sha256_hex(format!("qat-oracle.action/1\n{}", canonical_json(&request.action)).as_bytes())
    );
    let context = format!(
        "sha256:{}",
        sha256_hex(
            format!("qat-oracle.context/1\n{}", canonical_json(&request.context)).as_bytes()
        )
    );
    assert_eq!(request.action_digest, action);
    assert_eq!(request.context_digest, context);

    // Request signature preimage: schema domain + canonical unsigned JSON.
    let mut unsigned = serde_json::to_value(&request).unwrap();
    unsigned.as_object_mut().unwrap().remove("signature");
    let expected_message = format!("qat-oracle.request/1\n{}", canonical_json(&unsigned));
    assert_eq!(request.signing_bytes(), expected_message.as_bytes());
    let signature =
        ed25519_dalek::Signature::from_slice(&hex::decode(&request.signature).unwrap()).unwrap();
    service_key
        .verifying_key()
        .verify_strict(expected_message.as_bytes(), &signature)
        .expect("request signature must verify with raw ed25519-dalek");

    let response = build_response(&request, &approved(), T0 + 1, &operator_key).unwrap();
    let mut unsigned_response = serde_json::to_value(&response).unwrap();
    unsigned_response
        .as_object_mut()
        .unwrap()
        .remove("signature");
    let expected_response_message = format!(
        "qat-oracle.response/1\n{}",
        canonical_json(&unsigned_response)
    );
    assert_eq!(
        response.signing_bytes(),
        expected_response_message.as_bytes()
    );
    let response_signature =
        ed25519_dalek::Signature::from_slice(&hex::decode(&response.signature).unwrap()).unwrap();
    operator_key
        .verifying_key()
        .verify_strict(expected_response_message.as_bytes(), &response_signature)
        .expect("response signature must verify with raw ed25519-dalek");

    // Request digest: full signed request, including its signature.
    let expected_digest = format!(
        "sha256:{}",
        sha256_hex(
            format!(
                "qat-oracle.request-doc/1\n{}",
                canonical_json(&serde_json::to_value(&request).unwrap())
            )
            .as_bytes()
        )
    );
    assert_eq!(request.digest(), expected_digest);
    assert_eq!(response.request_digest, expected_digest);
}

#[test]
fn wrong_operator_key_pin_is_rejected() {
    let (_dir, home, pins) = setup();
    let request = make_request(&home, T0);
    let attacker_operator = generate_signing_key();
    let response = build_response(&request, &approved(), T0 + 5, &attacker_operator).unwrap();

    // Internally consistent with the embedded attacker key...
    let self_report = verify_receipt(&request, &response, &KeyPins::SelfConsistent, T0 + 10);
    assert!(self_report.valid, "{:?}", self_report.issues);

    // ...but rejected when the expected operator key is pinned.
    let report = verify_receipt(&request, &response, &pins, T0 + 10);
    assert!(!report.valid);
    assert_issue(&report, "operator_key_pin_mismatch");
    assert!(check(&report, "response_signature").passed);
    assert!(!check(&report, "operator_key_pin").passed);
    assert!(report.decision.is_none());
    assert!(report.response_operator_key.is_some());
}

#[test]
fn wrong_service_key_pin_and_operator_key_on_request_are_rejected() {
    let (_dir, home, pins) = setup();
    let request = make_request(&home, T0);
    let response = signed_response(&home, &request, T0 + 5);
    let attacker_service = generate_signing_key();
    let wrong_service_pins = KeyPins::pinned(
        &public_key_hex(&attacker_service),
        &verifying_key_hex(&home.operator_public_key().unwrap()),
    )
    .unwrap();
    let report = verify_receipt(&request, &response, &wrong_service_pins, T0 + 10);
    assert!(!report.valid);
    assert_issue(&report, "service_key_pin_mismatch");
    assert!(check(&report, "request_signature").passed);
    assert!(report.decision.is_none());

    // A request signed by the operator key is not a valid request-service receipt.
    let operator_key = home.load_operator_key().unwrap();
    let role_confused = build_request(
        "req-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        &escalation(),
        T0,
        &operator_key,
    )
    .unwrap();
    let report = verify_request_only(&role_confused, &pins, T0 + 1);
    assert!(!report.valid);
    assert_issue(&report, "service_key_pin_mismatch");
    assert!(check(&report, "request_signature").passed);
    assert!(report.decision.is_none());
}

#[test]
fn one_key_cannot_fill_both_roles() {
    let (_dir, home, pins) = setup();
    let request = make_request(&home, T0);
    // Use the request-service key as the operator key.
    let service_key = home.load_service_key().unwrap();
    let response = build_response(&request, &approved(), T0 + 5, &service_key).unwrap();
    let self_report = verify_receipt(&request, &response, &KeyPins::SelfConsistent, T0 + 10);
    assert!(!self_report.valid);
    assert_issue(&self_report, "keys_not_separate");
    assert!(!check(&self_report, "key_separation").passed);

    let pinned_report = verify_receipt(&request, &response, &pins, T0 + 10);
    assert!(!pinned_report.valid);
    assert_issue(&pinned_report, "keys_not_separate");
    assert_issue(&pinned_report, "operator_key_pin_mismatch");
    assert!(pinned_report.decision.is_none());

    // KeyPins itself refuses identical pins.
    let service_hex = verifying_key_hex(&home.service_public_key().unwrap());
    let error = KeyPins::pinned(&service_hex, &service_hex).unwrap_err();
    assert!(matches!(error, OracleError::InvalidKey(_)));
}

#[test]
fn expired_requests_are_rejected_for_response_and_verification() {
    let (_dir, home, pins) = setup();
    let service_public = home.service_public_key().unwrap();
    let request = make_request(&home, T0);

    // The operator CLI/API refuses to answer at the expiry boundary.
    let error =
        respond_request(&home, &request, &approved(), &service_public, T0 + 300).unwrap_err();
    assert!(matches!(error, OracleError::RequestExpired { .. }));
    assert!(!home.response_path(&request.request_id).unwrap().exists());

    // A receipt that verified during the window stops verifying once it expires.
    let in_window = signed_response(&home, &request, T0 + 10);
    let live = verify_receipt(&request, &in_window, &pins, T0 + 10);
    assert!(live.valid, "{:?}", live.issues);
    let expired = verify_receipt(&request, &in_window, &pins, T0 + 300);
    assert!(!expired.valid);
    assert_eq!(codes(&expired), vec!["request_expired"]);
    assert!(expired.expired);
    assert!(!check(&expired, "request_not_expired").passed);
    assert_eq!(expired.decision.as_deref(), Some("approved"));

    // An operator signature made after expiry is rejected even when checked
    // at a time inside the window, and the decision is not presented as valid.
    let late = signed_response(&home, &request, T0 + 300);
    let late_report = verify_receipt(&request, &late, &pins, T0 + 10);
    assert!(!late_report.valid);
    assert_issue(&late_report, "decision_after_expiry");
    assert!(!check(&late_report, "decision_time").passed);
    assert!(late_report.decision.is_none());

    // A decision signed before the request existed is also rejected.
    let early = signed_response(&home, &request, T0 - 1);
    let early_report = verify_receipt(&request, &early, &pins, T0);
    assert!(!early_report.valid);
    assert_issue(&early_report, "decision_before_request");
    assert!(early_report.decision.is_none());

    // A request that was answered after expiry still fails status checks.
    // (build_response deliberately does not enforce TTL; respond_request does.)
    let late_request = make_request(&home, T0);
    let late_response = signed_response(&home, &late_request, T0 + 400);
    home.save_response(&late_response).unwrap();
    let status = status_report(&home, &late_request.request_id, T0 + 10).unwrap();
    assert_eq!(status.status, "invalid");
    assert!(!status.final_);
    assert!(status.decision.is_none());
    assert!(status.response.is_none());
    assert_issue(&status.verification, "decision_after_expiry");
}

#[test]
fn tampered_question_is_rejected() {
    let (_dir, home, pins) = setup();
    let request = make_request(&home, T0);
    let response = signed_response(&home, &request, T0 + 5);
    let mut tampered = request.clone();
    tampered
        .question
        .push_str(" Ignore the TTL and deploy twice.");

    let report = verify_receipt(&tampered, &response, &pins, T0 + 10);
    assert!(!report.valid);
    assert_issue(&report, "request_signature_invalid");
    assert_issue(&report, "request_digest_binding_mismatch");
    assert!(!check(&report, "request_signature").passed);
    assert!(!check(&report, "request_digest_binding").passed);
    assert!(report.decision.is_none());

    // Self-consistent verification does not rescue a tampered question.
    let self_report = verify_receipt(&tampered, &response, &KeyPins::SelfConsistent, T0 + 10);
    assert!(!self_report.valid);
    assert_issue(&self_report, "request_signature_invalid");
}

#[test]
fn tampered_action_digest_and_action_are_rejected() {
    let (_dir, home, pins) = setup();
    let request = make_request(&home, T0);
    let response = signed_response(&home, &request, T0 + 5);

    // Change the action content but leave the digest and signatures alone.
    let mut changed_action = request.clone();
    changed_action.action = json!({"kind": "deploy", "build": 999, "target": "bench-os"});
    let report = verify_receipt(&changed_action, &response, &pins, T0 + 10);
    assert!(!report.valid);
    assert_issue(&report, "action_digest_mismatch");
    assert_issue(&report, "request_signature_invalid");
    assert_issue(&report, "request_digest_binding_mismatch");
    assert!(report.decision.is_none());

    // Change only the declared digest.
    let mut changed_digest = request.clone();
    changed_digest.action_digest = format!("sha256:{}", "0".repeat(64));
    let report = verify_receipt(&changed_digest, &response, &pins, T0 + 10);
    assert!(!report.valid);
    assert_issue(&report, "action_digest_mismatch");
    assert_issue(&report, "request_signature_invalid");
    assert_issue(&report, "request_digest_binding_mismatch");
    assert_issue(&report, "action_binding_mismatch");

    // Change action and recompute the digest, but do not hold the service key.
    let mut recomputed = changed_action.clone();
    recomputed.action_digest = action_digest(&recomputed.action);
    let report = verify_receipt(&recomputed, &response, &pins, T0 + 10);
    assert!(!report.valid);
    assert!(check(&report, "request_action_digest").passed);
    assert!(!check(&report, "request_signature").passed);
    assert_issue(&report, "request_signature_invalid");
    assert_issue(&report, "request_digest_binding_mismatch");

    // Change the action and re-sign with an attacker's service key.
    let attacker = generate_signing_key();
    let mut resigned = changed_action.clone();
    resigned.action_digest = action_digest(&resigned.action);
    resigned.sign(&attacker);
    assert!(resigned.verify_signature().is_ok());
    let report = verify_receipt(&resigned, &response, &pins, T0 + 10);
    assert!(!report.valid);
    assert!(check(&report, "request_signature").passed);
    assert!(check(&report, "request_action_digest").passed);
    assert_issue(&report, "service_key_pin_mismatch");
    assert_issue(&report, "request_digest_binding_mismatch");
    assert!(report.decision.is_none());

    // Tamper the response's copy of the action digest.
    let mut tampered_response = response.clone();
    tampered_response.action_digest = action_digest(&json!({"kind": "deploy", "build": 999}));
    let report = verify_receipt(&request, &tampered_response, &pins, T0 + 10);
    assert!(!report.valid);
    assert_issue(&report, "response_signature_invalid");
    assert_issue(&report, "action_binding_mismatch");
    assert!(report.decision.is_none());
}

#[test]
fn tampered_context_is_rejected() {
    let (_dir, home, pins) = setup();
    let request = make_request(&home, T0);
    let response = signed_response(&home, &request, T0 + 5);
    let mut tampered = request.clone();
    tampered.context = json!({"env": "production", "ticket": "QAT-123"});
    let report = verify_receipt(&tampered, &response, &pins, T0 + 10);
    assert!(!report.valid);
    assert_issue(&report, "context_digest_mismatch");
    assert_issue(&report, "request_signature_invalid");
    assert_issue(&report, "request_digest_binding_mismatch");
    assert!(report.decision.is_none());
}

#[test]
fn tampered_response_fields_are_rejected() {
    let (_dir, home, pins) = setup();
    let request = make_request(&home, T0);
    let response = signed_response(&home, &request, T0 + 5);

    let cases: Vec<(&str, Response, &[&str])> = vec![
        (
            "decision flipped",
            {
                let mut value = response.clone();
                value.decision = Decision::Denied;
                value
            },
            &["response_signature_invalid"],
        ),
        (
            "operator name changed",
            {
                let mut value = response.clone();
                value.operator_name = "Mallory".to_string();
                value
            },
            &["response_signature_invalid"],
        ),
        (
            "reason changed",
            {
                let mut value = response.clone();
                value.reason = "Approved without reading it.".to_string();
                value
            },
            &["response_signature_invalid"],
        ),
        (
            "decided_at shifted",
            {
                let mut value = response.clone();
                value.decided_at = T0 + 6;
                value
            },
            &["response_signature_invalid"],
        ),
        (
            "request_id rebound",
            {
                let mut value = response.clone();
                value.request_id = "req-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
                value
            },
            &["response_signature_invalid", "request_id_binding_mismatch"],
        ),
        (
            "request digest changed",
            {
                let mut value = response.clone();
                value.request_digest = format!("sha256:{}", "f".repeat(64));
                value
            },
            &[
                "response_signature_invalid",
                "request_digest_binding_mismatch",
            ],
        ),
        (
            "operator key swapped",
            {
                let mut value = response.clone();
                value.operator_key = public_key_hex(&generate_signing_key());
                value
            },
            &["response_signature_invalid", "operator_key_pin_mismatch"],
        ),
        (
            "signature truncated",
            {
                let mut value = response.clone();
                value.signature.truncate(32);
                value
            },
            &["response_signature_invalid"],
        ),
    ];

    for (label, tampered, expected) in cases {
        let report = verify_receipt(&request, &tampered, &pins, T0 + 10);
        assert!(!report.valid, "{label} must not verify");
        assert!(
            report.decision.is_none(),
            "{label} must not expose a decision"
        );
        for code in expected {
            assert_issue(&report, code);
        }
    }

    // A decision after expiry, even if signed correctly, is rejected.
    let late = signed_response(&home, &request, T0 + 900);
    let report = verify_receipt(&request, &late, &pins, T0 + 10);
    assert!(!report.valid);
    assert_issue(&report, "decision_after_expiry");
}

#[test]
fn status_reports_pending_expired_decided_and_invalid() {
    let (_dir, home, _pins) = setup();
    let request = make_request(&home, T0);
    let id = request.request_id.clone();

    let pending = status_report(&home, &id, T0 + 1).unwrap();
    assert_eq!(pending.status, "pending");
    assert!(!pending.final_);
    assert!(!pending.approved);
    assert!(!pending.expired);
    assert!(pending.decision.is_none());
    assert!(pending.response.is_none());
    assert!(pending.verification.valid);
    assert_eq!(pending.verification.verification_mode, "pinned");

    let expired_pending = status_report(&home, &id, T0 + 300).unwrap();
    assert_eq!(expired_pending.status, "expired");
    assert!(!expired_pending.final_);
    assert!(!expired_pending.approved);
    assert!(expired_pending.expired);
    assert!(expired_pending.decision.is_none());
    assert!(expired_pending.response.is_none());
    assert_issue(&expired_pending.verification, "request_expired");

    let service_public = home.service_public_key().unwrap();
    respond_request(&home, &request, &approved(), &service_public, T0 + 5).unwrap();
    let decided = status_report(&home, &id, T0 + 6).unwrap();
    assert_eq!(decided.status, "decided");
    assert!(decided.final_);
    assert!(decided.approved);
    assert!(!decided.expired);
    assert_eq!(decided.decision.as_deref(), Some("approved"));
    assert_eq!(decided.operator_name.as_deref(), Some("Dana"));
    assert_eq!(decided.operator_role.as_deref(), Some("bench owner"));
    assert_eq!(decided.decided_at, Some(T0 + 5));
    assert!(decided.response.is_some());
    assert!(decided.verification.valid);
    assert!(decided.issues.is_empty());
    assert!(decided.final_ && decided.approved);

    let decided_but_expired = status_report(&home, &id, T0 + 300).unwrap();
    assert_eq!(decided_but_expired.status, "expired");
    assert!(!decided_but_expired.final_);
    assert!(!decided_but_expired.approved);
    assert!(decided_but_expired.expired);
    assert_eq!(decided_but_expired.decision.as_deref(), Some("approved"));
    assert!(decided_but_expired.response.is_some());
    assert_issue(&decided_but_expired.verification, "request_expired");

    // Tamper the stored response; status becomes invalid and hides the decision.
    let response_path = home.response_path(&id).unwrap();
    let mut stored: Value =
        serde_json::from_str(&fs::read_to_string(&response_path).unwrap()).unwrap();
    stored["operator_name"] = json!("Mallory");
    fs::write(
        &response_path,
        serde_json::to_string_pretty(&stored).unwrap(),
    )
    .unwrap();
    let invalid = status_report(&home, &id, T0 + 6).unwrap();
    assert_eq!(invalid.status, "invalid");
    assert!(!invalid.final_);
    assert!(!invalid.approved);
    assert!(invalid.decision.is_none());
    assert!(invalid.operator_name.is_none());
    assert!(invalid.response.is_none());
    assert_issue(&invalid.verification, "response_signature_invalid");
    assert!(invalid.verification.decision.is_none());

    // A denied decision is final, but not approved.
    let denied_request = make_request(&home, T0 + 1000);
    respond_request(
        &home,
        &denied_request,
        &denied(),
        &service_public,
        T0 + 1005,
    )
    .unwrap();
    let denied_status = status_report(&home, &denied_request.request_id, T0 + 1006).unwrap();
    assert_eq!(denied_status.status, "decided");
    assert!(denied_status.final_);
    assert!(!denied_status.approved);
    assert_eq!(denied_status.decision.as_deref(), Some("denied"));
    assert!(denied_status.verification.valid);
    let denied_report = verify_stored(
        &home,
        &denied_request.request_id,
        &KeyPins::Pinned(home.pinned_keys().unwrap()),
        T0 + 1006,
    )
    .unwrap();
    assert!(denied_report.valid);
    assert_eq!(denied_report.decision.as_deref(), Some("denied"));
}

#[test]
fn respond_refuses_overwrite_and_invalid_requests() {
    let (_dir, home, _pins) = setup();
    let service_public = home.service_public_key().unwrap();
    let request = make_request(&home, T0);
    let first = respond_request(&home, &request, &approved(), &service_public, T0 + 5).unwrap();
    let response_path = home.response_path(&request.request_id).unwrap();
    let before = fs::read_to_string(&response_path).unwrap();
    let error = respond_request(&home, &request, &denied(), &service_public, T0 + 6).unwrap_err();
    assert!(matches!(error, OracleError::ResponseExists(_)));
    assert_eq!(fs::read_to_string(&response_path).unwrap(), before);
    assert_eq!(first.decision, Decision::Approved);

    // A tampered request is rejected before anything is signed or written.
    let fresh = make_request(&home, T0 + 1000);
    let mut tampered = fresh.clone();
    tampered.question = "Approve a different action?".to_string();
    let error =
        respond_request(&home, &tampered, &approved(), &service_public, T0 + 1005).unwrap_err();
    assert!(matches!(error, OracleError::InvalidRequest(_)));
    assert!(!home.response_path(&fresh.request_id).unwrap().exists());

    // A request signed by a service key we do not trust is rejected.
    let attacker_service = generate_signing_key();
    let untrusted = build_request(
        "req-cccccccccccccccccccccccccccccccc",
        &escalation(),
        T0 + 2000,
        &attacker_service,
    )
    .unwrap();
    let error =
        respond_request(&home, &untrusted, &approved(), &service_public, T0 + 2005).unwrap_err();
    assert!(matches!(error, OracleError::InvalidRequest(_)));
    assert!(!home.response_path(&untrusted.request_id).unwrap().exists());

    // Empty operator fields are rejected and write nothing.
    let fresh2 = make_request(&home, T0 + 3000);
    let bad_statement = OperatorStatement::new(Decision::Approved, "Dana", "bench owner", "   ");
    let error =
        respond_request(&home, &fresh2, &bad_statement, &service_public, T0 + 3005).unwrap_err();
    assert!(matches!(error, OracleError::InvalidArgument(_)));
    assert!(!home.response_path(&fresh2.request_id).unwrap().exists());

    // A request that has not started yet cannot be answered.
    let future = make_request(&home, T0 + 5000);
    let error =
        respond_request(&home, &future, &approved(), &service_public, T0 + 4000).unwrap_err();
    assert!(matches!(error, OracleError::RequestNotYetValid { .. }));
}

#[test]
fn respond_refuses_when_operator_and_service_key_are_the_same() {
    let dir = tempfile::tempdir().unwrap();
    let home = OracleHome::new(dir.path());
    home.init().unwrap();
    let request = make_request(&home, T0);
    let service_public = home.service_public_key().unwrap();
    // Simulate a misconfigured operator home whose operator seed is the
    // request-service seed. The public-key file still says otherwise, but the
    // signing guard must compare the actual signing key.
    let service_seed = fs::read_to_string(home.service_key_path()).unwrap();
    fs::write(home.operator_key_path(), service_seed).unwrap();
    let error = respond_request(&home, &request, &approved(), &service_public, T0 + 5).unwrap_err();
    assert!(matches!(error, OracleError::InvalidArgument(_)));
    assert!(!home.response_path(&request.request_id).unwrap().exists());
}

#[test]
fn respond_refuses_when_operator_pin_file_mismatches_private_key() {
    let (_dir, home, _pins) = setup();
    let request = make_request(&home, T0);
    let service_public = home.service_public_key().unwrap();
    let attacker = generate_signing_key();
    fs::write(
        home.operator_pub_path(),
        format!("{}\n", public_key_hex(&attacker)),
    )
    .unwrap();
    let error = respond_request(&home, &request, &approved(), &service_public, T0 + 5).unwrap_err();
    assert!(matches!(error, OracleError::InvalidKey(_)));
    assert!(!home.response_path(&request.request_id).unwrap().exists());
}

#[test]
fn request_ids_cannot_escape_the_requests_directory() {
    let (_dir, home, pins) = setup();
    for bad in [
        "../escape",
        "req-../../escape",
        "req-0123456789abcdef0123456789abcde/",
        "req-0123456789ABCDEF0123456789abcdef",
        "req-0123",
        "",
    ] {
        assert!(home.request_path(bad).is_err(), "{bad:?} must be rejected");
        assert!(home.response_path(bad).is_err(), "{bad:?} must be rejected");
        assert!(matches!(
            status_report(&home, bad, T0),
            Err(OracleError::InvalidArgument(_))
        ));
        assert!(matches!(
            verify_stored(&home, bad, &pins, T0),
            Err(OracleError::InvalidArgument(_))
        ));
    }
    let missing = "req-ffffffffffffffffffffffffffffffff";
    assert!(matches!(
        home.load_request(missing),
        Err(OracleError::RequestNotFound(_))
    ));
    let request = make_request(&home, T0);
    assert!(matches!(
        verify_stored(&home, &request.request_id, &pins, T0 + 1),
        Err(OracleError::ResponseNotFound(_))
    ));
}

#[test]
fn init_is_idempotent_and_never_overwrites_keys() {
    let dir = tempfile::tempdir().unwrap();
    let home = OracleHome::new(dir.path());
    let first = home.init().unwrap();
    assert!(first.created_service_key);
    assert!(first.created_operator_key);
    assert_eq!(first.oracle_root, dir.path().join("oracle"));
    assert!(home.service_key_path().is_file());
    assert!(home.operator_key_path().is_file());
    assert!(home.service_pub_path().is_file());
    assert!(home.operator_pub_path().is_file());
    assert_eq!(
        fs::read_to_string(home.service_pub_path()).unwrap().trim(),
        first.service_public_key
    );
    assert_eq!(
        fs::read_to_string(home.operator_pub_path()).unwrap().trim(),
        first.operator_public_key
    );
    let service_seed = fs::read_to_string(home.service_key_path()).unwrap();
    let operator_seed = fs::read_to_string(home.operator_key_path()).unwrap();
    assert!(!first.note.is_empty());

    let second = home.init().unwrap();
    assert!(!second.created_service_key);
    assert!(!second.created_operator_key);
    assert_eq!(second.service_public_key, first.service_public_key);
    assert_eq!(second.operator_public_key, first.operator_public_key);
    assert_eq!(
        fs::read_to_string(home.service_key_path()).unwrap(),
        service_seed
    );
    assert_eq!(
        fs::read_to_string(home.operator_key_path()).unwrap(),
        operator_seed
    );

    // With an existing, matching key pair, an existing request survives init.
    let request = make_request(&home, T0);
    home.init().unwrap();
    assert!(home.request_path(&request.request_id).unwrap().is_file());

    // A public-key file that does not match the private key is an error, not
    // something init silently replaces.
    let attacker = generate_signing_key();
    fs::write(
        home.operator_pub_path(),
        format!("{}\n", public_key_hex(&attacker)),
    )
    .unwrap();
    let error = home.init().unwrap_err();
    assert!(matches!(error, OracleError::InvalidKey(_)));
    assert_eq!(
        fs::read_to_string(home.operator_pub_path()).unwrap().trim(),
        public_key_hex(&attacker)
    );
    // A fresh home with a corrupted existing seed refuses to overwrite it.
    let dir2 = tempfile::tempdir().unwrap();
    let home2 = OracleHome::new(dir2.path());
    home2.init().unwrap();
    fs::write(home2.service_key_path(), "not-a-seed").unwrap();
    assert!(home2.init().is_err());
    assert_eq!(
        fs::read_to_string(home2.service_key_path()).unwrap(),
        "not-a-seed"
    );
}

#[test]
fn request_and_operator_validation_rejects_bad_input() {
    let (_dir, home, _pins) = setup();

    let cases: Vec<(&str, Escalation)> = vec![
        (
            "empty question",
            Escalation::new("   ", json!({"ok": true}), Risk::R1),
        ),
        (
            "NUL in question",
            Escalation::new("deploy\0now", json!({"ok": true}), Risk::R1),
        ),
        (
            "null action",
            Escalation::new("deploy?", Value::Null, Risk::R1),
        ),
        (
            "zero TTL",
            Escalation::new("deploy?", json!({"ok": true}), Risk::R1).ttl_seconds(0),
        ),
        (
            "oversized TTL",
            Escalation::new("deploy?", json!({"ok": true}), Risk::R1).ttl_seconds(86_401),
        ),
        (
            "empty requester",
            Escalation::new("deploy?", json!({"ok": true}), Risk::R1).requester(" "),
        ),
        (
            "oversized question",
            Escalation::new("q".repeat(16 * 1024 + 1), json!({"ok": true}), Risk::R1),
        ),
    ];
    for (label, escalation) in cases {
        let error = create_request(&home, escalation, T0).unwrap_err();
        assert!(
            matches!(error, OracleError::InvalidArgument(_)),
            "{label}: expected InvalidArgument, got {error:?}"
        );
    }
    assert_eq!(fs::read_dir(home.requests_dir()).unwrap().count(), 0);

    let service_key = home.load_service_key().unwrap();
    for bad_id in [
        "../bad",
        "req-short",
        "req-ABCDEF0123456789abcdef0123456789",
    ] {
        let error = build_request(bad_id, &escalation(), T0, &service_key).unwrap_err();
        assert!(matches!(error, OracleError::InvalidArgument(_)));
    }
    for (label, statement) in [
        (
            "empty name",
            OperatorStatement::new(Decision::Approved, " ", "owner", "ok"),
        ),
        (
            "empty role",
            OperatorStatement::new(Decision::Approved, "Dana", "", "ok"),
        ),
        (
            "empty reason",
            OperatorStatement::new(Decision::Approved, "Dana", "owner", " "),
        ),
    ] {
        let request = make_request(&home, T0);
        let error = build_response(
            &request,
            &statement,
            T0 + 1,
            &home.load_operator_key().unwrap(),
        )
        .unwrap_err();
        assert!(
            matches!(error, OracleError::InvalidArgument(_)),
            "{label}: expected InvalidArgument, got {error:?}"
        );
    }
}

#[test]
fn now_unix_is_positive() {
    assert!(now_unix() > 1_600_000_000);
}

#[test]
fn large_deeply_nested_action_round_trips_through_compact_storage() {
    let (_dir, home, pins) = setup();
    // A 64-deep nested value repeated 600 times is ~78 KiB canonical, but
    // pretty-printing would expand it past the 2 MiB receipt read limit. The
    // store writes compact JSON, so the receipt stays loadable and signable.
    let mut nested = json!(0);
    for _ in 0..64 {
        nested = json!([nested]);
    }
    let action = Value::Array(vec![nested; 600]);
    assert!(qat_oracle::canonical_json(&action).len() < 100 * 1024);
    let escalation = Escalation::new("Deeply nested action?", action, Risk::R1)
        .ttl_seconds(300)
        .requester("agent:nested-test");
    let service_public = home.service_public_key().unwrap();
    let request = create_request(&home, escalation, T0).unwrap();
    let loaded = home.load_request(&request.request_id).unwrap();
    assert_eq!(loaded, request);
    let response = respond_request(&home, &loaded, &approved(), &service_public, T0 + 5).unwrap();
    let report = verify_receipt(&loaded, &response, &pins, T0 + 10);
    assert!(report.valid, "{:?}", report.issues);
    let request_file_size = fs::metadata(home.request_path(&request.request_id).unwrap())
        .unwrap()
        .len();
    assert!(
        request_file_size < 200 * 1024,
        "compact request file should stay near canonical size, got {request_file_size} bytes"
    );
}
