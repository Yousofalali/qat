use std::fs;
use std::path::PathBuf;

use qat_aat_verify::verify;

fn testdata(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

#[test]
fn closed_session_verifies_and_is_complete() {
    let report = verify(&testdata("closed.jsonl"), &testdata("keys.json"));
    assert_eq!(report.verdict, "verified", "{}", report.detail);
    assert!(report.key_pinned);
    assert!(report.log_complete);
    assert!(!report.time_externally_witnessed);
    assert_eq!(report.records, 3);
    assert_eq!(report.signers.len(), 3);
}

#[test]
fn open_session_verifies_and_is_not_complete() {
    let report = verify(&testdata("open.jsonl"), &testdata("keys.json"));
    assert_eq!(report.verdict, "verified", "{}", report.detail);
    assert!(!report.log_complete);
    assert!(report.detail.contains("tail is unverifiable"));
}

#[test]
fn changed_action_fails_the_signature() {
    let report = verify(
        &testdata("tampered-signature.jsonl"),
        &testdata("keys.json"),
    );
    assert_eq!(report.verdict, "failed");
    assert_eq!(report.detail, "record 1: ES256 signature does not verify");
}

#[test]
fn broken_prev_hash_fails_the_chain() {
    let report = verify(
        &testdata("tampered-prev-hash.jsonl"),
        &testdata("keys.json"),
    );
    assert_eq!(report.verdict, "failed");
    assert_eq!(
        report.detail,
        "record 1: prev_hash does not match the previous record"
    );
}

#[test]
fn earlier_timestamp_fails() {
    let report = verify(
        &testdata("tampered-timestamp.jsonl"),
        &testdata("keys.json"),
    );
    assert_eq!(report.verdict, "failed");
    assert_eq!(
        report.detail,
        "record 1: timestamp is earlier than the previous record"
    );
}

#[test]
fn denied_decision_logged_after_execution_fails() {
    let report = verify(&testdata("tampered-phase.jsonl"), &testdata("keys.json"));
    assert_eq!(report.verdict, "failed");
    assert_eq!(
        report.detail,
        "record 0: decision with outcome denied must have record_phase pre_execution"
    );
}

#[test]
fn signed_session_without_keys_is_unverifiable() {
    let report = verify(&testdata("closed.jsonl"), b"");
    assert_eq!(report.verdict, "unverifiable");
    assert!(report.detail.contains("no supplied key matches signer_kid"));
}

#[test]
fn unsigned_close_does_not_establish_completeness() {
    let text = String::from_utf8(testdata("closed.jsonl")).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut close: serde_json::Value = serde_json::from_str(lines.last().unwrap()).unwrap();
    close.as_object_mut().unwrap().remove("signature");
    close.as_object_mut().unwrap().remove("signer_kid");
    close.as_object_mut().unwrap().remove("sig_alg");
    *lines.last_mut().unwrap() = close.to_string();
    let trail = lines.join("\n") + "\n";
    let report = verify(trail.as_bytes(), &testdata("keys.json"));
    assert_eq!(report.verdict, "verified", "{}", report.detail);
    assert!(!report.log_complete);
    assert!(report.detail.contains("close record is not signed"));
}

#[test]
fn numeric_record_id_is_rejected() {
    let trail = br#"{"record_id":1,"timestamp":"2026-03-29T14:00:00Z","agent_id":"a","principal":{"principal_type":"service","principal_id":"p","authority_ref":null},"agent_version":"0","session_id":"s","action_type":"lifecycle","action_detail":{"event":"session_end"},"outcome":"success","trust_level":"L1","parent_record_id":null,"prev_hash":null,"record_phase":"post_execution"}"#;
    let report = verify(trail, b"");
    assert_eq!(report.verdict, "failed");
    assert!(
        report.detail.contains("record_id is not a string"),
        "{}",
        report.detail
    );
}
