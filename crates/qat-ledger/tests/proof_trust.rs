//! A self-consistent proof is not a full pass unless the caller pins the ledger key.

use qat_ledger::{EvidenceClass, Ledger, NodeDraft, NodeKind};

fn signed_proof() -> (String, String) {
    let ledger = Ledger::in_memory().expect("in-memory ledger");
    ledger
        .append_node(NodeDraft::new(
            NodeKind::Host,
            "trust-host",
            EvidenceClass::Observed,
        ))
        .expect("append");
    let proof = ledger.export_sijill("").expect("export");
    (proof.to_json_pretty(), ledger.public_key_hex())
}

#[test]
fn unpinned_self_consistent_proof_is_not_ok() {
    let (json, key) = signed_proof();
    let bundle = qat_ledger::SijillBundle::verify_json(&json).expect("self-consistent");
    let unpinned = bundle
        .verify()
        .expect_err("unpinned proof is not a full pass");
    assert!(unpinned
        .to_string()
        .contains("unpinned proof is not a full pass"));
    let report = bundle.check_trust(None);
    assert!(report.self_consistent);
    assert!(!report.ok);
    assert!(!report.identity_verified);
    assert!(!report.key_pinned);
    assert_eq!(report.trust, "unpinned");
    assert_eq!(report.ledger_public_key, key);
    assert!(report.pinned_public_key.is_none());
}

#[test]
fn matching_pin_is_the_only_full_pass() {
    let (json, key) = signed_proof();
    let bundle = qat_ledger::SijillBundle::from_json(&json).expect("parse");
    let report = bundle.check_trust(Some(&key));
    assert!(report.ok);
    assert!(report.self_consistent);
    assert!(report.identity_verified);
    assert!(report.key_pinned);
    assert_eq!(report.trust, "pinned");
    assert_eq!(report.pinned_public_key.as_deref(), Some(key.as_str()));
}

#[test]
fn attacker_key_cannot_satisfy_the_victim_pin() {
    let (json, _victim) = signed_proof();
    let attacker = Ledger::in_memory().expect("attacker ledger");
    let bundle = qat_ledger::SijillBundle::verify_json(&json).expect("self-consistent");
    let report = bundle.check_trust(Some(&attacker.public_key_hex()));
    assert!(report.self_consistent);
    assert!(!report.ok);
    assert!(!report.identity_verified);
    assert_eq!(report.trust, "mismatch");
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("pinned public key")));
}

#[test]
fn tampered_proof_is_invalid_even_with_a_pin() {
    let (json, key) = signed_proof();
    let mut value: serde_json::Value = serde_json::from_str(&json).expect("json");
    value["snapshot"]["records"][0]["node"]["label"] =
        serde_json::Value::String("rewritten".into());
    let tampered = serde_json::to_string(&value).expect("encode");
    let bundle = qat_ledger::SijillBundle::from_json(&tampered).expect("parse");
    let report = bundle.check_trust(Some(&key));
    assert!(!report.self_consistent);
    assert!(!report.ok);
    assert_eq!(report.trust, "invalid");
}
