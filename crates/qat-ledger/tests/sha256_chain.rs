//! Independent SHA-256 receipt-chain checks.
//!
//! Each record stores `sha256` of its canonical preimage and links to the
//! previous record id. These tests recompute the digest outside the crate
//! verifier, then mutate one byte, reorder, truncate, replay and empty-ledger
//! cases.

use qat_ledger::{
    record_preimage, EdgeDraft, EvidenceClass, Ledger, NodeDraft, NodeKind, SijillBundle,
    GENESIS_HASH,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const T0: i64 = 1_700_000_000_000_000;

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn evidence_ledger() -> Ledger {
    let ledger = Ledger::in_memory().expect("ledger");
    let host = ledger
        .append_node(
            NodeDraft::new(NodeKind::Host, "chain-host", EvidenceClass::Observed)
                .attribute("address", "192.0.2.10")
                .at(T0),
        )
        .expect("host");
    let service = ledger
        .append_node(
            NodeDraft::new(NodeKind::Service, "chain-svc", EvidenceClass::Observed)
                .parent(&host.id)
                .attribute("port", 443)
                .at(T0 + 1_000),
        )
        .expect("service");
    ledger
        .append_edge(
            EdgeDraft::new(&service.id, &host.id, "runs_on", EvidenceClass::Observed)
                .at(T0 + 2_000),
        )
        .expect("edge");
    ledger
}

fn proof_value(bundle: &SijillBundle) -> Value {
    serde_json::from_str(&bundle.to_json_pretty()).expect("proof json")
}

fn expect_rejected(value: &Value, context: &str) {
    let text = serde_json::to_string(value).expect("serialize");
    assert!(
        SijillBundle::verify_json(&text).is_err(),
        "{context}: tampered proof was accepted"
    );
}

#[test]
fn valid_chain_sha256_matches_independent_preimage_digest() {
    let ledger = evidence_ledger();
    let report = ledger.verify().expect("verify");
    assert!(report.valid, "issues: {:?}", report.issues);
    let snapshot = ledger.checkout("").expect("checkout");
    assert_eq!(snapshot.records.len(), 3);
    assert_eq!(snapshot.records[0].prev_hash(), GENESIS_HASH);
    for (index, record) in snapshot.records.iter().enumerate() {
        let preimage = record_preimage(record).expect("preimage");
        let digest = sha256_hex(preimage.as_bytes());
        assert_eq!(
            record.sha256(),
            digest,
            "record {index} SHA-256 must match the canonical preimage"
        );
        assert_eq!(record.sha256().len(), 64);
        if index > 0 {
            assert_eq!(record.prev_hash(), snapshot.records[index - 1].id());
        }
    }
    let bundle = ledger.export_sijill("").expect("export");
    bundle.verify().expect("proof verifies");
}

#[test]
fn empty_ledger_and_empty_proof_verify() {
    let ledger = Ledger::in_memory().expect("empty");
    let report = ledger.verify().expect("verify empty");
    assert!(report.valid, "issues: {:?}", report.issues);
    assert_eq!(report.records, 0);
    let bundle = ledger.export_sijill("").expect("empty export");
    assert_eq!(bundle.record_count(), 0);
    bundle.verify().expect("empty proof verifies");
}

#[test]
fn single_byte_payload_tamper_breaks_sha256_and_proof() {
    let ledger = evidence_ledger();
    let bundle = ledger.export_sijill("").expect("export");
    let mut value = proof_value(&bundle);
    let label = value["snapshot"]["records"][0]["node"]["label"]
        .as_str()
        .expect("label")
        .to_string();
    let mut bytes = label.into_bytes();
    bytes[0] ^= 0x01;
    let tampered = String::from_utf8(bytes).expect("label stays utf-8");
    value["snapshot"]["records"][0]["node"]["label"] = Value::String(tampered.clone());
    let id = value["snapshot"]["records"][0]["node"]["id"]
        .as_str()
        .expect("id")
        .to_string();
    value["snapshot"]["nodes"][&id]["label"] = Value::String(tampered);
    expect_rejected(&value, "single-byte label flip");
}

#[test]
fn flipping_one_sha256_nibble_is_detected() {
    let ledger = evidence_ledger();
    let bundle = ledger.export_sijill("").expect("export");
    let mut value = proof_value(&bundle);
    let original = value["snapshot"]["records"][1]["node"]["sha256"]
        .as_str()
        .expect("sha256")
        .to_string();
    let mut chars: Vec<char> = original.chars().collect();
    chars[0] = if chars[0] == '0' { '1' } else { '0' };
    let flipped: String = chars.into_iter().collect();
    value["snapshot"]["records"][1]["node"]["sha256"] = Value::String(flipped.clone());
    let id = value["snapshot"]["records"][1]["node"]["id"]
        .as_str()
        .expect("id")
        .to_string();
    value["snapshot"]["nodes"][&id]["sha256"] = Value::String(flipped);
    expect_rejected(&value, "sha256 nibble flip");
}

#[test]
fn reordering_records_breaks_the_chain() {
    let ledger = evidence_ledger();
    let bundle = ledger.export_sijill("").expect("export");
    let mut value = proof_value(&bundle);
    value["snapshot"]["records"]
        .as_array_mut()
        .expect("records")
        .swap(0, 1);
    expect_rejected(&value, "reordered records");
}

#[test]
fn truncating_the_tail_breaks_the_head_commitment() {
    let ledger = evidence_ledger();
    let bundle = ledger.export_sijill("").expect("export");
    let mut value = proof_value(&bundle);
    value["snapshot"]["records"]
        .as_array_mut()
        .expect("records")
        .pop();
    expect_rejected(&value, "truncated tail");
}

#[test]
fn replaying_an_earlier_record_is_rejected() {
    let ledger = evidence_ledger();
    let bundle = ledger.export_sijill("").expect("export");
    let mut value = proof_value(&bundle);
    let replayed = value["snapshot"]["records"][0].clone();
    value["snapshot"]["records"]
        .as_array_mut()
        .expect("records")
        .push(replayed);
    expect_rejected(&value, "replayed first record");
}

#[test]
fn empty_and_whitespace_proofs_are_rejected() {
    assert!(SijillBundle::verify_json("").is_err());
    assert!(SijillBundle::verify_json("   ").is_err());
    assert!(SijillBundle::verify_json("{}").is_err());
    assert!(SijillBundle::verify_json("[]").is_err());
}
