//! Adversarial receipt-chain checks: concurrent appends, seeded mutations,
//! and a single-bit / single-field tamper of every proof leaf.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::thread;

use qat_ledger::{
    record_preimage, EdgeDraft, EvidenceClass, Ledger, NodeDraft, NodeKind, SijillBundle,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const T0: i64 = 1_700_000_000_000_000;

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn sample_ledger() -> Ledger {
    let ledger = Ledger::in_memory().expect("ledger");
    let host = ledger
        .append_node(
            NodeDraft::new(NodeKind::Host, "fuzz-host", EvidenceClass::Observed)
                .attribute("address", "192.0.2.20")
                .at(T0),
        )
        .expect("host");
    let service = ledger
        .append_node(
            NodeDraft::new(NodeKind::Service, "fuzz-svc", EvidenceClass::Observed)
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

fn flip_hex_nibble(text: &str) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return "0".to_string();
    }
    chars[0] = if chars[0] == '0' { '1' } else { '0' };
    chars.into_iter().collect()
}

fn mutate_leaf(value: &Value) -> Value {
    match value {
        Value::String(text) => {
            if text.chars().all(|ch| ch.is_ascii_hexdigit()) && text.len() >= 2 {
                Value::String(flip_hex_nibble(text))
            } else if text.is_empty() {
                Value::String("x".to_string())
            } else {
                let mut chars: Vec<char> = text.chars().collect();
                chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
                Value::String(chars.into_iter().collect())
            }
        }
        Value::Number(number) => {
            if let Some(int) = number.as_i64() {
                json!(int.saturating_add(1))
            } else if let Some(uint) = number.as_u64() {
                json!(uint.saturating_add(1))
            } else {
                json!(1)
            }
        }
        Value::Bool(flag) => Value::Bool(!flag),
        Value::Null => Value::String("tampered".to_string()),
        other => other.clone(),
    }
}

fn walk_leaves_mut(value: &mut Value, visit: &mut dyn FnMut(&mut Value)) {
    match value {
        Value::Object(map) => {
            for child in map.values_mut() {
                walk_leaves_mut(child, visit);
            }
        }
        Value::Array(items) => {
            for child in items {
                walk_leaves_mut(child, visit);
            }
        }
        _ => visit(value),
    }
}

fn count_leaves(value: &Value) -> usize {
    match value {
        Value::Object(map) => map.values().map(count_leaves).sum(),
        Value::Array(items) => items.iter().map(count_leaves).sum(),
        _ => 1,
    }
}

#[test]
fn concurrent_appends_keep_one_hash_chain_without_forks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("ledger.sqlite3");
    let ledger = Arc::new(Ledger::open(&db).expect("open"));
    let mut handles = Vec::new();
    for worker in 0..8 {
        let ledger = Arc::clone(&ledger);
        handles.push(thread::spawn(move || {
            for index in 0..16 {
                ledger
                    .append_node(
                        NodeDraft::new(
                            NodeKind::Host,
                            format!("worker-{worker}-{index}"),
                            EvidenceClass::Observed,
                        )
                        .attribute("worker", worker)
                        .attribute("index", index),
                    )
                    .expect("concurrent append");
            }
        }));
    }
    for handle in handles {
        handle.join().expect("worker thread");
    }
    let report = ledger.verify().expect("verify");
    assert!(report.valid, "issues: {:?}", report.issues);
    let snapshot = ledger.checkout("").expect("checkout");
    assert_eq!(snapshot.records.len(), 128);
    let mut sequences = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for (index, record) in snapshot.records.iter().enumerate() {
        assert_eq!(record.sequence(), index as u64 + 1);
        assert!(sequences.insert(record.sequence()));
        assert!(ids.insert(record.id().to_string()));
        let preimage = record_preimage(record).expect("preimage");
        assert_eq!(record.sha256(), sha256_hex(preimage.as_bytes()));
        if index == 0 {
            assert_eq!(record.prev_hash(), qat_ledger::GENESIS_HASH);
        } else {
            assert_eq!(record.prev_hash(), snapshot.records[index - 1].id());
        }
    }
    ledger
        .export_sijill("")
        .expect("export")
        .verify()
        .expect("proof");
}

#[test]
fn every_proof_leaf_rejects_a_single_field_mutation() {
    let ledger = sample_ledger();
    let bundle = ledger.export_sijill("").expect("export");
    bundle.verify().expect("clean proof");
    let original = proof_value(&bundle);
    let leaves = count_leaves(&original);
    assert!(
        leaves > 20,
        "expected a populated proof, got {leaves} leaves"
    );
    for index in 0..leaves {
        let mut tampered = original.clone();
        let mut seen = 0usize;
        walk_leaves_mut(&mut tampered, &mut |leaf| {
            if seen == index {
                *leaf = mutate_leaf(leaf);
            }
            seen += 1;
        });
        expect_rejected(&tampered, &format!("leaf {index}"));
    }
}

#[test]
fn seeded_property_mutations_never_verify() {
    let ledger = sample_ledger();
    let bundle = ledger.export_sijill("").expect("export");
    let original = proof_value(&bundle);
    let leaves = count_leaves(&original);
    // Deterministic linear congruential generator; no extra crate.
    let mut state = 0x51A7_u64;
    for round in 0..64 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let target = (state as usize) % leaves;
        let mut tampered = original.clone();
        let mut seen = 0usize;
        walk_leaves_mut(&mut tampered, &mut |leaf| {
            if seen == target {
                *leaf = mutate_leaf(leaf);
            }
            seen += 1;
        });
        expect_rejected(&tampered, &format!("seeded round {round} leaf {target}"));
    }
}

#[test]
fn crlf_and_lf_proof_bytes_verify_to_the_same_head() {
    let ledger = sample_ledger();
    let bundle = ledger.export_sijill("").expect("export");
    let lf = bundle.to_json_pretty();
    let crlf = lf.replace('\n', "\r\n");
    let lf_verified = SijillBundle::verify_json(&lf).expect("lf proof");
    let crlf_verified = SijillBundle::verify_json(&crlf).expect("crlf proof");
    assert_eq!(lf_verified.head(), crlf_verified.head());
    assert_eq!(lf_verified.bundle_hash, crlf_verified.bundle_hash);
    assert_eq!(
        sha256_hex(lf.as_bytes()).len(),
        64,
        "LF proof hashes as SHA-256"
    );
}
