//! Sijill proof tests: export, standalone cryptographic verification, independent
//! re-derivation of hashes/signatures, JSON/Markdown output, tamper rejection,
//! and `write_sijill`.

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, VerifyingKey};
use qat_ledger::{
    EdgeDraft, EvidenceClass, Ledger, NodeDraft, NodeKind, SijillBundle, GENESIS_HASH,
    SIJILL_FORMAT,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const T0: i64 = 1_700_000_000_000_000;

fn evidence_ledger() -> Ledger {
    let ledger = Ledger::in_memory().expect("ledger");
    let host = ledger
        .append_node(
            NodeDraft::new(NodeKind::Host, "web-01", EvidenceClass::Observed)
                .attribute("address", "10.0.0.5")
                .attribute("ports", serde_json::json!([22, 443]))
                .at(T0),
        )
        .expect("host");
    let service = ledger
        .append_node(
            NodeDraft::new(NodeKind::Service, "sshd", EvidenceClass::Observed)
                .parent(&host.id)
                .attribute("port", 22)
                .at(T0 + 1_000),
        )
        .expect("service");
    let vulnerability = ledger
        .append_node(
            NodeDraft::new(
                NodeKind::Vulnerability,
                "CVE-2026-0001",
                EvidenceClass::Inferred,
            )
            .parent(&service.id)
            .attribute("cvss", 9.8)
            .at(T0 + 2_000),
        )
        .expect("vulnerability");
    ledger
        .append_edge(
            EdgeDraft::new(&service.id, &host.id, "runs_on", EvidenceClass::Observed)
                .at(T0 + 3_000),
        )
        .expect("edge 1");
    ledger
        .append_edge(
            EdgeDraft::new(
                &vulnerability.id,
                &service.id,
                "affects",
                EvidenceClass::Inferred,
            )
            .at(T0 + 4_000),
        )
        .expect("edge 2");
    ledger
}

/// Test-local canonical JSON: compact, keys sorted at every level. This is an
/// independent implementation used to audit the crate's preimage format.
fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => serde_json::to_string(text).expect("json string"),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|key| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(key).expect("json key"),
                        canonical_json(&map[*key])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

fn blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn verify_ed25519(public_key_hex: &str, digest: &[u8], signature_hex: &str) {
    let public_bytes: [u8; 32] = hex::decode(public_key_hex)
        .expect("public key hex")
        .try_into()
        .expect("32-byte public key");
    let verifying_key = VerifyingKey::from_bytes(&public_bytes).expect("valid public key");
    let signature_bytes = hex::decode(signature_hex).expect("signature hex");
    let signature = Signature::from_slice(&signature_bytes).expect("64-byte signature");
    verifying_key
        .verify_strict(digest, &signature)
        .expect("Ed25519 signature verifies");
}

fn check_digests_and_signature(
    record_id: &Value,
    signature: &Value,
    public_key: &Value,
    preimage: &str,
) {
    let digest = blake3::hash(preimage.as_bytes());
    let id = record_id.as_str().expect("id string");
    assert_eq!(
        id,
        blake3_hex(preimage.as_bytes()),
        "id must equal BLAKE3(preimage)"
    );
    verify_ed25519(
        public_key.as_str().expect("public key string"),
        digest.as_bytes(),
        signature.as_str().expect("signature string"),
    );
}

/// Rebuild the canonical preimage and id for one record in the replay log,
/// recording nodes as they become available for parent/endpoint checks.
fn derive_record(
    record: &Value,
    record_type: &str,
    position: usize,
    earlier_nodes: &mut BTreeSet<String>,
    node_count: &mut usize,
    edge_count: &mut usize,
) -> (String, String) {
    match record_type {
        "node" => {
            let node = &record["node"];
            let sequence = node["sequence"].as_u64().expect("sequence");
            assert_eq!(sequence, position as u64 + 1);
            let preimage_object = serde_json::json!({
                "attributes": node["attributes"].clone(),
                "created_at_us": node["created_at_us"].clone(),
                "evidence": node["evidence"].clone(),
                "kind": node["kind"].clone(),
                "label": node["label"].clone(),
                "parents": node["parents"].clone(),
                "prev_hash": record["prev_hash"].clone(),
                "public_key": node["public_key"].clone(),
                "record_type": "node",
                "sequence": node["sequence"].clone(),
                "version": 1,
            });
            let id = node["id"].as_str().expect("node id").to_string();
            for parent in node["parents"].as_array().expect("parents") {
                assert!(
                    earlier_nodes.contains(parent.as_str().expect("parent id")),
                    "parent {} must be an earlier node",
                    parent
                );
            }
            earlier_nodes.insert(id.clone());
            *node_count += 1;
            (id, canonical_json(&preimage_object))
        }
        "edge" => {
            let edge = &record["edge"];
            let sequence = edge["sequence"].as_u64().expect("sequence");
            assert_eq!(sequence, position as u64 + 1);
            for endpoint in [&edge["from"], &edge["to"]] {
                assert!(
                    earlier_nodes.contains(endpoint.as_str().expect("endpoint")),
                    "edge endpoint {endpoint} must be an earlier node"
                );
            }
            let preimage_object = serde_json::json!({
                "created_at_us": edge["created_at_us"].clone(),
                "evidence": edge["evidence"].clone(),
                "from": edge["from"].clone(),
                "prev_hash": record["prev_hash"].clone(),
                "public_key": edge["public_key"].clone(),
                "record_type": "edge",
                "relation": edge["relation"].clone(),
                "sequence": edge["sequence"].clone(),
                "to": edge["to"].clone(),
                "version": 1,
            });
            *edge_count += 1;
            (
                edge["id"].as_str().expect("edge id").to_string(),
                canonical_json(&preimage_object),
            )
        }
        other => panic!("unexpected record type {other}"),
    }
}

/// Re-derive the whole proof from its JSON text without calling any ledger
/// verification helper. Panics on the first discrepancy.
fn independent_verify_proof_json(json: &str) {
    let proof: Value = serde_json::from_str(json).expect("proof JSON");
    assert_eq!(proof["format"], SIJILL_FORMAT);
    let public_key_hex = proof["ledger_public_key"].as_str().expect("public key");

    // 1. Bundle hash and signature over the canonical payload.
    let payload_object = serde_json::json!({
        "format": proof["format"].clone(),
        "issued_at_us": proof["issued_at_us"].clone(),
        "ledger_public_key": proof["ledger_public_key"].clone(),
        "snapshot": proof["snapshot"].clone(),
    });
    let payload = canonical_json(&payload_object);
    let payload_digest = blake3::hash(payload.as_bytes());
    assert_eq!(
        proof["bundle_hash"].as_str().expect("bundle_hash"),
        hex::encode(payload_digest.as_bytes())
    );
    verify_ed25519(
        public_key_hex,
        payload_digest.as_bytes(),
        proof["signature"].as_str().expect("bundle signature"),
    );

    // 2. Every record, its preimage, digests, signature, chain link, and graph edges.
    let records = proof["snapshot"]["records"]
        .as_array()
        .expect("records array");
    let mut previous = String::new();
    let mut earlier_nodes: BTreeSet<String> = BTreeSet::new();
    let mut node_count = 0usize;
    let mut edge_count = 0usize;
    for (position, record) in records.iter().enumerate() {
        let prev_hash = record["prev_hash"].as_str().expect("prev_hash");
        if position == 0 {
            assert_eq!(
                prev_hash, GENESIS_HASH,
                "the first record must link to genesis"
            );
        } else {
            assert_eq!(
                prev_hash,
                previous,
                "prev_hash link at position {}",
                position + 1
            );
        }
        let record_type = record["record_type"].as_str().expect("record_type");
        let (record_id, preimage): (String, String) = derive_record(
            record,
            record_type,
            position,
            &mut earlier_nodes,
            &mut node_count,
            &mut edge_count,
        );
        let payload = match record_type {
            "node" => &record["node"],
            _ => &record["edge"],
        };
        assert_eq!(payload["id"].as_str().expect("id"), record_id);
        assert_eq!(payload["blake3"].as_str().expect("blake3"), record_id);
        assert_eq!(
            payload["sha256"].as_str().expect("sha256"),
            sha256_hex(preimage.as_bytes())
        );
        assert_eq!(payload["public_key"], public_key_hex);
        check_digests_and_signature(
            &payload["id"],
            &payload["signature"],
            &payload["public_key"],
            &preimage,
        );
        previous = record_id;
    }

    // 3. Snapshot maps mirror the replay log and the head/timestamp are coherent.
    assert_eq!(proof["snapshot"]["head"].as_str().expect("head"), previous);
    assert_eq!(
        proof["snapshot"]["nodes"].as_object().expect("nodes").len(),
        node_count
    );
    assert_eq!(
        proof["snapshot"]["edges"].as_object().expect("edges").len(),
        edge_count
    );

    // 4. The crate's public preimage rebuild agrees with the independent one.
    let bundle: SijillBundle = serde_json::from_str(json).expect("bundle deserializes");
    for record in &bundle.snapshot.records {
        let crate_preimage = qat_ledger::record_preimage(record).expect("crate preimage");
        let local = match record {
            qat_ledger::LedgerRecord::Node { node, prev_hash } => {
                let value = serde_json::json!({
                    "attributes": node.attributes,
                    "created_at_us": node.created_at_us,
                    "evidence": node.evidence,
                    "kind": node.kind,
                    "label": node.label,
                    "parents": node.parents,
                    "prev_hash": prev_hash,
                    "public_key": node.public_key,
                    "record_type": "node",
                    "sequence": node.sequence,
                    "version": 1,
                });
                canonical_json(&value)
            }
            qat_ledger::LedgerRecord::Edge { edge, prev_hash } => {
                let value = serde_json::json!({
                    "created_at_us": edge.created_at_us,
                    "evidence": edge.evidence,
                    "from": edge.from,
                    "prev_hash": prev_hash,
                    "public_key": edge.public_key,
                    "record_type": "edge",
                    "relation": edge.relation,
                    "sequence": edge.sequence,
                    "to": edge.to,
                    "version": 1,
                });
                canonical_json(&value)
            }
        };
        assert_eq!(
            crate_preimage, local,
            "crate preimage must match independent canonical JSON"
        );
    }
    bundle
        .verify_self_consistency()
        .expect("crate verifies the independently checked proof");
}

fn expect_rejected(value: &Value, context: &str) {
    let text = serde_json::to_string_pretty(value).expect("serialize tampered proof");
    let bundle: SijillBundle = match serde_json::from_str(&text) {
        Ok(bundle) => bundle,
        Err(error) => panic!("{context}: tampered proof should still parse: {error}"),
    };
    let outcome = bundle.verify_self_consistency();
    assert!(outcome.is_err(), "{context}: tampered proof was accepted");
    assert!(
        SijillBundle::verify_json(&text).is_err(),
        "{context}: verify_json accepted tampered proof"
    );
}

#[test]
fn export_verifies_standalone_and_independently() {
    let ledger = evidence_ledger();
    let bundle = ledger.export_sijill("").expect("export");
    assert_eq!(bundle.format, SIJILL_FORMAT);
    assert_eq!(bundle.ledger_public_key, ledger.public_key_hex());
    assert_eq!(bundle.snapshot, ledger.checkout("").expect("checkout"));
    assert_eq!(bundle.head(), bundle.snapshot.head);
    assert_eq!(bundle.record_count(), 5);
    assert_eq!(bundle.snapshot.node_count(), 3);
    assert_eq!(bundle.snapshot.edge_count(), 2);
    assert!(bundle.issued_at_us > 0);
    assert_eq!(bundle.bundle_hash.len(), 64);
    assert_eq!(bundle.signature.len(), 128);

    bundle
        .verify_self_consistency()
        .expect("self-contained verify");
    assert!(bundle.verify().is_err());
    bundle
        .verify_with_public_key(&ledger.public_key_hex())
        .expect("pinned verify");
    let other = Ledger::in_memory().expect("other ledger");
    assert!(bundle
        .verify_with_public_key(&other.public_key_hex())
        .is_err());

    let json = bundle.to_json_pretty();
    assert!(json.starts_with("{\n  \"format\": \"qat-sijill/1\""));
    let parsed: SijillBundle = serde_json::from_str(&json).expect("parse proof");
    assert_eq!(parsed, bundle);
    assert_eq!(parsed.to_json_pretty(), json);
    assert_eq!(SijillBundle::from_json(&json).expect("from_json"), bundle);
    assert_eq!(
        SijillBundle::verify_json(&json).expect("verify_json"),
        bundle
    );
    let via_helper = qat_ledger::verify_sijill_json(&json).expect("verify_sijill_json");
    assert_eq!(via_helper, bundle);

    independent_verify_proof_json(&json);

    let markdown = bundle.to_markdown();
    assert!(markdown.starts_with("# QAT Sijill Proof\n"));
    assert!(markdown.contains(
        "**Self-verification:** UNPINNED - self-consistent under the embedded key; not a full pass"
    ));
    assert!(markdown.contains(&bundle.snapshot.head));
    assert!(markdown.contains(&bundle.bundle_hash));
    assert!(markdown.contains("web-01"));
    assert!(markdown.contains("CVE-2026-0001"));
    assert!(markdown.contains("runs_on"));
    assert!(markdown.contains("| 5 | edge |"));
    assert_eq!(
        bundle.canonical_payload().expect("payload"),
        canonical_json(&serde_json::json!({
            "format": bundle.format,
            "issued_at_us": bundle.issued_at_us,
            "ledger_public_key": bundle.ledger_public_key,
            "snapshot": bundle.snapshot,
        }))
    );
}

#[test]
fn proofs_for_earlier_checkouts_and_empty_ledgers_verify() {
    let ledger = evidence_ledger();
    let snapshot = ledger.checkout("").expect("head snapshot");
    let service_id = snapshot.records[1].id().to_string();
    let service_proof = ledger
        .export_sijill(&service_id)
        .expect("export at service");
    assert_eq!(service_proof.snapshot.record_count(), 2);
    assert_eq!(service_proof.snapshot.head, service_id);
    service_proof
        .verify_self_consistency()
        .expect("earlier proof verifies");
    independent_verify_proof_json(&service_proof.to_json_pretty());

    let between = ledger
        .export_sijill(&(T0 + 1_500).to_string())
        .expect("export between");
    assert_eq!(between.snapshot.as_of_us, T0 + 1_500);
    assert_eq!(between.snapshot.record_count(), 2);
    assert!(
        between.snapshot.as_of_us
            > between
                .snapshot
                .records
                .last()
                .expect("last")
                .created_at_us()
    );
    between
        .verify_self_consistency()
        .expect("between proof verifies");
    independent_verify_proof_json(&between.to_json_pretty());

    let empty_ledger = Ledger::in_memory().expect("empty ledger");
    let empty = empty_ledger.export_sijill("").expect("empty export");
    assert_eq!(empty.snapshot.head, "");
    assert!(empty.snapshot.is_empty());
    empty
        .verify_self_consistency()
        .expect("empty proof verifies");
    independent_verify_proof_json(&empty.to_json_pretty());
    let markdown = empty.to_markdown();
    assert!(markdown.contains("The snapshot contains no records."));
    assert!(markdown.contains(
        "**Self-verification:** UNPINNED - self-consistent under the embedded key; not a full pass"
    ));
    assert!(markdown.contains("(empty ledger)"));
    assert_eq!(empty.record_count(), 0);
}

#[test]
fn tampering_any_part_of_the_proof_json_is_rejected() {
    let ledger = evidence_ledger();
    let bundle = ledger.export_sijill("").expect("export");
    let original: Value = serde_json::from_str(&bundle.to_json_pretty()).expect("proof value");
    let first_id = bundle.snapshot.records[0].id().to_string();
    let last_node_id = bundle.snapshot.records[2].id().to_string();

    // Node label, mirrored in the records log and the node map.
    let mut value = original.clone();
    value["snapshot"]["records"][0]["node"]["label"] = Value::String("forged-host".into());
    value["snapshot"]["nodes"][&first_id]["label"] = Value::String("forged-host".into());
    expect_rejected(&value, "label change");

    // Only in the map: map/log mismatch plus signature.
    let mut value = original.clone();
    value["snapshot"]["nodes"][&first_id]["label"] = Value::String("forged-host".into());
    expect_rejected(&value, "map-only label change");

    // Attributes in both places.
    let mut value = original.clone();
    value["snapshot"]["records"][0]["node"]["attributes"]["address"] =
        Value::String("203.0.113.9".into());
    value["snapshot"]["nodes"][&first_id]["attributes"]["address"] =
        Value::String("203.0.113.9".into());
    expect_rejected(&value, "attribute change");

    // Evidence class flip.
    let mut value = original.clone();
    value["snapshot"]["records"][2]["node"]["evidence"] = Value::String("observed".into());
    value["snapshot"]["nodes"][&last_node_id]["evidence"] = Value::String("observed".into());
    expect_rejected(&value, "evidence flip");

    // Parent reference.
    let mut value = original.clone();
    value["snapshot"]["records"][2]["node"]["parents"] = serde_json::json!([first_id]);
    value["snapshot"]["nodes"][&last_node_id]["parents"] = serde_json::json!([first_id]);
    expect_rejected(&value, "parent change");

    // Record signature.
    let mut value = original.clone();
    value["snapshot"]["records"][1]["node"]["signature"] = Value::String("00".repeat(64));
    value["snapshot"]["nodes"][bundle.snapshot.records[1].id()]["signature"] =
        Value::String("00".repeat(64));
    expect_rejected(&value, "record signature change");

    // Record id (and the mirrored blake3).
    let mut value = original.clone();
    let second_id = bundle.snapshot.records[1].id().to_string();
    value["snapshot"]["records"][1]["node"]["id"] = Value::String("11".repeat(32));
    value["snapshot"]["records"][1]["node"]["blake3"] = Value::String("11".repeat(32));
    let moved = value["snapshot"]["nodes"]
        .as_object_mut()
        .expect("nodes")
        .remove(&second_id)
        .expect("node");
    value["snapshot"]["nodes"]
        .as_object_mut()
        .expect("nodes")
        .insert("11".repeat(32), moved);
    expect_rejected(&value, "record id change");

    // Chain link.
    let mut value = original.clone();
    value["snapshot"]["records"][1]["prev_hash"] = Value::String("22".repeat(32));
    expect_rejected(&value, "prev_hash change");

    // Bundle hash, signature, issued time, public key, format.
    let mut value = original.clone();
    value["bundle_hash"] = Value::String("33".repeat(32));
    expect_rejected(&value, "bundle_hash change");
    let mut value = original.clone();
    value["signature"] = Value::String("44".repeat(64));
    expect_rejected(&value, "bundle signature change");
    let mut value = original.clone();
    value["issued_at_us"] = Value::Number((bundle.issued_at_us + 1).into());
    expect_rejected(&value, "issued_at_us change");
    let mut value = original.clone();
    value["ledger_public_key"] = Value::String("55".repeat(32));
    expect_rejected(&value, "public key change");
    let mut value = original.clone();
    value["format"] = Value::String("qat-sijill/0".into());
    expect_rejected(&value, "format change");

    // Head, timestamp bound, and map count.
    let mut value = original.clone();
    value["snapshot"]["head"] = Value::String("66".repeat(32));
    expect_rejected(&value, "head change");
    let mut value = original.clone();
    value["snapshot"]["as_of_us"] = Value::Number(1.into());
    expect_rejected(&value, "as_of_us change");
    let mut value = original.clone();
    value["snapshot"]["nodes"]
        .as_object_mut()
        .expect("nodes")
        .remove(&first_id);
    expect_rejected(&value, "removed node map entry");

    // A consistent-looking truncated log (signature still covers the original payload).
    let mut value = original.clone();
    {
        let records = value["snapshot"]["records"]
            .as_array_mut()
            .expect("records");
        let removed = records.pop().expect("last record");
        let remaining_last = records.last().expect("remaining record");
        let new_head = if remaining_last["record_type"] == "node" {
            remaining_last["node"]["id"]
                .as_str()
                .expect("node id")
                .to_string()
        } else {
            remaining_last["edge"]["id"]
                .as_str()
                .expect("edge id")
                .to_string()
        };
        value["snapshot"]["head"] = Value::String(new_head);
        let removed_edge_id = removed["edge"]["id"].as_str().expect("edge id").to_string();
        value["snapshot"]["edges"]
            .as_object_mut()
            .expect("edges")
            .remove(&removed_edge_id);
    }
    expect_rejected(&value, "truncated consistent log");

    // Reordering records.
    let mut value = original.clone();
    value["snapshot"]["records"]
        .as_array_mut()
        .expect("records")
        .swap(1, 2);
    expect_rejected(&value, "reordered records");

    // Control: the untouched value still verifies, and its Markdown says so.
    let untouched: SijillBundle = serde_json::from_value(original).expect("untouched");
    untouched
        .verify_self_consistency()
        .expect("untouched verifies");
    assert!(untouched.to_markdown().contains(
        "**Self-verification:** UNPINNED - self-consistent under the embedded key; not a full pass"
    ));
}

#[test]
fn tampered_bundle_markdown_reports_invalid_verdict() {
    let ledger = evidence_ledger();
    let mut bundle = ledger.export_sijill("").expect("export");
    bundle.snapshot.head = "ab".repeat(32);
    assert!(bundle.verify_self_consistency().is_err());
    let markdown = bundle.to_markdown();
    assert!(
        markdown.contains("**Self-verification:** INVALID"),
        "{markdown}"
    );
    assert!(markdown.contains("INVALID - sijill proof verification failed"));
}

#[test]
fn write_sijill_writes_json_and_markdown_artifacts() {
    let ledger = evidence_ledger();
    let dir = tempfile::tempdir().expect("tempdir");
    let proof_path = dir.path().join("proofs").join("evidence.qat-proof");
    let bundle = ledger.write_sijill("", &proof_path).expect("write proof");
    assert!(proof_path.is_file());
    let text = std::fs::read_to_string(&proof_path).expect("read proof");
    assert!(text.ends_with('\n'));
    let parsed = SijillBundle::from_json(&text).expect("proof parses");
    assert_eq!(parsed, bundle);
    parsed
        .verify_self_consistency()
        .expect("written proof verifies");
    independent_verify_proof_json(&text);

    let markdown_path = dir.path().join("proofs").join("evidence.md");
    let md_bundle = ledger
        .write_sijill("", &markdown_path)
        .expect("write markdown");
    let markdown = std::fs::read_to_string(&markdown_path).expect("read markdown");
    assert!(markdown.starts_with("# QAT Sijill Proof"));
    assert!(markdown.contains(
        "**Self-verification:** UNPINNED - self-consistent under the embedded key; not a full pass"
    ));
    assert_eq!(md_bundle.snapshot, bundle.snapshot);
    md_bundle
        .verify_self_consistency()
        .expect("bundle behind markdown verifies");

    // A timestamp target produces the same snapshot as checkout.
    let timestamp = (T0 + 2_500).to_string();
    let timed_path = dir.path().join("timed.json");
    let timed = ledger
        .write_sijill(&timestamp, &timed_path)
        .expect("write timed");
    assert_eq!(
        timed.snapshot,
        ledger.checkout(&timestamp).expect("checkout")
    );
    assert_eq!(timed.snapshot.as_of_us, T0 + 2_500);
    assert_eq!(timed.snapshot.record_count(), 3);
    timed
        .verify_self_consistency()
        .expect("timed proof verifies");
    let timed_text = std::fs::read_to_string(&timed_path).expect("read timed");
    independent_verify_proof_json(&timed_text);

    // Writing over an existing proof replaces it atomically.
    let second = ledger.write_sijill("", &proof_path).expect("rewrite proof");
    second
        .verify_self_consistency()
        .expect("rewritten proof verifies");
    assert_eq!(
        SijillBundle::from_json(&std::fs::read_to_string(&proof_path).expect("read"))
            .expect("parse"),
        second
    );

    // Empty ledger proof on disk.
    let empty = Ledger::in_memory().expect("empty");
    let empty_path = dir.path().join("empty.qat-proof");
    let empty_bundle = empty.write_sijill("", &empty_path).expect("write empty");
    empty_bundle
        .verify_self_consistency()
        .expect("empty proof verifies");
    let empty_text = std::fs::read_to_string(&empty_path).expect("read empty");
    assert_eq!(
        SijillBundle::verify_json(&empty_text).expect("verify empty"),
        empty_bundle
    );
}

#[test]
fn malformed_proof_json_is_a_typed_error() {
    assert!(SijillBundle::from_json("not json").is_err());
    assert!(SijillBundle::verify_json("{}").is_err());
    assert!(qat_ledger::verify_sijill_json("[]").is_err());
    let ledger = evidence_ledger();
    let json = ledger.export_sijill("").expect("export").to_json_pretty();
    // Removing the signature field leaves a parseable bundle that must not verify.
    let mut value: Value = serde_json::from_str(&json).expect("json");
    value.as_object_mut().expect("object").remove("signature");
    let text = serde_json::to_string(&value).expect("serialize");
    if let Ok(bundle) = serde_json::from_str::<SijillBundle>(&text) {
        assert!(bundle.verify_self_consistency().is_err());
    }
}
