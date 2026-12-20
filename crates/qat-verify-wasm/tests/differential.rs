//! Differential tests: compare every accept/reject decision and every
//! diagnostic string against the real `qat-ledger` verifier.
//!
//! `qat-ledger` is a dev-dependency only (the crate + wasm artefact never link
//! it). These tests build real in-memory ledgers, export real Sijill bundles,
//! apply a corpus of mutations and assert that our report's `error` text is
//! exactly `LedgerError::to_string()` and that our `issues` join is exactly the
//! ledger's `ProofInvalid` payload. They also independently re-seal bundles
//! (recompute ids, digests, signatures, chain, mirrors, head and bundle
//! signature) — a byte-level test that our canonicalisation and signing match
//! the writer — including deliberately broken-but-correctly-signed bundles.

mod common;

use std::collections::BTreeMap;

use ed25519_dalek::{Signer, SigningKey};
use qat_ledger::{EdgeDraft, EvidenceClass, Ledger, NodeDraft, NodeKind};
use qat_verify_wasm::{
    blake3_digest_of, inspect_json, record_preimage, sha256_hex_of, LedgerNode, LedgerRecord,
    SijillBundle, VerifyReport, GENESIS_HASH,
};
use serde_json::{json, Value};

use common::*;

// ---------------------------------------------------------------------------
// Parity oracle and report invariants
// ---------------------------------------------------------------------------

fn assert_report_invariants(report: &VerifyReport) {
    assert_eq!(report.schema, "qat-verify-report/1");
    let mut expected_flagged: Vec<usize> = Vec::new();
    for (index, record) in report.records.iter().enumerate() {
        assert_eq!(record.position, index + 1);
        assert_eq!(record.status == "flagged", !record.issues.is_empty());
        assert_eq!(record.checks.all_ok(), record.issues.is_empty());
        assert_eq!(record.flags.is_empty(), record.issues.is_empty());
        if !record.issues.is_empty() {
            expected_flagged.push(index + 1);
        }
        let prefix = format!(
            "record at position {} (sequence {})",
            record.position, record.seq
        );
        for issue in &record.issues {
            assert!(
                issue.starts_with(&prefix),
                "issue {issue:?} is not attributed to {prefix:?}"
            );
        }
    }
    assert_eq!(report.flagged_records, expected_flagged);
    let checks_ok = report.checks.iter().all(|check| check.ok);
    assert_eq!(
        report.self_consistent,
        report.issues.is_empty() && checks_ok && report.flagged_records.is_empty()
    );
    assert_eq!(report.ok, report.identity_verified);
    assert!(!report.ok || report.self_consistent);
    if report.trust == "unpinned" {
        assert!(report.self_consistent);
        assert!(!report.ok);
        assert_eq!(report.verdict, "unpinned");
        assert!(report.error.is_none());
    } else if report.ok {
        assert_eq!(report.verdict, "valid");
        assert_eq!(report.trust, "pinned");
        assert!(report.error.is_none());
    } else if report.verdict == "invalid" && report.self_consistent {
        assert_eq!(report.trust, "mismatch");
        assert!(report.error.is_some());
    } else if report.verdict == "invalid" {
        assert_eq!(
            report.error.as_deref(),
            Some(
                format!(
                    "sijill proof verification failed: {}",
                    report.issues.join("; ")
                )
                .as_str()
            )
        );
        assert!(!report.issues.is_empty());
    } else {
        assert_eq!(report.verdict, "error");
    }
}

/// Compare our verifier with the real `qat-ledger` verifier for one JSON text.
fn assert_parity(json: &str, label: &str) {
    let real = qat_ledger::SijillBundle::verify_json(json);
    let report = inspect_json(json);
    assert_report_invariants(&report);
    match real {
        Ok(_) => {
            assert!(
                report.self_consistent,
                "[{label}] qat-ledger accepted, ours rejected: {:?}",
                report.error
            );
            assert!(
                !report.ok,
                "[{label}] unpinned self-consistency must not be a full pass"
            );
            assert_eq!(report.verdict, "unpinned", "[{label}]");
            assert_eq!(report.trust, "unpinned", "[{label}]");
            assert!(report.issues.is_empty(), "[{label}]");
            assert!(report.checks.iter().all(|check| check.ok), "[{label}]");
            assert!(
                report.records.iter().all(|record| record.status == "ok"),
                "[{label}]"
            );
        }
        Err(error) => {
            let expected = error.to_string();
            assert!(
                !report.self_consistent,
                "[{label}] qat-ledger rejected, ours accepted"
            );
            assert!(!report.ok, "[{label}] qat-ledger rejected, ours accepted");
            assert_eq!(
                report.error.as_deref(),
                Some(expected.as_str()),
                "[{label}] error text must match LedgerError::to_string()"
            );
            if let Some(inner) = expected.strip_prefix("sijill proof verification failed: ") {
                assert_eq!(report.verdict, "invalid", "[{label}]");
                assert_eq!(
                    report.issues.join("; "),
                    inner,
                    "[{label}] diagnostics must equal the ledger's ProofInvalid payload"
                );
            } else {
                assert_eq!(report.verdict, "error", "[{label}]");
                assert!(report.records.is_empty(), "[{label}]");
                assert!(report.checks.is_empty(), "[{label}]");
                assert_eq!(report.issues, vec![expected.clone()], "[{label}]");
            }
        }
    }
}

fn mutate_and_assert_parity(base: &Value, label: &str, mutate: impl FnOnce(&mut Value)) {
    let mut value = base.clone();
    mutate(&mut value);
    let text = serde_json::to_string(&value).expect("mutated value serializes");
    assert_parity(&text, label);
}

// ---------------------------------------------------------------------------
// Real ledger fixtures
// ---------------------------------------------------------------------------

/// A real in-memory ledger with tricky canonicalisation inputs (Unicode,
/// escaped controls, nested arrays/objects, floats, null, bool) exported to a
/// signed Sijill bundle. Record order: 4 nodes, then 2 edges.
fn typed_ledger_bundle() -> (SijillBundle, String) {
    let ledger = Ledger::in_memory().expect("in-memory ledger");
    let host = ledger
        .append_node(
            NodeDraft::new(NodeKind::Host, "host — قَطّ", EvidenceClass::Observed)
                .attribute("site", "Aqaba")
                .attribute("ratio", 1.5)
                .attribute("tags", json!(["lab", "edge"]))
                .attribute(
                    "nested",
                    json!({"z": [1, 2, {"b": true, "a": null}], "a": "line\nbreak\u{1}é"}),
                )
                .at(1_700_000_000_000_000),
        )
        .expect("append host");
    let service = ledger
        .append_node(
            NodeDraft::new(NodeKind::Service, "ledger-api", EvidenceClass::Observed)
                .parent(&host.id)
                .attribute("port", 8443)
                .attribute("tls", true)
                .at(1_700_000_001_000_000),
        )
        .expect("append service");
    let vulnerability = ledger
        .append_node(
            NodeDraft::new(
                NodeKind::Vulnerability,
                "stale proof",
                EvidenceClass::Inferred,
            )
            .parent(&service.id)
            .parent(&host.id)
            .attribute("cvss", 3.1)
            .attribute("cwe", "CWE-345")
            .at(1_700_000_002_000_000),
        )
        .expect("append vulnerability");
    let patch = ledger
        .append_node(
            NodeDraft::new(
                NodeKind::Patch,
                "earlier-node gate",
                EvidenceClass::Observed,
            )
            .parent(&vulnerability.id)
            .attribute("verified", true)
            .at(1_700_000_003_000_000),
        )
        .expect("append patch");
    ledger
        .append_edge(
            EdgeDraft::new(&service.id, &host.id, "runs_on", EvidenceClass::Observed)
                .at(1_700_000_004_000_000),
        )
        .expect("append edge 1");
    ledger
        .append_edge(
            EdgeDraft::new(
                &patch.id,
                &vulnerability.id,
                "mitigates",
                EvidenceClass::Inferred,
            )
            .at(1_700_000_005_000_000),
        )
        .expect("append edge 2");
    let exported = ledger.export_sijill("").expect("export sijill");
    let pretty = exported.to_json_pretty();
    let typed: SijillBundle =
        serde_json::from_str(&pretty).expect("our model parses the real qat-ledger export");
    (typed, pretty)
}

fn node_mut(bundle: &mut SijillBundle, index: usize) -> &mut LedgerNode {
    match &mut bundle.snapshot.records[index] {
        LedgerRecord::Node { node, .. } => node,
        LedgerRecord::Edge { .. } => panic!("record {index} is not a node"),
    }
}

fn test_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x42u8; 32])
}

/// Recompute the bundle payload hash and signature with `key`.
fn reseal_bundle_only(bundle: &mut SijillBundle, key: &SigningKey) {
    let payload = bundle.canonical_payload().expect("canonical payload");
    let digest = blake3_digest_of(payload.as_bytes());
    bundle.bundle_hash = hex::encode(digest);
    bundle.signature = hex::encode(key.sign(&digest).to_bytes());
}

/// Re-seal the whole bundle with a fresh key: translate parent/endpoint
/// references from old ids to the new content ids, re-sign every record and
/// the bundle, and rebuild the mirrors and head. The replay log's structure
/// (sequence, timestamps, labels, parents, ...) is otherwise preserved.
fn reseal_records(bundle: &mut SijillBundle, key: &SigningKey) {
    let public_key = hex::encode(key.verifying_key().to_bytes());
    bundle.ledger_public_key = public_key.clone();
    let mut previous = GENESIS_HASH.to_string();
    let mut nodes: BTreeMap<String, LedgerNode> = BTreeMap::new();
    let mut edges: BTreeMap<String, qat_verify_wasm::LedgerEdge> = BTreeMap::new();
    let mut remap: BTreeMap<String, String> = BTreeMap::new();

    for record in &mut bundle.snapshot.records {
        // Point the record at the previous record's new id, swap in the new
        // key, and translate earlier-id references to their new ids.
        match record {
            LedgerRecord::Node { prev_hash, node } => {
                *prev_hash = previous.clone();
                node.public_key = public_key.clone();
                for parent in node.parents.iter_mut() {
                    if let Some(new_id) = remap.get(parent) {
                        *parent = new_id.clone();
                    }
                }
            }
            LedgerRecord::Edge { prev_hash, edge } => {
                *prev_hash = previous.clone();
                edge.public_key = public_key.clone();
                if let Some(new_id) = remap.get(&edge.from) {
                    edge.from = new_id.clone();
                }
                if let Some(new_id) = remap.get(&edge.to) {
                    edge.to = new_id.clone();
                }
            }
        }

        let old_id = match record {
            LedgerRecord::Node { node, .. } => node.id.clone(),
            LedgerRecord::Edge { edge, .. } => edge.id.clone(),
        };
        let preview = record.clone();
        let preimage = record_preimage(&preview);
        let digest = blake3_digest_of(preimage.as_bytes());
        let id = hex::encode(digest);
        let sha256 = sha256_hex_of(preimage.as_bytes());
        let signature = hex::encode(key.sign(&digest).to_bytes());
        match record {
            LedgerRecord::Node { node, .. } => {
                node.id = id.clone();
                node.blake3 = id.clone();
                node.sha256 = sha256;
                node.signature = signature;
                nodes.insert(id.clone(), node.clone());
            }
            LedgerRecord::Edge { edge, .. } => {
                edge.id = id.clone();
                edge.blake3 = id.clone();
                edge.sha256 = sha256;
                edge.signature = signature;
                edges.insert(id.clone(), edge.clone());
            }
        }
        remap.insert(old_id, id.clone());
        previous = id;
    }

    bundle.snapshot.nodes = nodes;
    bundle.snapshot.edges = edges;
    bundle.snapshot.head = previous;
    reseal_bundle_only(bundle, key);
}

fn resealed_text(bundle: &SijillBundle) -> String {
    serde_json::to_string(bundle).expect("resealed bundle serializes")
}

/// Assert parity for an independently re-sealed bundle.
///
/// For the unmodified snapshot the caller also asserts that the real verifier
/// accepts it (proving byte-compatible canonicalisation and signing). For the
/// structural tampers below, the caller asserts the *only* issues are the
/// planted structural ones — never an accidental hash or signature mismatch —
/// and parity checks that qat-ledger rejects with the exact same diagnostics.
fn assert_resealed_parity(bundle: &SijillBundle, label: &str) -> VerifyReport {
    let text = resealed_text(bundle);
    assert_parity(&text, label);
    inspect_json(&text)
}

// ---------------------------------------------------------------------------
// Oracle tests over real bundles and mutations
// ---------------------------------------------------------------------------

#[test]
fn real_ledger_exports_match_the_oracle() {
    let (typed, pretty) = typed_ledger_bundle();
    assert_parity(&pretty, "clean real ledger export");
    let report = inspect_json(&pretty);
    assert!(report.self_consistent, "{:?}", report.error);
    assert!(!report.ok);
    assert_eq!(report.records.len(), 6);
    assert_eq!(report.snapshot.as_ref().unwrap().node_count, 4);
    assert_eq!(report.snapshot.as_ref().unwrap().edge_count, 2);
    assert!(report.records.iter().all(|record| record.checks.all_ok()));
    // Our typed view and the ledger's export agree on identity fields.
    assert_eq!(
        report.ledger_public_key.as_deref(),
        Some(typed.ledger_public_key.as_str())
    );
    assert_eq!(
        report.bundle_hash.as_deref(),
        Some(typed.bundle_hash.as_str())
    );
    assert_eq!(report.snapshot.as_ref().unwrap().head, typed.snapshot.head);
    // Parent/endpoint references are the earlier records' ids.
    let ids: Vec<String> = report
        .records
        .iter()
        .map(|record| record.id.clone())
        .collect();
    assert_eq!(
        report.records[2].parents,
        vec![ids[1].clone(), ids[0].clone()]
    );
    assert_eq!(report.records[4].from.as_deref(), Some(ids[1].as_str()));
    assert_eq!(report.records[4].to.as_deref(), Some(ids[0].as_str()));

    let compact = serde_json::to_string(&typed).unwrap();
    assert_parity(&compact, "clean export reserialised by our model");
    assert_parity(
        &serde_json::to_string_pretty(&typed).unwrap(),
        "clean export pretty-printed by our model",
    );

    // The checked-in vectors also agree with the real verifier.
    assert_parity(&read_fixture(CLEAN_VECTOR), "checked-in clean vector");
    assert_parity(&read_fixture(SMOKE_PROOF), "checked-in smoke proof");
    assert_parity(
        &read_fixture(SMOKE_BOM_TAMPERED),
        "checked-in BOM-tampered smoke proof",
    );
}

#[test]
fn empty_ledger_export_is_valid_with_zero_records() {
    let ledger = Ledger::in_memory().expect("in-memory ledger");
    let exported = ledger.export_sijill("").expect("export empty");
    let text = exported.to_json_pretty();
    assert_parity(&text, "empty ledger export");
    let report = inspect_json(&text);
    assert!(report.self_consistent, "{:?}", report.error);
    assert!(!report.ok);
    assert_eq!(report.verdict, "unpinned");
    assert!(report.records.is_empty());
    assert!(report.flagged_records.is_empty());
    assert!(report.issues.is_empty());
    assert!(report.checks.iter().all(|check| check.ok));
    let snapshot = report.snapshot.as_ref().unwrap();
    assert_eq!(snapshot.head, "");
    assert_eq!(snapshot.record_count, 0);
    assert_eq!(snapshot.node_count, 0);
    assert_eq!(snapshot.edge_count, 0);
    assert_eq!(snapshot.map_node_count, 0);
    assert_eq!(snapshot.map_edge_count, 0);
    assert_eq!(report.computed_bundle_hash, report.bundle_hash);
}

#[test]
fn every_node_kind_and_both_evidence_classes_are_accepted() {
    let ledger = Ledger::in_memory().expect("in-memory ledger");
    let mut previous: Option<String> = None;
    for (index, kind) in NodeKind::ALL.iter().enumerate() {
        let mut draft = NodeDraft::new(
            *kind,
            format!("kind-{kind}"),
            if index % 2 == 0 {
                EvidenceClass::Observed
            } else {
                EvidenceClass::Inferred
            },
        )
        .attribute("index", index as u64)
        .at(1_700_000_000_000_000 + index as i64 * 1_000);
        if let Some(parent) = &previous {
            draft = draft.parent(parent);
        }
        let node = ledger.append_node(draft).expect("append node kind");
        previous = Some(node.id);
    }
    let snapshot = ledger.checkout("").expect("checkout");
    let node_ids: Vec<String> = snapshot
        .records
        .iter()
        .filter_map(|record| record.node().map(|node| node.id.clone()))
        .collect();
    assert_eq!(node_ids.len(), 11);
    ledger
        .append_edge(
            EdgeDraft::new(
                &node_ids[10],
                &node_ids[0],
                "depends_on",
                EvidenceClass::Inferred,
            )
            .at(1_700_000_000_100_000),
        )
        .expect("append edge");
    let text = ledger.export_sijill("").expect("export").to_json_pretty();
    assert_parity(&text, "all eleven node kinds");
    let report = inspect_json(&text);
    assert!(report.self_consistent, "{:?}", report.error);
    assert!(!report.ok);
    assert_eq!(report.records.len(), 12);
    let kinds: Vec<&str> = report
        .records
        .iter()
        .filter_map(|record| record.node_kind)
        .collect();
    for expected in [
        "host",
        "service",
        "binary",
        "symbol",
        "vulnerability",
        "exploit_chain",
        "patch",
        "decoy_node",
        "syscall_event",
        "skill_artifact",
        "operator_decision",
    ] {
        assert!(kinds.contains(&expected), "missing node kind {expected}");
    }
    assert!(report
        .records
        .iter()
        .any(|record| record.evidence == "inferred"));
    assert!(report
        .records
        .iter()
        .any(|record| record.evidence == "observed"));
}

#[test]
fn bench_v0_clean_and_tampered_proofs_match_the_oracle() {
    let clean = read_repo_text(BENCH_PROOF_REL);
    assert_parity(&clean, "QB-01 clean 300-record proof");
    let report = inspect_json(&clean);
    assert!(report.self_consistent);
    assert!(!report.ok);
    assert_eq!(report.records.len(), 300);
    let tampered = read_repo_text(BENCH_TAMPERED_REL);
    assert_parity(&tampered, "QB-01 tampered 300-record proof");
    let report = inspect_json(&tampered);
    assert!(!report.ok);
    assert_eq!(report.records.len(), 300);
    assert_eq!(
        failed_checks(&report),
        vec!["nodes_mirror", "bundle_hash", "bundle_signature"]
    );
}

#[test]
fn raw_json_tampering_matches_the_oracle() {
    let (_, pretty) = typed_ledger_bundle();
    let base: Value = serde_json::from_str(&pretty).expect("bundle JSON");
    let ids = clean_record_ids(&base);
    let first_node_key = ids[0].clone();
    let last_edge_key = ids[5].clone();

    // --- envelope ---------------------------------------------------------
    mutate_and_assert_parity(&base, "format changed", |value| {
        value["format"] = json!("qat-sijill/0");
    });
    mutate_and_assert_parity(&base, "issued_at_us + 1", |value| {
        let current = value["issued_at_us"].as_i64().unwrap();
        value["issued_at_us"] = json!(current + 1);
    });
    mutate_and_assert_parity(&base, "bundle_hash flipped", |value| {
        flip_hex_at(value, "/bundle_hash");
    });
    mutate_and_assert_parity(&base, "bundle signature flipped", |value| {
        flip_hex_at(value, "/signature");
    });
    mutate_and_assert_parity(&base, "ledger key replaced (11..)", |value| {
        value["ledger_public_key"] = json!("11".repeat(32));
    });
    mutate_and_assert_parity(&base, "ledger key replaced (00..)", |value| {
        value["ledger_public_key"] = json!("00".repeat(32));
    });
    mutate_and_assert_parity(&base, "ledger key truncated", |value| {
        value["ledger_public_key"] = json!("abcd");
    });
    mutate_and_assert_parity(&base, "ledger key uppercased", |value| {
        let key = value["ledger_public_key"].as_str().unwrap().to_uppercase();
        value["ledger_public_key"] = json!(key);
    });
    mutate_and_assert_parity(&base, "record public_key replaced (22..)", |value| {
        value["snapshot"]["records"][1]["node"]["public_key"] = json!("22".repeat(32));
    });

    // --- record content / chain / signature ------------------------------
    mutate_and_assert_parity(&base, "node label edited in record only", |value| {
        value["snapshot"]["records"][0]["node"]["label"] = json!("host — TAMPERED");
    });
    mutate_and_assert_parity(&base, "node label edited in record and mirror", |value| {
        value["snapshot"]["records"][0]["node"]["label"] = json!("host — TAMPERED");
        value["snapshot"]["nodes"][&first_node_key]["label"] = json!("host — TAMPERED");
    });
    mutate_and_assert_parity(&base, "attribute edited in record only", |value| {
        value["snapshot"]["records"][0]["node"]["attributes"]["site"] = json!("Amman");
    });
    mutate_and_assert_parity(&base, "sha256 field flipped", |value| {
        flip_hex_at(value, "/snapshot/records/1/node/sha256");
    });
    mutate_and_assert_parity(&base, "blake3 field flipped", |value| {
        flip_hex_at(value, "/snapshot/records/1/node/blake3");
    });
    mutate_and_assert_parity(&base, "record signature flipped", |value| {
        flip_hex_at(value, "/snapshot/records/1/node/signature");
    });
    mutate_and_assert_parity(&base, "prev_hash flipped", |value| {
        flip_hex_at(value, "/snapshot/records/1/prev_hash");
    });
    mutate_and_assert_parity(&base, "sequence changed", |value| {
        value["snapshot"]["records"][1]["node"]["sequence"] = json!(99);
    });
    mutate_and_assert_parity(&base, "timestamp regressed", |value| {
        value["snapshot"]["records"][1]["node"]["created_at_us"] = json!(1);
    });
    mutate_and_assert_parity(&base, "parent replaces with unknown valid hash", |value| {
        value["snapshot"]["records"][2]["node"]["parents"] = json!(["ab".repeat(32)]);
    });
    mutate_and_assert_parity(&base, "parent set to a later record's id", |value| {
        value["snapshot"]["records"][1]["node"]["parents"] = json!([ids[2].clone()]);
    });
    mutate_and_assert_parity(&base, "duplicate parent", |value| {
        value["snapshot"]["records"][2]["node"]["parents"] =
            json!([ids[1].clone(), ids[1].clone()]);
    });
    mutate_and_assert_parity(&base, "parent is not a hash", |value| {
        value["snapshot"]["records"][2]["node"]["parents"] = json!(["not-a-hash"]);
    });
    mutate_and_assert_parity(&base, "edge source unknown", |value| {
        value["snapshot"]["records"][4]["edge"]["from"] = json!("ab".repeat(32));
    });
    mutate_and_assert_parity(&base, "edge target unknown", |value| {
        value["snapshot"]["records"][4]["edge"]["to"] = json!("ab".repeat(32));
    });
    mutate_and_assert_parity(&base, "edge endpoint is not a hash", |value| {
        value["snapshot"]["records"][4]["edge"]["from"] = json!("not-a-hash");
    });
    mutate_and_assert_parity(&base, "edge relation edited", |value| {
        value["snapshot"]["records"][4]["edge"]["relation"] = json!("owns");
    });
    mutate_and_assert_parity(&base, "record id invalid hex", |value| {
        value["snapshot"]["records"][0]["node"]["id"] = json!("xyz");
    });

    // --- snapshot structure ----------------------------------------------
    mutate_and_assert_parity(&base, "last record dropped", |value| {
        value["snapshot"]["records"].as_array_mut().unwrap().pop();
    });
    mutate_and_assert_parity(&base, "first record duplicated at tail", |value| {
        let copy = value["snapshot"]["records"][0].clone();
        value["snapshot"]["records"]
            .as_array_mut()
            .unwrap()
            .push(copy);
    });
    mutate_and_assert_parity(&base, "records swapped 0 and 1", |value| {
        value["snapshot"]["records"]
            .as_array_mut()
            .unwrap()
            .swap(0, 1);
    });
    mutate_and_assert_parity(&base, "records swapped 1 and 2", |value| {
        value["snapshot"]["records"]
            .as_array_mut()
            .unwrap()
            .swap(1, 2);
    });
    mutate_and_assert_parity(&base, "node missing from mirror", |value| {
        value["snapshot"]["nodes"]
            .as_object_mut()
            .unwrap()
            .remove(&first_node_key);
    });
    mutate_and_assert_parity(&base, "edge missing from mirror", |value| {
        value["snapshot"]["edges"]
            .as_object_mut()
            .unwrap()
            .remove(&last_edge_key);
    });
    mutate_and_assert_parity(&base, "mirror node label edited", |value| {
        value["snapshot"]["nodes"][&first_node_key]["label"] = json!("mirror-only");
    });
    mutate_and_assert_parity(&base, "mirror node parent edited", |value| {
        value["snapshot"]["nodes"][&first_node_key]["parents"] = json!(["ab".repeat(32)]);
    });
    mutate_and_assert_parity(&base, "mirror node attributes edited", |value| {
        value["snapshot"]["nodes"][&first_node_key]["attributes"]["site"] = json!("Amman");
    });
    mutate_and_assert_parity(&base, "bogus mirror node added", |value| {
        let clone = value["snapshot"]["nodes"][&first_node_key].clone();
        value["snapshot"]["nodes"]["ab".repeat(32)] = clone;
    });
    mutate_and_assert_parity(&base, "bogus mirror edge added", |value| {
        let clone = value["snapshot"]["edges"][&last_edge_key].clone();
        value["snapshot"]["edges"]["ab".repeat(32)] = clone;
    });
    mutate_and_assert_parity(&base, "head changed", |value| {
        value["snapshot"]["head"] = json!("cd".repeat(32));
    });
    mutate_and_assert_parity(&base, "as_of_us set to 1", |value| {
        value["snapshot"]["as_of_us"] = json!(1);
    });
    mutate_and_assert_parity(&base, "as_of_us moved later (still valid)", |value| {
        value["snapshot"]["as_of_us"] = json!(1_800_000_000_000_000i64);
    });

    // --- serde shape: unknowns ignored, wrong shapes rejected ------------
    mutate_and_assert_parity(&base, "unknown top-level field is ignored", |value| {
        value["unknown_top_level"] = json!({"ignored": true});
    });
    mutate_and_assert_parity(&base, "unknown snapshot field is ignored", |value| {
        value["snapshot"]["unknown_snapshot_field"] = json!(true);
    });
    mutate_and_assert_parity(&base, "unknown record field is ignored", |value| {
        value["snapshot"]["records"][0]["unknown_record_field"] = json!("ignored");
    });
    mutate_and_assert_parity(&base, "unknown node field is ignored", |value| {
        value["snapshot"]["records"][0]["node"]["unknown_node_field"] = json!([1, 2]);
    });
    mutate_and_assert_parity(&base, "unknown evidence is rejected", |value| {
        value["snapshot"]["records"][0]["node"]["evidence"] = json!("maybe");
    });
    mutate_and_assert_parity(&base, "unknown node kind is rejected", |value| {
        value["snapshot"]["records"][0]["node"]["kind"] = json!("bogus");
    });
    mutate_and_assert_parity(&base, "unknown record_type is rejected", |value| {
        value["snapshot"]["records"][0]["record_type"] = json!("nodee");
    });
    mutate_and_assert_parity(&base, "record_type edge without edge payload", |value| {
        value["snapshot"]["records"][0]["record_type"] = json!("edge");
    });
    mutate_and_assert_parity(&base, "missing format", |value| {
        value.as_object_mut().unwrap().remove("format");
    });
    mutate_and_assert_parity(&base, "missing bundle_hash", |value| {
        value.as_object_mut().unwrap().remove("bundle_hash");
    });
    mutate_and_assert_parity(&base, "missing snapshot.head", |value| {
        value["snapshot"].as_object_mut().unwrap().remove("head");
    });
    mutate_and_assert_parity(&base, "missing node.signature", |value| {
        value["snapshot"]["records"][0]["node"]
            .as_object_mut()
            .unwrap()
            .remove("signature");
    });
    mutate_and_assert_parity(&base, "missing node.attributes", |value| {
        value["snapshot"]["records"][0]["node"]
            .as_object_mut()
            .unwrap()
            .remove("attributes");
    });
    mutate_and_assert_parity(&base, "issued_at_us is a string", |value| {
        value["issued_at_us"] = json!("0");
    });
    mutate_and_assert_parity(&base, "sequence is negative", |value| {
        value["snapshot"]["records"][0]["node"]["sequence"] = json!(-1);
    });
    mutate_and_assert_parity(&base, "attributes is an array", |value| {
        value["snapshot"]["records"][0]["node"]["attributes"] = json!([]);
    });
    mutate_and_assert_parity(&base, "bundle_hash is null", |value| {
        value["bundle_hash"] = json!(null);
    });
    mutate_and_assert_parity(&base, "snapshot is null", |value| {
        value["snapshot"] = json!(null);
    });
    mutate_and_assert_parity(&base, "attribute escapes and unicode edited", |value| {
        value["snapshot"]["records"][0]["node"]["attributes"]["note"] =
            json!("line\nbreak\u{1}é \\ \"quoted\"");
    });
}

#[test]
fn malformed_raw_inputs_match_the_oracle() {
    let (_, pretty) = typed_ledger_bundle();
    let cases: Vec<(&str, String)> = vec![
        ("empty", String::new()),
        ("whitespace", "  \n\t ".to_string()),
        ("garbage", "not json".to_string()),
        ("truncated", "{".to_string()),
        ("array", "[]".to_string()),
        ("null", "null".to_string()),
        ("number", "42".to_string()),
        ("empty object", "{}".to_string()),
        ("trailing data", format!("{pretty} trailing")),
        ("BOM prefix", format!("\u{feff}{pretty}")),
        (
            "duplicate format key",
            pretty.replacen(
                "\"format\": \"qat-sijill/1\",",
                "\"format\": \"qat-sijill/1\",\n  \"format\": \"qat-sijill/1\",",
                1,
            ),
        ),
        (
            "duplicate signature key",
            pretty.replacen(
                "  \"signature\": ",
                "  \"signature\": \"00\",\n  \"signature\": ",
                1,
            ),
        ),
    ];
    for (label, text) in &cases {
        assert_parity(text, label);
    }
}

// ---------------------------------------------------------------------------
// Independently re-sealed bundles (writer byte-compatibility + structural only)
// ---------------------------------------------------------------------------

#[test]
fn independently_resealed_intact_bundle_is_accepted_by_the_real_verifier() {
    let (mut bundle, _) = typed_ledger_bundle();
    let key = test_signing_key();
    reseal_records(&mut bundle, &key);
    // Sanity: our model changed the key and recomputed every id.
    assert_ne!(
        bundle.ledger_public_key,
        typed_ledger_bundle().0.ledger_public_key
    );
    let text = resealed_text(&bundle);
    assert!(
        qat_ledger::SijillBundle::verify_json(&text).is_ok(),
        "qat-ledger rejected our independently re-sealed intact bundle: {:?}",
        qat_ledger::SijillBundle::verify_json(&text)
            .err()
            .map(|error| error.to_string())
    );
    let report = assert_resealed_parity(&bundle, "independently re-sealed intact bundle");
    assert!(report.self_consistent, "{:?}", report.error);
    assert!(!report.ok);
    assert_eq!(report.records.len(), 6);
    assert_eq!(report.records[2].parents.len(), 2);
    assert_eq!(
        report.records[4].to.as_deref(),
        Some(report.records[0].id.as_str())
    );
}

#[test]
fn resealed_bad_parent_is_rejected_for_the_parent_alone() {
    let (mut bundle, _) = typed_ledger_bundle();
    node_mut(&mut bundle, 2).parents = vec!["ab".repeat(32)];
    reseal_records(&mut bundle, &test_signing_key());
    let report = assert_resealed_parity(&bundle, "re-sealed fake parent");
    assert!(!report.ok);
    assert_eq!(report.flagged_records, vec![3]);
    assert_eq!(report.records[2].flags, vec!["parent-not-earlier"]);
    assert_eq!(
        report.records[2].issues,
        vec![
            "record at position 3 (sequence 3): parent abababababababababababababababababababababababababababababababab is not an earlier node in the chain"
                .to_string()
        ]
    );
    // Nothing else: chain, content hashes, signatures and mirrors all verify.
    assert!(report.checks.iter().all(|check| check.ok));
    assert_eq!(report.issues.len(), 1);
}

#[test]
fn resealed_duplicate_parent_is_rejected_for_duplication_alone() {
    let (mut bundle, _) = typed_ledger_bundle();
    let earlier = match &bundle.snapshot.records[2] {
        LedgerRecord::Node { node, .. } => node.parents[0].clone(),
        _ => unreachable!(),
    };
    node_mut(&mut bundle, 2).parents = vec![earlier.clone(), earlier];
    reseal_records(&mut bundle, &test_signing_key());
    let report = assert_resealed_parity(&bundle, "re-sealed duplicate parent");
    assert!(!report.ok);
    assert_eq!(report.flagged_records, vec![3]);
    assert_eq!(report.records[2].flags, vec!["duplicate-parent"]);
    assert_eq!(report.records[2].issues.len(), 1);
    assert!(report.records[2].issues[0]
        .starts_with("record at position 3 (sequence 3): duplicate parent "));
    assert!(report.checks.iter().all(|check| check.ok));
}

#[test]
fn resealed_forward_parent_reference_is_rejected_even_though_re_signed() {
    let (mut bundle, _) = typed_ledger_bundle();
    let later_node_id = match &bundle.snapshot.records[2] {
        LedgerRecord::Node { node, .. } => node.id.clone(),
        _ => unreachable!(),
    };
    // Record 2 (service) points at record 3 (vulnerability): a valid id, but
    // not an *earlier* node. Re-sealing recomputes all ids; the old later id
    // is no longer present, so the parent must still be rejected.
    node_mut(&mut bundle, 1).parents = vec![later_node_id];
    reseal_records(&mut bundle, &test_signing_key());
    let report = assert_resealed_parity(&bundle, "re-sealed forward parent reference");
    assert!(!report.ok);
    assert_eq!(report.flagged_records, vec![2]);
    assert_eq!(report.records[1].flags, vec!["parent-not-earlier"]);
    assert!(report.records[1].checks.content_blake3);
    assert!(report.records[1].checks.signature);
    assert!(report.records[1].checks.dag == false);
    assert!(report.checks.iter().all(|check| check.ok));
}

#[test]
fn resealed_bad_edge_endpoint_is_rejected_for_the_endpoint_alone() {
    let (mut bundle, _) = typed_ledger_bundle();
    match &mut bundle.snapshot.records[4] {
        LedgerRecord::Edge { edge, .. } => edge.from = "ab".repeat(32),
        _ => unreachable!(),
    }
    reseal_records(&mut bundle, &test_signing_key());
    let report = assert_resealed_parity(&bundle, "re-sealed unknown edge source");
    assert!(!report.ok);
    assert_eq!(report.flagged_records, vec![5]);
    assert_eq!(report.records[4].flags, vec!["edge-source-not-earlier"]);
    assert_eq!(report.records[4].issues.len(), 1);
    assert!(report.records[4].issues[0].contains(": edge source "));
    assert!(report.checks.iter().all(|check| check.ok));
}

#[test]
fn resealed_sequence_gap_is_rejected_for_the_sequence_alone() {
    let (mut bundle, _) = typed_ledger_bundle();
    node_mut(&mut bundle, 1).sequence = 99;
    reseal_records(&mut bundle, &test_signing_key());
    let report = assert_resealed_parity(&bundle, "re-sealed sequence gap");
    assert!(!report.ok);
    assert_eq!(report.flagged_records, vec![2]);
    assert_eq!(report.records[1].flags, vec!["sequence"]);
    assert_eq!(
        report.records[1].issues,
        vec![
            "record at position 2 (sequence 99): sequence is not contiguous from 1 (expected 2)"
                .to_string()
        ]
    );
    assert!(report.checks.iter().all(|check| check.ok));
}

#[test]
fn resealed_timestamp_regression_is_rejected_for_the_timestamp_alone() {
    let (mut bundle, _) = typed_ledger_bundle();
    let previous = node_mut(&mut bundle, 0).created_at_us;
    node_mut(&mut bundle, 1).created_at_us = 1;
    reseal_records(&mut bundle, &test_signing_key());
    let report = assert_resealed_parity(&bundle, "re-sealed timestamp regression");
    assert!(!report.ok);
    assert_eq!(report.flagged_records, vec![2]);
    assert_eq!(report.records[1].flags, vec!["timestamp"]);
    assert_eq!(
        report.records[1].issues,
        vec![format!(
            "record at position 2 (sequence 2): timestamp goes backwards ({previous} -> 1)"
        )]
    );
    assert!(report.checks.iter().all(|check| check.ok));
}

#[test]
fn resealed_bad_head_and_early_as_of_and_broken_mirror_are_rejected() {
    // Wrong head, correctly signed payload.
    let (mut bundle, _) = typed_ledger_bundle();
    reseal_records(&mut bundle, &test_signing_key());
    bundle.snapshot.head = "cd".repeat(32);
    reseal_bundle_only(&mut bundle, &test_signing_key());
    let report = assert_resealed_parity(&bundle, "re-sealed wrong head");
    assert!(!report.ok);
    assert_eq!(failed_checks(&report), vec!["head"]);
    assert_eq!(report.flagged_records, Vec::<usize>::new());
    assert_eq!(
        report.issues,
        vec![format!(
            "snapshot head {:?} does not equal the newest record id {:?}",
            "cd".repeat(32),
            bundle.snapshot.records.last().unwrap().id()
        )]
    );

    // as_of_us before the newest record, correctly signed payload.
    let (mut bundle, _) = typed_ledger_bundle();
    reseal_records(&mut bundle, &test_signing_key());
    let last_ts = bundle.snapshot.records.last().unwrap().created_at_us();
    bundle.snapshot.as_of_us = 1;
    reseal_bundle_only(&mut bundle, &test_signing_key());
    let report = assert_resealed_parity(&bundle, "re-sealed early as_of_us");
    assert!(!report.ok);
    assert_eq!(failed_checks(&report), vec!["as_of"]);
    assert_eq!(
        report.issues,
        vec![format!(
            "snapshot as_of_us 1 precedes the newest included record timestamp {last_ts}"
        )]
    );

    // Mirror break: remove a node from the map and re-sign the payload.
    let (mut bundle, _) = typed_ledger_bundle();
    reseal_records(&mut bundle, &test_signing_key());
    let removed_id = bundle.snapshot.records[0].id().to_string();
    bundle.snapshot.nodes.remove(&removed_id);
    reseal_bundle_only(&mut bundle, &test_signing_key());
    let report = assert_resealed_parity(&bundle, "re-sealed node mirror removal");
    assert!(!report.ok);
    assert_eq!(failed_checks(&report), vec!["nodes_mirror"]);
    assert_eq!(report.flagged_records, Vec::<usize>::new());
    assert_eq!(
        report.issues,
        vec!["snapshot.nodes does not exactly mirror the node records in the replay log"]
    );

    // Mirror edit: change a mirrored label and re-sign the payload.
    let (mut bundle, _) = typed_ledger_bundle();
    reseal_records(&mut bundle, &test_signing_key());
    let first_id = bundle.snapshot.records[0].id().to_string();
    bundle.snapshot.nodes.get_mut(&first_id).unwrap().label = "mirror-only tamper".to_string();
    reseal_bundle_only(&mut bundle, &test_signing_key());
    let report = assert_resealed_parity(&bundle, "re-sealed mirror label edit");
    assert!(!report.ok);
    assert_eq!(failed_checks(&report), vec!["nodes_mirror"]);
    assert_eq!(report.flagged_records, Vec::<usize>::new());
    assert_eq!(
        report.issues,
        vec!["snapshot.nodes does not exactly mirror the node records in the replay log"]
    );

    // Edge mirror break.
    let (mut bundle, _) = typed_ledger_bundle();
    reseal_records(&mut bundle, &test_signing_key());
    let edge_id = match bundle.snapshot.records.last().unwrap() {
        LedgerRecord::Edge { edge, .. } => edge.id.clone(),
        _ => unreachable!(),
    };
    bundle.snapshot.edges.remove(&edge_id);
    reseal_bundle_only(&mut bundle, &test_signing_key());
    let report = assert_resealed_parity(&bundle, "re-sealed edge mirror removal");
    assert!(!report.ok);
    assert_eq!(failed_checks(&report), vec!["edges_mirror"]);
    assert_eq!(
        report.issues,
        vec!["snapshot.edges does not exactly mirror the edge records in the replay log"]
    );
}
