//! Targeted tamper scenarios on the checked-in clean vector: precise
//! per-record status, flags and diagnostics for label, hash, signature,
//! prev_hash, parent-DAG, edge, mirror, head, as_of and envelope edits.

mod common;

use common::*;
use qat_verify_wasm::{inspect_json, SijillBundle};
use serde_json::json;

const CLEAN_KEY: &str = "de8112f22ff9924d35b5da4874dc8d572d1721e0e3983f05f7e22119bcd53bdc";
const CLEAN_BUNDLE_HASH: &str = "1dca13244f0e5e309f969a574f467f21744b6ca6f98db286524ae955f0382ba9";
const CLEAN_HEAD: &str = "bc8f416886a4883e4193b5a5a554fdd31e89a08bb93c837e83295f9038d6f87c";
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const ZERO_HASH: &str = "1111111111111111111111111111111111111111111111111111111111111111";

#[test]
fn label_tamper_in_the_record_is_localised_to_record_one() {
    let mut value = clean_value();
    value["snapshot"]["records"][0]["node"]["label"] = json!("TAMPERED gateway — Aqaba");
    let report = inspect_value(&value);

    assert!(!report.ok);
    assert_eq!(report.verdict, "invalid");
    assert_eq!(report.flagged_records, vec![1]);
    assert_eq!(report.records[0].status, "flagged");
    assert!(report.records[1..]
        .iter()
        .all(|record| record.status == "ok"));

    let first = &report.records[0];
    assert_eq!(
        first.flags,
        vec!["content-blake3", "content-sha256", "signature"]
    );
    assert_eq!(first.issues.len(), 3);
    assert_eq!(
        first.issues[0],
        "record at position 1 (sequence 1): BLAKE3 digest does not match the canonical preimage"
    );
    assert_eq!(
        first.issues[1],
        "record at position 1 (sequence 1): SHA-256 digest does not match the canonical preimage"
    );
    assert!(
        first.issues[2]
            .starts_with("record at position 1 (sequence 1): Ed25519 signature does not verify: "),
        "unexpected: {}",
        first.issues[2]
    );
    // The record's declared id equals its declared blake3 field; only the
    // recomputed digest betrays the edit.
    assert!(first.checks.blake3_equals_id);
    assert!(first.checks.prev_hash);
    assert!(first.checks.dag);
    assert!(first.checks.id_format);
    assert!(first.checks.id_unique);
    assert!(!first.checks.content_blake3);
    assert!(!first.checks.content_sha256);
    assert!(!first.checks.signature);
    assert_ne!(first.computed_blake3, first.id);
    assert_eq!(
        first.issues[0],
        format!(
            "record at position 1 (sequence 1): BLAKE3 digest does not match the canonical preimage"
        )
    );
    assert_eq!(
        failed_checks(&report),
        vec!["nodes_mirror", "bundle_hash", "bundle_signature"]
    );
    assert_eq!(report.issues.len(), 6);
    assert_eq!(
        report.issues[3],
        "snapshot.nodes does not exactly mirror the node records in the replay log"
    );
    assert_eq!(
        report.issues[4],
        "bundle_hash does not match the canonical bundle payload"
    );
    assert!(report.issues[5].starts_with("bundle signature: "));
}

#[test]
fn label_tamper_in_record_and_mirror_still_fails_record_crypto_and_bundle() {
    let mut value = clean_value();
    let id = clean_record_ids(&value)[0].clone();
    value["snapshot"]["records"][0]["node"]["label"] = json!("TAMPERED gateway — Aqaba");
    value["snapshot"]["nodes"][&id]["label"] = json!("TAMPERED gateway — Aqaba");
    let report = inspect_value(&value);

    assert_eq!(report.flagged_records, vec![1]);
    assert_eq!(
        report.records[0].flags,
        vec!["content-blake3", "content-sha256", "signature"]
    );
    assert_eq!(
        failed_checks(&report),
        vec!["bundle_hash", "bundle_signature"],
        "mirror passes when both copies are edited; only record crypto and bundle hash/signature detect it"
    );
    assert!(
        report
            .checks
            .iter()
            .find(|c| c.id == "nodes_mirror")
            .unwrap()
            .ok
    );
    assert_eq!(report.issues.len(), 5);
}

#[test]
fn sha256_field_tamper_flags_exactly_content_sha256() {
    let mut value = clean_value();
    flip_hex_at(&mut value, "/snapshot/records/2/node/sha256");
    let report = inspect_value(&value);

    assert_eq!(report.flagged_records, vec![3]);
    let record = &report.records[2];
    assert_eq!(record.status, "flagged");
    assert_eq!(record.flags, vec!["content-sha256"]);
    assert_eq!(
        record.issues,
        vec![
            "record at position 3 (sequence 3): SHA-256 digest does not match the canonical preimage"
                .to_string()
        ]
    );
    assert!(record.checks.content_blake3);
    assert!(record.checks.signature);
    assert!(!record.checks.content_sha256);
    assert_ne!(record.computed_sha256, record.sha256);
    assert_eq!(record.computed_blake3, record.id);
    assert_eq!(
        failed_checks(&report),
        vec!["nodes_mirror", "bundle_hash", "bundle_signature"]
    );
}

#[test]
fn blake3_field_tamper_flags_field_equality_and_content_hash() {
    let mut value = clean_value();
    flip_hex_at(&mut value, "/snapshot/records/2/node/blake3");
    let report = inspect_value(&value);

    assert_eq!(report.flagged_records, vec![3]);
    let record = &report.records[2];
    assert_eq!(record.flags, vec!["blake3-field", "content-blake3"]);
    assert_eq!(record.issues.len(), 2);
    assert_eq!(
        record.issues[0],
        "record at position 3 (sequence 3): blake3 field does not equal id"
    );
    assert_eq!(
        record.issues[1],
        "record at position 3 (sequence 3): BLAKE3 digest does not match the canonical preimage"
    );
    assert!(!record.checks.blake3_equals_id);
    assert!(!record.checks.content_blake3);
    assert!(record.checks.content_sha256);
    assert!(record.checks.signature);
}

#[test]
fn record_signature_tamper_flags_exactly_signature() {
    let mut value = clean_value();
    flip_hex_at(&mut value, "/snapshot/records/3/node/signature");
    let report = inspect_value(&value);

    assert_eq!(report.flagged_records, vec![4]);
    let record = &report.records[3];
    assert_eq!(record.status, "flagged");
    assert_eq!(record.flags, vec!["signature"]);
    assert_eq!(record.issues.len(), 1);
    assert!(
        record.issues[0]
            .starts_with("record at position 4 (sequence 4): Ed25519 signature does not verify: "),
        "unexpected: {}",
        record.issues[0]
    );
    assert!(record.checks.content_blake3);
    assert!(record.checks.content_sha256);
    assert!(record.checks.prev_hash);
    assert!(record.checks.dag);
    assert!(!record.checks.signature);
    assert_eq!(
        failed_checks(&report),
        vec!["nodes_mirror", "bundle_hash", "bundle_signature"]
    );
}

#[test]
fn prev_hash_tamper_flags_the_chain_link_and_invalidates_the_preimage() {
    let mut value = clean_value();
    flip_hex_at(&mut value, "/snapshot/records/2/prev_hash");
    let report = inspect_value(&value);

    assert_eq!(report.flagged_records, vec![3]);
    let record = &report.records[2];
    // prev_hash is inside the canonical preimage, so editing it also breaks
    // the BLAKE3/SHA-256 content hashes and the record signature. The ledger
    // reports the chain-link issue first.
    assert_eq!(
        record.flags,
        vec!["prev-hash", "content-blake3", "content-sha256", "signature"]
    );
    assert_eq!(
        record.issues[0],
        "record at position 3 (sequence 3): prev_hash does not match the previous record id"
    );
    assert_eq!(
        record.issues[1],
        "record at position 3 (sequence 3): BLAKE3 digest does not match the canonical preimage"
    );
    assert_eq!(
        record.issues[2],
        "record at position 3 (sequence 3): SHA-256 digest does not match the canonical preimage"
    );
    assert!(record.issues[3]
        .starts_with("record at position 3 (sequence 3): Ed25519 signature does not verify: "));
    assert!(!record.checks.prev_hash);
    assert!(!record.checks.content_blake3);
    assert!(!record.checks.content_sha256);
    assert!(!record.checks.signature);
    assert!(record.checks.dag);
    // prev_hash is not part of the node payload, so the maps still mirror.
    assert_eq!(
        failed_checks(&report),
        vec!["bundle_hash", "bundle_signature"]
    );
}

#[test]
fn parent_dag_tamper_flags_parent_not_earlier_alongside_content_failures() {
    let mut value = clean_value();
    flip_hex_at(&mut value, "/snapshot/records/3/node/parents/0");
    let report = inspect_value(&value);

    assert_eq!(report.flagged_records, vec![4]);
    let record = &report.records[3];
    assert_eq!(
        record.flags,
        vec![
            "content-blake3",
            "content-sha256",
            "signature",
            "parent-not-earlier"
        ]
    );
    assert_eq!(record.issues.len(), 4);
    assert!(
        record.issues[3].starts_with("record at position 4 (sequence 4): parent ")
            && record.issues[3].ends_with(" is not an earlier node in the chain"),
        "unexpected: {}",
        record.issues[3]
    );
    assert!(!record.checks.dag);
    assert_eq!(
        failed_checks(&report),
        vec!["nodes_mirror", "bundle_hash", "bundle_signature"]
    );
}

#[test]
fn edge_source_tamper_flags_earlier_node_violation_and_edges_mirror() {
    let mut value = clean_value();
    flip_hex_at(&mut value, "/snapshot/records/6/edge/from");
    let report = inspect_value(&value);

    assert_eq!(report.flagged_records, vec![7]);
    let record = &report.records[6];
    assert_eq!(
        record.flags,
        vec![
            "content-blake3",
            "content-sha256",
            "signature",
            "edge-source-not-earlier"
        ]
    );
    assert!(record.issues[3].contains(": edge source "));
    assert!(record.issues[3].ends_with(" is not an earlier node in the chain"));
    assert!(!record.checks.dag);
    assert_eq!(
        failed_checks(&report),
        vec!["edges_mirror", "bundle_hash", "bundle_signature"]
    );
}

#[test]
fn edge_target_tamper_flags_earlier_node_violation() {
    let mut value = clean_value();
    flip_hex_at(&mut value, "/snapshot/records/7/edge/to");
    let report = inspect_value(&value);

    assert_eq!(report.flagged_records, vec![8]);
    let record = &report.records[7];
    assert_eq!(
        record.flags,
        vec![
            "content-blake3",
            "content-sha256",
            "signature",
            "edge-target-not-earlier"
        ]
    );
    assert!(record.issues[3].contains(": edge target "));
    assert_eq!(
        failed_checks(&report),
        vec!["edges_mirror", "bundle_hash", "bundle_signature"]
    );
}

#[test]
fn bundle_signature_tamper_fails_only_the_bundle_signature() {
    let mut value = clean_value();
    flip_hex_at(&mut value, "/signature");
    let report = inspect_value(&value);

    assert!(!report.ok);
    assert_eq!(report.verdict, "invalid");
    assert_eq!(report.flagged_records, Vec::<usize>::new());
    assert!(report.records.iter().all(|record| record.status == "ok"));
    assert_eq!(failed_checks(&report), vec!["bundle_signature"]);
    assert_eq!(report.issues.len(), 1);
    assert!(
        report.issues[0].starts_with("bundle signature: Ed25519 signature does not verify: "),
        "unexpected: {}",
        report.issues[0]
    );
    assert_eq!(report.bundle_hash, report.computed_bundle_hash);
    let expected_error = format!(
        "sijill proof verification failed: {}",
        report.issues.join("; ")
    );
    assert_eq!(report.error.as_deref(), Some(expected_error.as_str()));
}

#[test]
fn bundle_hash_tamper_fails_only_the_bundle_hash() {
    let mut value = clean_value();
    flip_hex_at(&mut value, "/bundle_hash");
    let report = inspect_value(&value);

    assert_eq!(report.flagged_records, Vec::<usize>::new());
    assert_eq!(failed_checks(&report), vec!["bundle_hash"]);
    assert_eq!(
        report.issues,
        vec!["bundle_hash does not match the canonical bundle payload".to_string()]
    );
    assert_ne!(
        report.bundle_hash.as_deref(),
        report.computed_bundle_hash.as_deref()
    );
    assert_eq!(
        report.computed_bundle_hash.as_deref(),
        Some(CLEAN_BUNDLE_HASH)
    );
}

#[test]
fn issued_at_tamper_breaks_bundle_hash_and_signature_only() {
    let mut value = clean_value();
    let issued = value["issued_at_us"].as_i64().unwrap();
    value["issued_at_us"] = json!(issued + 1);
    let report = inspect_value(&value);

    assert_eq!(report.flagged_records, Vec::<usize>::new());
    assert!(report.records.iter().all(|record| record.checks.all_ok()));
    assert_eq!(
        failed_checks(&report),
        vec!["bundle_hash", "bundle_signature"]
    );
    assert_eq!(report.issues.len(), 2);
    assert!(report.issues[1].starts_with("bundle signature: "));
}

#[test]
fn swapping_the_embedded_ledger_key_flags_every_record_public_key() {
    let mut value = clean_value();
    value["ledger_public_key"] = json!(ZERO_HASH);
    let report = inspect_value(&value);

    assert_eq!(report.verdict, "invalid");
    assert_eq!(report.flagged_records, (1..=10).collect::<Vec<usize>>());
    for record in &report.records {
        assert_eq!(record.status, "flagged");
        assert_eq!(record.flags, vec!["public-key"]);
        assert_eq!(
            record.issues,
            vec![format!(
                "record at position {} (sequence {}): public_key is not the ledger's public key",
                record.position, record.seq
            )]
        );
        // The record still verifies under its OWN embedded key; only the
        // binding to the bundle's ledger key is broken.
        assert!(record.checks.signature);
        assert!(!record.checks.public_key_matches_bundle);
        assert!(record.checks.content_blake3);
        assert!(record.checks.content_sha256);
    }
    assert_eq!(
        failed_checks(&report),
        vec!["bundle_hash", "bundle_signature"]
    );
    assert_eq!(report.issues.len(), 12);
    assert_eq!(
        report.issues[10],
        "bundle_hash does not match the canonical bundle payload"
    );
    assert!(report.issues[11].starts_with("bundle signature: "));
    // The key itself is well-formed hex, so the format check passes.
    assert!(
        report
            .checks
            .iter()
            .find(|c| c.id == "ledger_public_key")
            .unwrap()
            .ok
    );
}

#[test]
fn sequence_tamper_flags_sequence_and_invalidates_content_hashes() {
    let mut value = clean_value();
    value["snapshot"]["records"][4]["node"]["sequence"] = json!(99);
    let report = inspect_value(&value);

    assert_eq!(report.flagged_records, vec![5]);
    let record = &report.records[4];
    assert_eq!(
        record.flags,
        vec!["sequence", "content-blake3", "content-sha256", "signature"]
    );
    assert_eq!(
        record.issues[0],
        "record at position 5 (sequence 99): sequence is not contiguous from 1 (expected 5)"
    );
    assert!(!record.checks.sequence);
    assert_eq!(
        failed_checks(&report),
        vec!["nodes_mirror", "bundle_hash", "bundle_signature"]
    );
}

#[test]
fn timestamp_regression_flags_the_record_whose_timestamp_goes_backwards() {
    let mut value = clean_value();
    let previous = value["snapshot"]["records"][1]["node"]["created_at_us"]
        .as_i64()
        .unwrap();
    value["snapshot"]["records"][2]["node"]["created_at_us"] = json!(1);
    let report = inspect_value(&value);

    assert_eq!(report.flagged_records, vec![3]);
    let record = &report.records[2];
    assert_eq!(
        record.flags,
        vec!["timestamp", "content-blake3", "content-sha256", "signature"]
    );
    assert_eq!(
        record.issues[0],
        format!("record at position 3 (sequence 3): timestamp goes backwards ({previous} -> 1)")
    );
    assert!(!record.checks.timestamp_monotonic);
    assert_eq!(
        failed_checks(&report),
        vec!["nodes_mirror", "bundle_hash", "bundle_signature"]
    );
}

#[test]
fn dropping_the_last_record_flags_head_and_edge_mirror_but_no_record_row() {
    let mut value = clean_value();
    let snapshot = value["snapshot"].as_object_mut().unwrap();
    let removed = snapshot["records"]
        .as_array_mut()
        .unwrap()
        .pop()
        .expect("last record");
    let removed_id = removed["edge"]["id"].as_str().unwrap().to_string();
    let previous_id = value["snapshot"]["records"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()["edge"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let report = inspect_value(&value);

    assert_eq!(report.records.len(), 9);
    assert_eq!(report.flagged_records, Vec::<usize>::new());
    assert!(report.records.iter().all(|record| record.status == "ok"));
    assert_eq!(
        failed_checks(&report),
        vec!["edges_mirror", "head", "bundle_hash", "bundle_signature"]
    );
    assert_eq!(report.issues.len(), 4);
    assert_eq!(
        report.issues[0],
        "snapshot.edges does not exactly mirror the edge records in the replay log"
    );
    assert_eq!(
        report.issues[1],
        format!(
            "snapshot head {:?} does not equal the newest record id {:?}",
            CLEAN_HEAD, previous_id
        )
    );
    assert_eq!(
        report.snapshot.as_ref().unwrap().head,
        CLEAN_HEAD,
        "the declared head was not modified"
    );
    assert_ne!(removed_id, previous_id);
    assert_eq!(report.snapshot.as_ref().unwrap().map_edge_count, 4);
}

#[test]
fn mirror_only_tamper_leaves_every_record_ok_like_qb01() {
    let mut value = clean_value();
    let id = clean_record_ids(&value)[0].clone();
    value["snapshot"]["nodes"][&id]["label"] = json!("mirror-only tamper");
    let report = inspect_value(&value);

    assert_eq!(report.records.len(), 10);
    assert_eq!(report.flagged_records, Vec::<usize>::new());
    assert!(report.records.iter().all(|record| record.checks.all_ok()));
    assert_eq!(
        failed_checks(&report),
        vec!["nodes_mirror", "bundle_hash", "bundle_signature"]
    );
    assert_eq!(
        report.issues[0],
        "snapshot.nodes does not exactly mirror the node records in the replay log"
    );
    assert!(report.issues[1].starts_with("bundle signature: ") == false);
    assert_eq!(
        report.issues[1],
        "bundle_hash does not match the canonical bundle payload"
    );
    assert!(report.issues[2].starts_with("bundle signature: "));
}

#[test]
fn head_only_tamper_fails_head_and_bundle_checks() {
    let mut value = clean_value();
    value["snapshot"]["head"] = json!("cd".repeat(32));
    let report = inspect_value(&value);

    assert_eq!(report.flagged_records, Vec::<usize>::new());
    assert_eq!(
        failed_checks(&report),
        vec!["head", "bundle_hash", "bundle_signature"]
    );
    assert_eq!(
        report.issues[0],
        format!(
            "snapshot head {:?} does not equal the newest record id {:?}",
            "cd".repeat(32),
            CLEAN_HEAD
        )
    );
}

#[test]
fn as_of_tamper_fails_as_of_and_bundle_checks() {
    let mut value = clean_value();
    let last_ts = value["snapshot"]["records"][9]["edge"]["created_at_us"]
        .as_i64()
        .unwrap();
    value["snapshot"]["as_of_us"] = json!(1);
    let report = inspect_value(&value);

    assert_eq!(report.flagged_records, Vec::<usize>::new());
    assert_eq!(
        failed_checks(&report),
        vec!["as_of", "bundle_hash", "bundle_signature"]
    );
    assert_eq!(
        report.issues[0],
        format!("snapshot as_of_us 1 precedes the newest included record timestamp {last_ts}")
    );
}

#[test]
fn unknown_fields_are_ignored_and_whitespace_key_order_does_not_matter() {
    let clean = clean_value();
    let mut extra = clean.clone();
    extra["unknown_top_level"] = json!({"note": "ignored by serde"});
    extra["snapshot"]["unknown_snapshot_field"] = json!(true);
    extra["snapshot"]["records"][0]["unknown_record_field"] = json!("ignored");
    extra["snapshot"]["records"][0]["node"]["unknown_node_field"] = json!([1, 2, 3]);
    extra["snapshot"]["nodes"][clean_record_ids(&clean)[0].clone()]["unknown_map_field"] =
        json!(null);
    let report = inspect_value(&extra);
    assert!(
        report.self_consistent,
        "unknown fields must be ignored: {:?}",
        report.error
    );
    assert_eq!(report.records.len(), 10);
    assert_eq!(report.bundle_hash.as_deref(), Some(CLEAN_BUNDLE_HASH));

    // Serialising through serde_json::Value changes key order and spacing;
    // the canonical payload is unaffected, so the proof still verifies.
    let reserialized = serde_json::to_string_pretty(&clean).unwrap();
    assert_ne!(reserialized, read_fixture(CLEAN_VECTOR));
    let report = inspect_json(&reserialized);
    assert!(
        report.self_consistent,
        "reordered/pretty JSON must verify: {:?}",
        report.error
    );
    assert_eq!(report.bundle_hash.as_deref(), Some(CLEAN_BUNDLE_HASH));
}

#[test]
fn malformed_inputs_produce_an_error_verdict_not_a_false_invalid() {
    let inputs = [
        String::new(),
        "   ".to_string(),
        "not json".to_string(),
        "{".to_string(),
        "[]".to_string(),
        "null".to_string(),
        "{}".to_string(),
        format!("{} trailing", read_fixture(CLEAN_VECTOR)),
    ];
    for input in inputs {
        let report = inspect_json(&input);
        assert!(
            !report.ok,
            "input {:?} must not verify",
            &input[..input.len().min(30)]
        );
        assert_eq!(
            report.verdict,
            "error",
            "input {:?}",
            &input[..input.len().min(30)]
        );
        assert!(report.records.is_empty());
        assert!(report.checks.is_empty());
        assert!(report.flagged_records.is_empty());
        assert!(report.snapshot.is_none());
        let error = report.error.as_deref().expect("error text");
        assert!(
            error.starts_with("record codec error: cannot parse sijill proof JSON:"),
            "input {:?} gave {error}",
            &input[..input.len().min(30)]
        );
        assert_eq!(report.issues, vec![error.to_string()]);
    }
}

#[test]
fn schema_violations_are_codec_errors_with_serde_diagnostics() {
    // Missing required field.
    let mut value = clean_value();
    value.as_object_mut().unwrap().remove("bundle_hash");
    let report = inspect_value(&value);
    assert_eq!(report.verdict, "error");
    let error = report.error.as_deref().unwrap();
    assert!(error.contains("missing field `bundle_hash`"), "{error}");

    // Unknown node kind.
    let mut value = clean_value();
    value["snapshot"]["records"][0]["node"]["kind"] = json!("bogus");
    let report = inspect_value(&value);
    assert_eq!(report.verdict, "error");
    let error = report.error.as_deref().unwrap();
    assert!(error.contains("unknown variant `bogus`"), "{error}");
    assert!(error.contains("expected one of"), "{error}");

    // Unknown evidence class.
    let mut value = clean_value();
    value["snapshot"]["records"][0]["node"]["evidence"] = json!("maybe");
    let report = inspect_value(&value);
    assert_eq!(report.verdict, "error");
    assert!(report
        .error
        .as_deref()
        .unwrap()
        .contains("unknown variant `maybe`"));

    // Wrong record tag.
    let mut value = clean_value();
    value["snapshot"]["records"][0]["record_type"] = json!("bogus");
    let report = inspect_value(&value);
    assert_eq!(report.verdict, "error");
    assert!(report
        .error
        .as_deref()
        .unwrap()
        .contains("unknown variant `bogus`"));

    // Negative value for the unsigned sequence.
    let mut value = clean_value();
    value["snapshot"]["records"][0]["node"]["sequence"] = json!(-1);
    let report = inspect_value(&value);
    assert_eq!(report.verdict, "error");

    // Wrong type for the bundle hash.
    let mut value = clean_value();
    value["bundle_hash"] = json!(null);
    let report = inspect_value(&value);
    assert_eq!(report.verdict, "error");
    assert!(report
        .error
        .as_deref()
        .unwrap()
        .contains("invalid type: null"));

    // Duplicate top-level key in raw JSON.
    let clean = read_fixture(CLEAN_VECTOR);
    let needle = "\"format\": \"qat-sijill/1\",";
    assert!(clean.contains(needle));
    let duplicated = clean.replacen(
        needle,
        "\"format\": \"qat-sijill/1\",\n  \"format\": \"qat-sijill/1\",",
        1,
    );
    let report = inspect_json(&duplicated);
    assert_eq!(report.verdict, "error");
    assert!(
        report
            .error
            .as_deref()
            .unwrap()
            .contains("duplicate field `format`"),
        "{:?}",
        report.error
    );
}

#[test]
fn empty_record_array_yields_no_record_rows_and_no_record_issues() {
    // A valid empty-ledger proof signed by qat-ledger is exercised in
    // tests/differential.rs. Here the record log and mirrors are emptied
    // without re-signing: no record rows exist, so only the envelope checks
    // (bundle hash/signature) fail; head "" and as_of_us 0 are self-consistent.
    let mut value = clean_value();
    {
        let snapshot = value["snapshot"].as_object_mut().unwrap();
        snapshot.insert("records".to_string(), json!([]));
        snapshot.insert("nodes".to_string(), json!({}));
        snapshot.insert("edges".to_string(), json!({}));
        snapshot.insert("head".to_string(), json!(""));
        snapshot.insert("as_of_us".to_string(), json!(0));
    }
    let report = inspect_value(&value);
    assert_eq!(report.records.len(), 0);
    assert_eq!(report.flagged_records, Vec::<usize>::new());
    // Records are all gone, so every record-sequence check is vacuously fine,
    // while the envelope checks fail because the payload changed.
    assert_eq!(
        failed_checks(&report),
        vec!["bundle_hash", "bundle_signature"]
    );
    let snapshot = report.snapshot.as_ref().unwrap();
    assert_eq!(snapshot.head, "");
    assert_eq!(snapshot.record_count, 0);
    assert_eq!(snapshot.map_node_count, 0);
    assert_eq!(snapshot.map_edge_count, 0);
}

#[test]
fn clean_vector_key_and_hash_constants_are_the_ones_in_the_fixture() {
    let value = clean_value();
    assert_eq!(value["ledger_public_key"], CLEAN_KEY);
    assert_eq!(value["bundle_hash"], CLEAN_BUNDLE_HASH);
    assert_eq!(value["snapshot"]["head"], CLEAN_HEAD);
    assert_eq!(value["snapshot"]["records"][0]["prev_hash"], GENESIS);
    let bundle = SijillBundle::from_json(&read_fixture(CLEAN_VECTOR)).expect("parses");
    assert_eq!(bundle.ledger_public_key, CLEAN_KEY);
}
