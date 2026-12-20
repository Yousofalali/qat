//! Real-proof fixture tests: the checked-in clean vector (release CLI), the
//! `.state/smoke/final` proof, and the QAT Bench v0 300-record proofs.

mod common;

use common::*;
use qat_verify_wasm::{
    inspect_json, sha256_hex_of, SijillBundle, GENESIS_HASH, REPORT_SCHEMA, SIJILL_FORMAT,
};

const CLEAN_KEY: &str = "de8112f22ff9924d35b5da4874dc8d572d1721e0e3983f05f7e22119bcd53bdc";
const CLEAN_BUNDLE_HASH: &str = "1dca13244f0e5e309f969a574f467f21744b6ca6f98db286524ae955f0382ba9";
const CLEAN_HEAD: &str = "bc8f416886a4883e4193b5a5a554fdd31e89a08bb93c837e83295f9038d6f87c";
const CLEAN_FILE_SHA256: &str = "43ac6d10495cfaacda88d273c18341f26d3576853585d8d00b81e3ad445dd6f2";

#[test]
fn clean_vector_verifies_with_full_per_record_report() {
    let text = read_fixture(CLEAN_VECTOR);
    assert_eq!(
        sha256_hex_of(text.as_bytes()),
        CLEAN_FILE_SHA256,
        "checked-in clean vector must be the release-CLI output recorded for this test"
    );

    let report = inspect_json(&text);
    assert_eq!(report.schema, REPORT_SCHEMA);
    assert_eq!(
        report.verifier,
        concat!("qat-verify-wasm ", env!("CARGO_PKG_VERSION"))
    );
    assert!(
        report.self_consistent,
        "clean vector must be self-consistent: {:?}",
        report.error
    );
    assert!(!report.ok, "unpinned self-consistency is not a full pass");
    assert_eq!(report.verdict, "unpinned");
    assert_eq!(report.trust, "unpinned");
    assert_eq!(report.error, None);
    assert!(report.issues.is_empty());
    assert!(report.flagged_records.is_empty());
    assert_eq!(report.format.as_deref(), Some(SIJILL_FORMAT));
    assert_eq!(report.ledger_public_key.as_deref(), Some(CLEAN_KEY));
    assert_eq!(report.bundle_hash.as_deref(), Some(CLEAN_BUNDLE_HASH));
    assert_eq!(
        report.computed_bundle_hash.as_deref(),
        Some(CLEAN_BUNDLE_HASH)
    );

    let snapshot = report.snapshot.as_ref().expect("snapshot summary");
    assert_eq!(snapshot.head, CLEAN_HEAD);
    assert_eq!(snapshot.record_count, 10);
    assert_eq!(snapshot.node_count, 6);
    assert_eq!(snapshot.edge_count, 4);
    assert_eq!(snapshot.map_node_count, 6);
    assert_eq!(snapshot.map_edge_count, 4);
    assert_eq!(snapshot.as_of_us, 1_797_785_384_655_434);
    assert_eq!(report.issued_at_us, Some(1_797_785_384_736_282));

    // Bundle-level checks: format, ledger key, mirrors, head, as_of, hash, sig.
    let check_ids: Vec<&str> = report.checks.iter().map(|check| check.id).collect();
    assert_eq!(
        check_ids,
        vec![
            "format",
            "ledger_public_key",
            "nodes_mirror",
            "edges_mirror",
            "head",
            "as_of",
            "bundle_hash",
            "bundle_signature"
        ]
    );
    assert!(report.checks.iter().all(|check| check.ok));
    assert_eq!(failed_checks(&report), Vec::<&str>::new());

    // One complete, passing row per record.
    assert_eq!(report.records.len(), 10);
    for (index, record) in report.records.iter().enumerate() {
        assert_eq!(record.position, index + 1);
        assert_eq!(record.seq as usize, index + 1);
        assert_eq!(record.status, "ok");
        assert!(record.flags.is_empty(), "record {index} flags");
        assert!(record.issues.is_empty(), "record {index} issues");
        assert!(record.checks.all_ok(), "record {index} checks");
        assert_eq!(record.id, record.computed_blake3);
        assert_eq!(record.sha256, record.computed_sha256);
        assert_eq!(record.computed_blake3.len(), 64);
        assert_eq!(record.computed_sha256.len(), 64);
        assert_eq!(record.public_key, CLEAN_KEY);
    }
    for pair in report.records.windows(2) {
        assert_eq!(
            pair[1].prev_hash, pair[0].id,
            "prev_hash must link each record to the previous id"
        );
    }
    assert_eq!(report.records[0].prev_hash, GENESIS_HASH);
    assert_eq!(report.records[9].id, CLEAN_HEAD);

    // Record 1: Unicode label + nested attribute canonicalisation.
    let first = &report.records[0];
    assert_eq!(first.record_type, "node");
    assert_eq!(first.node_kind, Some("host"));
    assert_eq!(first.evidence, "observed");
    assert!(first.summary.contains("Aqaba"));
    assert!(first.summary.contains("gateway"));
    assert!(first.parents.is_empty());
    assert_eq!(first.from, None);
    let attributes = first.attributes.as_ref().expect("node attributes");
    assert_eq!(attributes["site"], "Aqaba");
    assert_eq!(attributes["tags"], serde_json::json!(["lab", "edge"]));
    assert_eq!(attributes["meta"]["ratio"], 1.5);
    assert_eq!(attributes["meta"]["build"], 7);
    assert_eq!(
        attributes["note"],
        "quote \"x\" and backslash \\ and tab\there"
    );

    // Record 4: multiple earlier-node parents and an inferred evidence class.
    let vuln = &report.records[3];
    assert_eq!(vuln.node_kind, Some("vulnerability"));
    assert_eq!(vuln.evidence, "inferred");
    assert_eq!(
        vuln.parents,
        vec![report.records[1].id.clone(), report.records[2].id.clone()]
    );
    assert_eq!(vuln.attributes.as_ref().unwrap()["cvss"], 3.1);

    // Record 7: the first edge (ledger-api runs_on the gateway).
    let edge = &report.records[6];
    assert_eq!(edge.record_type, "edge");
    assert_eq!(edge.node_kind, None);
    assert_eq!(edge.evidence, "observed");
    assert_eq!(edge.relation.as_deref(), Some("runs_on"));
    assert_eq!(edge.from.as_deref(), Some(report.records[1].id.as_str()));
    assert_eq!(edge.to.as_deref(), Some(report.records[0].id.as_str()));
    assert_eq!(edge.attributes, None);
    assert!(edge.summary.contains("runs_on"));

    // `verify_json` agrees with the report.
    let bundle = SijillBundle::verify_json(&text).expect("clean vector parses and verifies");
    assert_eq!(bundle.snapshot.record_count(), 10);
    assert_eq!(bundle.snapshot.head, CLEAN_HEAD);
    assert_eq!(bundle.ledger_public_key, CLEAN_KEY);
}

#[test]
fn smoke_final_proof_from_release_cli_verifies() {
    let text = read_fixture(SMOKE_PROOF);
    assert_eq!(
        sha256_hex_of(text.as_bytes()),
        "c4a220bfd97ff94e12b84d55bf4da6885d0a1f1e92574354f91cd157862f1710"
    );
    let report = inspect_json(&text);
    assert!(
        report.self_consistent,
        "smoke proof must be self-consistent: {:?}",
        report.error
    );
    assert!(!report.ok);
    assert_eq!(report.verdict, "unpinned");
    assert_eq!(report.records.len(), 1);
    assert_eq!(report.flagged_records, Vec::<usize>::new());
    let snapshot = report.snapshot.as_ref().unwrap();
    assert_eq!(snapshot.record_count, 1);
    assert_eq!(snapshot.node_count, 1);
    assert_eq!(snapshot.edge_count, 0);
    assert_eq!(
        snapshot.head,
        "62f6898c9e9740cac1bf3710361c1c2b9120cad25663d4740f3924dc5f5b1887"
    );
    assert_eq!(
        report.ledger_public_key.as_deref(),
        Some("e4dab17bd2c087038c9e68c190480ed6cc5296764517e0b1f4fc7212dc9d448e")
    );
    assert_eq!(
        report.bundle_hash.as_deref(),
        Some("0f6afd9a6caa1d71f512440164cef6313290d63a5e7661226d3aa195d3550751")
    );
    let only = &report.records[0];
    assert_eq!(only.node_kind, Some("host"));
    assert_eq!(only.summary, "final-smoke host");
    assert_eq!(only.evidence, "observed");
    assert_eq!(only.checks.all_ok(), true);
    assert_eq!(only.attributes.as_ref().unwrap()["os"], "windows");
    assert_eq!(only.attributes.as_ref().unwrap()["smoke"], true);
}

#[test]
fn smoke_bom_tampered_proof_is_a_parse_error_not_a_pass() {
    let text = read_fixture(SMOKE_BOM_TAMPERED);
    assert_eq!(
        sha256_hex_of(text.as_bytes()),
        "c3a5c34047cd23bfe8833e56d0a42eeda11a563346c2df1ee1511da5b8112f9b"
    );
    assert!(
        text.starts_with('\u{feff}'),
        "fixture is the BOM-tampered copy"
    );
    let report = inspect_json(&text);
    assert!(!report.ok);
    assert_eq!(report.verdict, "error");
    assert!(report.records.is_empty());
    assert!(report.checks.is_empty());
    let error = report.error.as_deref().expect("error text");
    assert!(
        error.starts_with("record codec error: cannot parse sijill proof JSON:"),
        "unexpected error: {error}"
    );
    assert_eq!(report.issues, vec![error.to_string()]);
}

#[test]
fn bench_v0_300_record_clean_proof_verifies() {
    let text = read_repo_text(BENCH_PROOF_REL);
    assert_eq!(
        sha256_hex_of(text.as_bytes()),
        BENCH_CLEAN_SHA256,
        "bench proof bytes must match docs/QAT_PROOF_SPEC.md §7"
    );
    let report = inspect_json(&text);
    assert!(
        report.self_consistent,
        "bench clean proof must be self-consistent: {:?}",
        report.error
    );
    assert!(!report.ok);
    assert_eq!(report.verdict, "unpinned");
    assert_eq!(report.records.len(), 300);
    assert!(report.flagged_records.is_empty());
    assert!(report.issues.is_empty());
    assert!(report.checks.iter().all(|check| check.ok));
    let snapshot = report.snapshot.as_ref().unwrap();
    assert_eq!(snapshot.record_count, 300);
    assert_eq!(snapshot.node_count, 250);
    assert_eq!(snapshot.edge_count, 50);
    assert_eq!(snapshot.map_node_count, 250);
    assert_eq!(snapshot.map_edge_count, 50);
    assert_eq!(snapshot.node_count + snapshot.edge_count, 300);
    assert!(report.records.iter().all(|record| record.status == "ok"
        && record.checks.all_ok()
        && record.flags.is_empty()
        && record.issues.is_empty()
        && record.id == record.computed_blake3
        && record.sha256 == record.computed_sha256));
    // Sequence continuity across all 300 rows.
    for (index, record) in report.records.iter().enumerate() {
        assert_eq!(record.position, index + 1);
        assert_eq!(record.seq as usize, index + 1);
    }
    assert_eq!(report.records[0].prev_hash, GENESIS_HASH);
    for pair in report.records.windows(2) {
        assert_eq!(pair[1].prev_hash, pair[0].id);
    }
    assert_eq!(report.records[299].id, snapshot.head);
    assert_eq!(report.records[299].id, report.records[299].computed_blake3);
    assert_eq!(report.bundle_hash, report.computed_bundle_hash);
}

#[test]
fn bench_v0_tampered_proof_is_rejected_with_mirror_partition_issues() {
    // QB-01's tampered copy edits three entries of `snapshot.nodes` only:
    // sequence 7 label, sequence 42 role attribute, sequence 150 parent hash.
    // The replay log itself still verifies, so no record row may be flagged;
    // the mirror check and the bundle hash/signature localise the tamper.
    let text = read_repo_text(BENCH_TAMPERED_REL);
    let report = inspect_json(&text);
    assert!(!report.ok);
    assert_eq!(report.verdict, "invalid");
    assert_eq!(report.records.len(), 300);
    assert!(
        report.flagged_records.is_empty(),
        "QB-01 tampering only touched the nodes mirror, not the archive records"
    );
    assert!(report.records.iter().all(|record| record.status == "ok"));
    assert_eq!(
        failed_checks(&report),
        vec!["nodes_mirror", "bundle_hash", "bundle_signature"]
    );
    assert_eq!(report.issues.len(), 3, "issues: {:#?}", report.issues);
    assert_eq!(
        report.issues[0],
        "snapshot.nodes does not exactly mirror the node records in the replay log"
    );
    assert_eq!(
        report.issues[1],
        "bundle_hash does not match the canonical bundle payload"
    );
    assert!(
        report.issues[2].starts_with("bundle signature: Ed25519 signature does not verify: "),
        "unexpected: {}",
        report.issues[2]
    );
    let expected_error = format!(
        "sijill proof verification failed: {}",
        report.issues.join("; ")
    );
    assert_eq!(report.error.as_deref(), Some(expected_error.as_str()));
    let err = SijillBundle::verify_json(&text).expect_err("tampered proof must not verify");
    assert_eq!(err.to_string(), expected_error);
}

#[test]
fn pinned_clean_vector_is_the_only_full_pass() {
    let text = read_fixture(CLEAN_VECTOR);
    let unpinned = inspect_json(&text);
    assert!(unpinned.self_consistent);
    assert!(!unpinned.ok);
    assert_eq!(unpinned.trust, "unpinned");

    let pinned = qat_verify_wasm::inspect_json_with_public_key(&text, Some(CLEAN_KEY));
    assert!(pinned.ok);
    assert!(pinned.self_consistent);
    assert!(pinned.identity_verified);
    assert_eq!(pinned.trust, "pinned");
    assert_eq!(pinned.verdict, "valid");

    let mismatch = qat_verify_wasm::inspect_json_with_public_key(&text, Some(&"11".repeat(32)));
    assert!(mismatch.self_consistent);
    assert!(!mismatch.ok);
    assert_eq!(mismatch.trust, "mismatch");
    assert_eq!(mismatch.verdict, "invalid");
    assert!(mismatch.issues.is_empty());
    assert!(mismatch
        .error
        .as_deref()
        .is_some_and(|reason| reason.contains("pinned public key")));
}
