use std::fs;
use std::path::PathBuf;

use qat_evidence_verify::{verify, Options};

fn repo_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

fn read(relative: &str) -> Vec<u8> {
    fs::read(repo_path(relative)).unwrap_or_else(|error| panic!("read {relative}: {error}"))
}

const CLEAN_PROOF: &str = "bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/artifacts/QB-01/trial-01/clean-proof.qat-proof";
const TAMPERED_PROOF: &str = "bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/artifacts/QB-01/trial-01/tampered-proof.qat-proof";
const CLEAN_KEY: &str = "f2eb878030d5ab058443114cb9800e594471529daaf059ea64389680da1eee54";
const CLOSED: &str = "crates/qat-tracekit-verify/testdata/tracekit/golden/v2/closed.tkb";
const OPEN: &str = "crates/qat-tracekit-verify/testdata/tracekit/golden/v2/open.tkb";
const GOLDEN_TRUST: &str = "crates/qat-tracekit-verify/testdata/tracekit/golden/v2/trust.json";
const BAD_SIG: &str =
    "crates/qat-tracekit-verify/testdata/tracekit/kit/vectors/signature-s-plus-l.tkb";
const KIT_TRUST: &str = "crates/qat-tracekit-verify/testdata/tracekit/kit/vectors/trust.json";

#[test]
fn clean_qat_proof_verifies_without_claiming_a_pin_or_an_external_time() {
    let report = verify(&read(CLEAN_PROOF), &Options::default());
    assert_eq!(report.format, Some("qat-sijill/1"));
    assert_eq!(report.verdict, "verified");
    assert!(report.established.signer.established);
    assert_eq!(report.established.signer.value.as_deref(), Some(CLEAN_KEY));
    assert!(!report.established.key_pinned.established);
    assert!(!report.established.log_complete.established);
    assert!(!report.established.time_externally_witnessed.established);
    assert!(report
        .established
        .time_externally_witnessed
        .detail
        .contains("not covered by an external timestamp authority"));
}

#[test]
fn clean_qat_proof_reports_a_matching_pin() {
    let report = verify(
        &read(CLEAN_PROOF),
        &Options {
            trust: None,
            pinned_key: Some(CLEAN_KEY),
            keys: None,
        },
    );
    assert_eq!(report.verdict, "verified");
    assert!(report.established.key_pinned.established);
    assert_eq!(
        report.established.key_pinned.value.as_deref(),
        Some(CLEAN_KEY)
    );
}

#[test]
fn clean_qat_proof_fails_when_the_pinned_key_differs() {
    let other = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let report = verify(
        &read(CLEAN_PROOF),
        &Options {
            trust: None,
            pinned_key: Some(other),
            keys: None,
        },
    );
    assert_eq!(report.verdict, "failed");
    assert_eq!(
        report.detail,
        "embedded ledger key does not equal the pinned key"
    );
    assert!(!report.established.key_pinned.established);
}

#[test]
fn tampered_qat_proof_fails_for_the_snapshot_and_signature() {
    let report = verify(&read(TAMPERED_PROOF), &Options::default());
    assert_eq!(report.format, Some("qat-sijill/1"));
    assert_eq!(report.verdict, "failed");
    assert!(
        report
            .detail
            .contains("snapshot.nodes does not exactly mirror the node records in the replay log"),
        "{}",
        report.detail
    );
    assert!(
        report
            .detail
            .contains("bundle signature: Ed25519 signature does not verify"),
        "{}",
        report.detail
    );
    assert!(!report.established.signer.established);
    assert!(!report.established.key_pinned.established);
    assert!(!report.established.log_complete.established);
    assert!(!report.established.time_externally_witnessed.established);
}

#[test]
fn closed_tracekit_bundle_establishes_pin_completeness_and_witness() {
    let trust = read(GOLDEN_TRUST);
    let report = verify(
        &read(CLOSED),
        &Options {
            trust: Some(&trust),
            pinned_key: None,
            keys: None,
        },
    );
    assert_eq!(report.format, Some("tracekit.bundle.v2"));
    assert_eq!(report.verdict, "verified");
    assert_eq!(report.detail, "VERIFIED");
    assert!(report.established.signer.established);
    assert_eq!(
        report.established.signer.value.as_deref(),
        Some("tracekit.example.org/log/golden at tree size 18")
    );
    assert!(report.established.key_pinned.established);
    assert!(report.established.log_complete.established);
    assert!(report.established.time_externally_witnessed.established);
}

#[test]
fn open_tracekit_bundle_verifies_and_does_not_claim_a_complete_log() {
    let trust = read(GOLDEN_TRUST);
    let report = verify(
        &read(OPEN),
        &Options {
            trust: Some(&trust),
            pinned_key: None,
            keys: None,
        },
    );
    assert_eq!(report.verdict, "verified");
    assert_eq!(report.detail, "VERIFIED TO HEAD 2 (open)");
    assert!(report.established.key_pinned.established);
    assert!(!report.established.log_complete.established);
    assert!(report
        .established
        .log_complete
        .detail
        .contains("not complete"));
    assert!(report.established.time_externally_witnessed.established);
}

#[test]
fn tracekit_bundle_without_trust_is_unverifiable() {
    let report = verify(&read(CLOSED), &Options::default());
    assert_eq!(report.verdict, "unverifiable");
    assert!(report.detail.contains("trust config"));
    assert!(!report.established.signer.established);
    assert!(!report.established.key_pinned.established);
}

#[test]
fn tracekit_signature_outside_the_group_order_fails() {
    let trust = read(KIT_TRUST);
    let report = verify(
        &read(BAD_SIG),
        &Options {
            trust: Some(&trust),
            pinned_key: None,
            keys: None,
        },
    );
    assert_eq!(report.verdict, "failed");
    assert!(
        report
            .detail
            .contains("signatures: seq 1: signature S is not below the group order"),
        "{}",
        report.detail
    );
    assert!(!report.established.signer.established);
    assert!(!report.established.log_complete.established);
    assert!(!report.established.time_externally_witnessed.established);
}

#[test]
fn closed_audit_trail_verifies_with_supplied_keys() {
    let keys = read("crates/qat-aat-verify/testdata/keys.json");
    let report = verify(
        &read("crates/qat-aat-verify/testdata/closed.jsonl"),
        &Options {
            trust: None,
            pinned_key: None,
            keys: Some(&keys),
        },
    );
    assert_eq!(report.format, Some("draft-sharif-agent-audit-trail-12"));
    assert_eq!(report.verdict, "verified");
    assert!(report.established.signer.established);
    assert!(report.established.key_pinned.established);
    assert!(report.established.log_complete.established);
    assert!(!report.established.time_externally_witnessed.established);
}

#[test]
fn tampered_audit_trail_fails_the_signature() {
    let keys = read("crates/qat-aat-verify/testdata/keys.json");
    let report = verify(
        &read("crates/qat-aat-verify/testdata/tampered-signature.jsonl"),
        &Options {
            trust: None,
            pinned_key: None,
            keys: Some(&keys),
        },
    );
    assert_eq!(report.verdict, "failed");
    assert_eq!(report.detail, "record 1: ES256 signature does not verify");
    assert!(!report.established.signer.established);
}

#[test]
fn scitt_air_genesis_verifies_with_the_issuer_key() {
    let keys = read("crates/qat-scitt-air-verify/testdata/issuer.json");
    let report = verify(
        &read("crates/qat-scitt-air-verify/testdata/cases/v619036653b6d7369.json"),
        &Options {
            trust: None,
            pinned_key: None,
            keys: Some(&keys),
        },
    );
    assert_eq!(
        report.format,
        Some("draft-emirdag-scitt-ai-agent-execution-01")
    );
    assert_eq!(report.verdict, "verified");
    assert!(report.established.signer.established);
    assert!(report.established.key_pinned.established);
    assert!(!report.established.log_complete.established);
    assert!(!report.established.time_externally_witnessed.established);
}

#[test]
fn scitt_air_content_hash_mismatch_fails() {
    let keys = read("crates/qat-scitt-air-verify/testdata/issuer.json");
    let report = verify(
        &read("crates/qat-scitt-air-verify/testdata/cases/v8e112d2716472d27.json"),
        &Options {
            trust: None,
            pinned_key: None,
            keys: Some(&keys),
        },
    );
    assert_eq!(report.verdict, "failed");
    assert!(
        report.detail.contains("content-hash-mismatch"),
        "{}",
        report.detail
    );
    assert!(!report.established.signer.established);
}

#[test]
fn scitt_air_invalid_hex_candidate_is_not_verified() {
    let keys = read("crates/qat-scitt-air-verify/testdata/issuer.json");
    let mut case: serde_json::Value = serde_json::from_slice(&read(
        "crates/qat-scitt-air-verify/testdata/cases/v619036653b6d7369.json",
    ))
    .unwrap();
    case["candidates"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::Value::String("not hex".to_string()));
    let evidence = serde_json::to_vec(&case).unwrap();
    let report = verify(
        &evidence,
        &Options {
            trust: None,
            pinned_key: None,
            keys: Some(&keys),
        },
    );
    assert_eq!(report.verdict, "unverifiable");
    assert!(report.detail.contains("not valid hex"), "{}", report.detail);
    assert!(!report.established.signer.established);
}

#[test]
fn unknown_bytes_are_not_verified() {
    let report = verify(b"not evidence", &Options::default());
    assert_eq!(report.verdict, "unknown");
    assert_eq!(report.format, None);
    assert!(!report.established.signer.established);
}
