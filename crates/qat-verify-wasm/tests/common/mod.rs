//! Shared helpers for the qat-verify-wasm integration tests.
#![allow(dead_code)]

use std::path::PathBuf;

use qat_verify_wasm::{inspect_json, VerifyReport};
use serde_json::Value;

/// Name of the bundled, release-CLI-generated clean vector (10 records).
pub const CLEAN_VECTOR: &str = "clean-vector.qat-proof";
/// Real one-record proof written by `.state/smoke/final` via the release CLI.
pub const SMOKE_PROOF: &str = "smoke-05-proof.qat-proof";
/// The same smoke proof with a UTF-8 BOM prepended (real tampered file from smoke).
pub const SMOKE_BOM_TAMPERED: &str = "smoke-05-proof-bom-tampered.qat-proof";

/// Possible paths to the 300-record QAT Bench v0 clean proof (repo-tracked).
pub const BENCH_PROOF_REL: &str = "bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/artifacts/QB-01/trial-01/clean-proof.qat-proof";
/// The QB-01 tampered proof: three edits applied to `snapshot.nodes` only.
pub const BENCH_TAMPERED_REL: &str = "bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/artifacts/QB-01/trial-01/tampered-proof.qat-proof";
/// SHA-256 of the clean bench proof, recorded in docs/QAT_PROOF_SPEC.md §7.
pub const BENCH_CLEAN_SHA256: &str =
    "3b0972f61636b16a89276ed6eff71892dd08ded38773f9e5ec300c29095ab9c2";

/// Absolute path to a fixture in `tests/fixtures/`.
pub fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

/// Read a fixture as UTF-8 text.
pub fn read_fixture(name: &str) -> String {
    std::fs::read_to_string(fixture_path(name))
        .unwrap_or_else(|error| panic!("cannot read fixture {name}: {error}"))
}

/// Parse the clean vector into a mutable JSON value.
pub fn clean_value() -> Value {
    serde_json::from_str(&read_fixture(CLEAN_VECTOR)).expect("clean vector is JSON")
}

/// Compact JSON text for a value.
pub fn to_text(value: &Value) -> String {
    serde_json::to_string(value).expect("value serializes")
}

/// Run the verifier on a JSON value.
pub fn inspect_value(value: &Value) -> VerifyReport {
    inspect_json(&to_text(value))
}

/// Absolute path to a repo-root-relative artifact (e.g. the bench proof).
pub fn repo_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join(relative)
}

/// Read a repo-root-relative text artifact.
pub fn read_repo_text(relative: &str) -> String {
    std::fs::read_to_string(repo_path(relative))
        .unwrap_or_else(|error| panic!("cannot read repo artifact {relative}: {error}"))
}

/// Change the first hex character of a digest / signature / hash string.
///
/// Every character is replaced by a different one (`0` ↔ `1`, anything else
/// becomes `0`), so the result always differs from the input.
pub fn flip_first_hex(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    match chars.next() {
        Some('0') => out.push('1'),
        Some(_) => out.push('0'),
        None => out.push('0'),
    }
    out.push_str(chars.as_str());
    out
}

/// Flip the last hex character (used for the QB-01-style label/attribute cases).
pub fn flip_last_hex(text: &str) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    if let Some(last) = chars.last_mut() {
        *last = if *last == '0' { '1' } else { '0' };
    }
    chars.into_iter().collect()
}

/// Replace a JSON pointer's string value with the first-hex-flipped copy.
pub fn flip_hex_at(value: &mut Value, pointer: &str) {
    let current = value
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("pointer {pointer} is not a string"))
        .to_string();
    let flipped = flip_first_hex(&current);
    *value
        .pointer_mut(pointer)
        .unwrap_or_else(|| panic!("pointer {pointer} does not exist")) = Value::String(flipped);
}

/// Failed bundle-level check ids, in report order.
pub fn failed_checks(report: &VerifyReport) -> Vec<&'static str> {
    report
        .checks
        .iter()
        .filter(|check| !check.ok)
        .map(|check| check.id)
        .collect()
}

/// All record ids of the clean vector, in replay-log order.
pub fn clean_record_ids(value: &Value) -> Vec<String> {
    value["snapshot"]["records"]
        .as_array()
        .expect("records array")
        .iter()
        .map(|record| match record["record_type"].as_str() {
            Some("node") => record["node"]["id"].as_str().expect("node id").to_string(),
            Some("edge") => record["edge"]["id"].as_str().expect("edge id").to_string(),
            other => panic!("unexpected record_type {other:?}"),
        })
        .collect()
}
