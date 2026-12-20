//! Golden-output integration tests for the T0 decision core.
//!
//! Every `fixtures/<name>.json` request must produce exactly the decision in
//! `fixtures/expected/<name>.json`, including the BLAKE3 `decision_hash`. The
//! expected files are committed review artifacts: changing a rule requires a
//! deliberate golden update, and any change to rules requires a policy-version
//! bump.

use std::fs;
use std::path::{Path, PathBuf};

use qat_brain::{decide_json, Verdict};

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

fn json_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("reading {}: {error}", dir.display()))
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .collect();
    files.sort();
    files
}

#[test]
fn every_fixture_matches_its_golden_decision() {
    let dir = fixtures_dir();
    let requests = json_files(&dir);
    assert!(
        requests.len() >= 12,
        "expected at least 12 request fixtures, found {}",
        requests.len()
    );

    let mut names = Vec::new();
    for path in &requests {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .expect("UTF-8 fixture name")
            .to_string();
        let raw = fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
        let decision = decide_json(&raw)
            .unwrap_or_else(|error| panic!("{name} must be a valid request: {error}"));
        let actual = serde_json::to_value(&decision).expect("decision serializes");

        let expected_path = dir.join("expected").join(&name);
        let expected_raw = fs::read_to_string(&expected_path).unwrap_or_else(|error| {
            panic!(
                "missing golden {} for fixture {name}: {error}",
                expected_path.display()
            )
        });
        let expected: serde_json::Value =
            serde_json::from_str(&expected_raw).expect("golden is valid JSON");
        assert_eq!(actual, expected, "golden mismatch for {name}");

        // Structural invariants that every decision must satisfy.
        assert_eq!(decision.tier, "T0", "{name}");
        assert_eq!(decision.policy_version, qat_brain::POLICY_VERSION, "{name}");
        assert!(!decision.reasons.is_empty(), "{name}");
        assert!(
            decision
                .reasons
                .iter()
                .all(|reason| !reason.trim().is_empty()),
            "{name}"
        );
        assert_eq!(decision.decision_hash.len(), 64, "{name}");
        assert!(
            decision.hash_is_valid(),
            "{name}: decision_hash must match the canonical preimage"
        );
        assert_eq!(
            decision.verdict.exit_code(),
            if decision.verdict == Verdict::Deny {
                3
            } else {
                0
            },
            "{name}"
        );

        // The fixture name states the expected verdict family.
        let expected_family = if name.starts_with("allow-") || name == "allow.json" {
            Verdict::Allow
        } else if name.starts_with("deny-") {
            Verdict::Deny
        } else if name.starts_with("review-") {
            Verdict::Review
        } else {
            panic!("fixture {name} must start with allow-/deny-/review-");
        };
        assert_eq!(
            decision.verdict, expected_family,
            "{name}: fixture name promises {expected_family}"
        );

        // Determinism: a second run produces identical bytes and hash.
        let again = decide_json(&raw).expect("second run");
        assert_eq!(decision, again, "{name}");
        assert_eq!(
            serde_json::to_string(&decision).expect("serialize"),
            serde_json::to_string(&again).expect("serialize"),
            "{name}"
        );

        names.push(name);
    }

    let mut golden_names: Vec<String> = json_files(&dir.join("expected"))
        .iter()
        .map(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .expect("UTF-8 golden name")
                .to_string()
        })
        .collect();
    golden_names.sort();
    names.sort();
    assert_eq!(
        golden_names, names,
        "every golden must have a request fixture and vice versa"
    );
}

#[test]
fn malformed_documents_are_errors_not_decisions() {
    for raw in [
        "",
        "{",
        "[]",
        r#"{"action":"recon","target":"127.0.0.1","unknown_field":true}"#,
        r#"{"action":"recon","operator_decision":"yes"}"#,
    ] {
        let error = decide_json(raw).expect_err("malformed input must be an error");
        assert!(
            error.to_string().contains("invalid decision request JSON"),
            "unexpected error for {raw:?}: {error}"
        );
    }
}
