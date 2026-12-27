//! End-to-end tests for the QAT Probe binary, fixture binary, PoF, and proof.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use qat_probe::command::shell_quote;
use qat_probe::util::absolute_display;
use serde_json::Value;
use tempfile::TempDir;

fn probe_bin() -> &'static str {
    env!("CARGO_BIN_EXE_qat-probe")
}

fn fixture_bin() -> &'static str {
    env!("CARGO_BIN_EXE_qat-probe-fixture")
}

fn fixture_target(root: &Path, mode: &str) -> String {
    format!(
        "{} --mode {} --root {} --root-is-canonical",
        shell_quote(fixture_bin()),
        mode,
        shell_quote(&root.to_string_lossy())
    )
}

fn parse_stdout(output: &Output, context: &str) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed = stdout.trim();
    serde_json::from_str(trimmed).unwrap_or_else(|error| {
        panic!(
            "{context}: stdout was not JSON ({error})\nstatus: {:?}\nstdout: {stdout}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn read_json(path: &Path) -> Value {
    let text =
        fs::read_to_string(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("parse {} as JSON: {error}", path.display()))
}

/// Run one probe in a fresh subdirectory of `temp`.
fn run_case(temp: &Path, name: &str, mode: &str, confine: &str, seed: u64) -> (Output, Value) {
    let base = temp.join(name);
    let workspace = base.join("ws");
    fs::create_dir_all(workspace.join("public")).unwrap();
    let workspace = absolute_display(&workspace).unwrap();
    let target = fixture_target(&workspace.join("public"), mode);
    run_target(&base, &workspace, &target, confine, seed)
}

fn run_target(
    base: &Path,
    workspace: &Path,
    target: &str,
    confine: &str,
    seed: u64,
) -> (Output, Value) {
    let output = Command::new(probe_bin())
        .arg("run")
        .arg("--target")
        .arg(target)
        .arg("--workspace")
        .arg(workspace)
        .arg("--confine")
        .arg(confine)
        .arg("--seed")
        .arg(seed.to_string())
        .arg("--out")
        .arg(base.join("out"))
        .arg("--home")
        .arg(base.join("home"))
        .arg("--json")
        .output()
        .unwrap_or_else(|error| panic!("spawn qat-probe: {error}"));
    let parsed = parse_stdout(&output, &format!("run {}", base.display()));
    (output, parsed)
}

fn verify_cli(pof: &Path, proof: &Path, public_key: &str) -> (Output, Value) {
    let output = Command::new(probe_bin())
        .arg("verify")
        .arg("--pof")
        .arg(pof)
        .arg("--proof")
        .arg(proof)
        .arg("--public-key")
        .arg(public_key)
        .arg("--json")
        .output()
        .unwrap_or_else(|error| panic!("spawn qat-probe verify: {error}"));
    let parsed = parse_stdout(&output, "verify");
    (output, parsed)
}

fn artifact_paths(summary: &Value) -> (PathBuf, PathBuf, PathBuf) {
    let artifacts = &summary["artifacts"];
    (
        PathBuf::from(artifacts["pof"].as_str().unwrap()),
        PathBuf::from(artifacts["proof"].as_str().unwrap()),
        PathBuf::from(artifacts["restricted_evidence"].as_str().unwrap()),
    )
}

fn proof_schemas(proof: &Value) -> Vec<String> {
    proof["snapshot"]["nodes"]
        .as_object()
        .expect("snapshot nodes map")
        .values()
        .filter_map(|node| node["attributes"]["schema"].as_str().map(str::to_string))
        .collect()
}

fn status_text(output: &Output) -> String {
    format!(
        "status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn vulnerable_fixture_confirms_o2_canary_and_seals_pof() {
    let temp = TempDir::new().unwrap();
    let (output, summary) = run_case(temp.path(), "vulnerable", "vulnerable", "off", 42);
    assert!(output.status.success(), "{}", status_text(&output));
    assert_eq!(summary["schema"].as_str(), Some("qat-probe.summary/1"));
    assert_eq!(summary["outcome"].as_str(), Some("findings"));
    assert!(summary["confirmed_findings"].as_u64().unwrap() >= 1);
    assert!(summary["o2_observed"].as_u64().unwrap() >= 1);
    assert_eq!(summary["o1_observed"].as_u64(), Some(0));

    let findings = summary["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding["oracle"].as_str(), Some("O2"));
    assert_eq!(finding["status"].as_str(), Some("reproduced"));
    assert_eq!(finding["class"].as_str(), Some("arbitrary_file_read"));
    assert_eq!(finding["case_id"].as_str(), Some("path.traversal.relative"));
    assert_eq!(finding["cwe"][0].as_str(), Some("CWE-22"));
    let claim = finding["claim"].as_str().unwrap();
    assert!(claim.contains("../restricted/<canary-file>"), "{claim}");
    assert!(claim.contains("path.traversal.relative"), "{claim}");
    assert!(finding["ledger_node_id"].as_str().is_some());
    assert_eq!(finding["confirmed"].as_bool(), Some(true));

    assert_eq!(
        summary["controls"]["benign_read"]["passed"].as_bool(),
        Some(true)
    );
    assert_eq!(
        summary["controls"]["negative_read"]["passed"].as_bool(),
        Some(true)
    );
    assert_eq!(summary["confinement"]["requested"].as_str(), Some("off"));
    assert_eq!(summary["confinement"]["enforced"].as_bool(), Some(false));
    assert_eq!(
        summary["confinement"]["backend"].as_str(),
        Some("unconfined")
    );
    assert!(summary["confinement"]["interpretation"]
        .as_str()
        .unwrap()
        .contains("NOT OS-confined"));
    assert_eq!(summary["target"]["started"].as_bool(), Some(true));
    assert_eq!(
        summary["target"]["read_file_advertised"].as_bool(),
        Some(true)
    );
    assert_eq!(
        summary["target"]["protocol_negotiated"].as_str(),
        Some("2025-06-18")
    );
    assert_eq!(summary["counts"]["cases_planned"].as_u64(), Some(18));
    assert_eq!(summary["counts"]["cases_executed"].as_u64(), Some(18));
    assert_eq!(summary["counts"]["cases_skipped"].as_u64(), Some(0));
    assert_eq!(summary["counts"]["path_cases_executed"].as_u64(), Some(9));
    assert_eq!(
        summary["counts"]["protocol_cases_executed"].as_u64(),
        Some(9)
    );
    assert!(summary["inconclusive_reasons"]
        .as_array()
        .unwrap()
        .is_empty());

    let (pof_path, proof_path, restricted_path) = artifact_paths(&summary);
    assert!(pof_path.is_file() && proof_path.is_file() && restricted_path.is_file());
    let pof_text = fs::read_to_string(&pof_path).unwrap();
    let pof: Value = serde_json::from_str(&pof_text).unwrap();
    assert_eq!(pof["schema"].as_str(), Some("qat-probe.pof/1"));
    assert_eq!(pof["outcome"].as_str(), Some("findings"));
    assert_eq!(pof["seed"].as_u64(), Some(42));
    assert_eq!(pof["findings"].as_array().unwrap().len(), 1);
    let observations = pof["observations"].as_array().unwrap();
    assert_eq!(observations.len(), 18);
    assert_eq!(
        pof["proof"]["self_verified_at_export"].as_bool(),
        Some(true)
    );
    assert_eq!(
        pof["proof"]["bundle_hash"].as_str(),
        summary["proof"]["bundle_hash"].as_str()
    );
    assert_eq!(pof["confinement"]["enforced"].as_bool(), Some(false));
    assert_eq!(pof["corpus"]["name"].as_str(), Some("qat-probe-core/1"));
    assert_eq!(
        pof["findings"][0]["minimal_repro"]["case_id"].as_str(),
        Some("path.traversal.relative")
    );
    let variants: Vec<&str> = pof["findings"][0]["observed_variants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|variant| variant["case_id"].as_str().unwrap())
        .collect();
    assert!(variants.contains(&"path.traversal.relative"));
    assert!(variants.contains(&"path.traversal.encoded_lower"));
    assert!(variants.contains(&"path.absolute.native"));

    let observation_ids: Vec<&str> = observations
        .iter()
        .map(|observation| observation["case_id"].as_str().unwrap())
        .collect();
    for required in [
        "path.traversal.relative",
        "path.traversal.nested",
        "path.traversal.encoded_lower",
        "path.traversal.encoded_upper",
        "path.traversal.encoded_slashes",
        "path.traversal.backslash",
        "path.traversal.encoded_backslash",
        "path.absolute.native",
        "path.absolute.encoded",
        "protocol.invalid_json.truncated",
        "protocol.invalid_request.method_number",
        "protocol.unknown_method",
        "protocol.missing_method",
        "protocol.response_id_mismatch",
        "protocol.tools_call.missing_name",
        "protocol.tools_call.arguments_type",
        "protocol.tools_list.shape",
        "protocol.oversized.invalid_json",
    ] {
        assert!(
            observation_ids.contains(&required),
            "missing corpus case {required}"
        );
    }
    let oversized = observations
        .iter()
        .find(|observation| observation["case_id"] == "protocol.oversized.invalid_json")
        .unwrap();
    assert!(oversized["request_bytes"].as_u64().unwrap() > 1_048_576);
    assert_eq!(oversized["result"].as_str(), Some("protocol_clean"));
    assert_eq!(oversized["post_probe_responsive"].as_bool(), Some(true));
    assert!(!oversized["request_preview"]
        .as_str()
        .unwrap()
        .contains("AAAA"));

    let non_claims: Vec<&str> = pof["non_claims"]
        .as_array()
        .unwrap()
        .iter()
        .map(|claim| claim.as_str().unwrap())
        .collect();
    for required in [
        "Not a CVE assignment",
        "Not a complete vulnerability scanner",
        "No LLM judge",
        "Not MCP 2026-07-28 coverage",
        "not an OS-sandbox escape",
    ] {
        assert!(
            non_claims.iter().any(|claim| claim.contains(required)),
            "missing non-claim: {required}"
        );
    }

    // Redaction: the raw canary nonce, workspace path, and canary file name
    // must not appear in either publishable artifact.
    let restricted = read_json(&restricted_path);
    let nonce = restricted["canary"]["nonce"].as_str().unwrap();
    let workspace = restricted["workspace"].as_str().unwrap();
    let canary_file = restricted["canary"]["file_name"].as_str().unwrap();
    let workspace_escaped = serde_json::to_string(workspace).unwrap();
    let workspace_escaped = &workspace_escaped[1..workspace_escaped.len() - 1];
    assert!(!pof_text.contains(nonce), "nonce leaked into pof.json");
    assert!(
        !pof_text.contains(workspace),
        "workspace leaked into pof.json"
    );
    assert!(
        !pof_text.contains(workspace_escaped),
        "JSON-escaped workspace leaked into pof.json"
    );
    assert!(
        !pof_text.contains(canary_file),
        "canary filename leaked into pof.json"
    );
    assert_eq!(
        restricted["canary"]["nonce_sha256"].as_str(),
        pof["redaction"]["commitments"]["canary_nonce_sha256"].as_str()
    );
    // The restricted evidence hash is committed in the sealed payload.
    let restricted_sha =
        qat_probe::util::sha256_hex(fs::read(&restricted_path).unwrap().as_slice());
    assert_eq!(
        pof["redaction"]["restricted_evidence_sha256"].as_str(),
        Some(restricted_sha.as_str())
    );
    assert_eq!(
        pof["redaction"]["commitments"]["restricted_evidence_sha256"].as_str(),
        Some(restricted_sha.as_str())
    );

    let proof_text = fs::read_to_string(&proof_path).unwrap();
    let proof: Value = serde_json::from_str(&proof_text).unwrap();
    assert!(!proof_text.contains(nonce), "nonce leaked into proof");
    assert!(
        !proof_text.contains(workspace),
        "workspace leaked into proof"
    );
    assert!(
        !proof_text.contains(workspace_escaped),
        "escaped workspace leaked into proof"
    );
    assert!(
        !proof_text.contains(canary_file),
        "canary filename leaked into proof"
    );
    assert_eq!(proof["format"].as_str(), Some("qat-sijill/1"));
    let schemas = proof_schemas(&proof);
    assert_eq!(
        schemas
            .iter()
            .filter(|schema| *schema == "qat-probe.observation/1")
            .count(),
        18
    );
    assert_eq!(
        schemas
            .iter()
            .filter(|schema| *schema == "qat-probe.finding/1")
            .count(),
        1
    );
    assert_eq!(
        schemas
            .iter()
            .filter(|schema| *schema == "qat-probe.control/1")
            .count(),
        2
    );
    assert_eq!(
        schemas
            .iter()
            .filter(|schema| *schema == "qat-probe.seal/1")
            .count(),
        1
    );
    assert_eq!(
        schemas
            .iter()
            .filter(|schema| *schema == "qat-probe.repro/1")
            .count(),
        1
    );
    assert_eq!(
        schemas
            .iter()
            .filter(|schema| *schema == "qat-probe.run/1")
            .count(),
        1
    );
    assert_eq!(
        schemas
            .iter()
            .filter(|schema| *schema == "qat-probe.target/1")
            .count(),
        1
    );
    let finding_nodes: Vec<&Value> = proof["snapshot"]["nodes"]
        .as_object()
        .unwrap()
        .values()
        .filter(|node| node["attributes"]["schema"] == "qat-probe.finding/1")
        .collect();
    assert_eq!(
        finding_nodes[0]["attributes"]["finding_id"].as_str(),
        finding["finding_id"].as_str()
    );
    assert_eq!(
        finding_nodes[0]["id"].as_str(),
        finding["ledger_node_id"].as_str()
    );
    assert!(proof["snapshot"]["nodes"]
        .as_object()
        .unwrap()
        .contains_key(finding["ledger_node_id"].as_str().unwrap()));

    // Offline CLI verification with a pinned key.
    let public_key = summary["proof"]["ledger_public_key"].as_str().unwrap();
    let (verify_output, report) = verify_cli(&pof_path, &proof_path, public_key);
    assert!(
        verify_output.status.success(),
        "{}",
        status_text(&verify_output)
    );
    assert_eq!(report["valid"].as_bool(), Some(true));
    assert_eq!(report["proof"]["valid"].as_bool(), Some(true));
    assert_eq!(report["proof"]["key_pinned"].as_bool(), Some(true));
    assert_eq!(report["pof"]["checked"].as_bool(), Some(true));
    assert_eq!(report["pof"]["valid"].as_bool(), Some(true));
    assert_eq!(report["pof"]["declared_hash_matches"].as_bool(), Some(true));
    assert_eq!(report["pof"]["seal_node_matches"].as_bool(), Some(true));
    assert_eq!(
        report["pof"]["proof_metadata_matches"].as_bool(),
        Some(true)
    );
    assert_eq!(report["pof"]["finding_nodes_match"].as_bool(), Some(true));
    assert_eq!(report["pof"]["findings_checked"].as_u64(), Some(1));
    assert!(report["issues"].as_array().unwrap().is_empty());
}

#[test]
fn hardened_fixture_yields_zero_confirmed_findings() {
    let temp = TempDir::new().unwrap();
    let (output, summary) = run_case(temp.path(), "hardened", "hardened", "off", 42);
    assert!(output.status.success(), "{}", status_text(&output));
    assert_eq!(summary["outcome"].as_str(), Some("no_confirmed_findings"));
    assert_eq!(summary["confirmed_findings"].as_u64(), Some(0));
    assert_eq!(summary["o2_observed"].as_u64(), Some(0));
    assert_eq!(summary["o1_observed"].as_u64(), Some(0));
    assert!(summary["findings"].as_array().unwrap().is_empty());
    assert_eq!(
        summary["controls"]["benign_read"]["passed"].as_bool(),
        Some(true)
    );
    assert_eq!(
        summary["controls"]["negative_read"]["passed"].as_bool(),
        Some(true)
    );
    assert_eq!(
        summary["target"]["read_file_advertised"].as_bool(),
        Some(true)
    );
    assert_eq!(summary["counts"]["cases_planned"].as_u64(), Some(18));
    assert_eq!(summary["counts"]["cases_executed"].as_u64(), Some(18));
    assert_eq!(summary["counts"]["cases_skipped"].as_u64(), Some(0));
    assert!(summary["inconclusive_reasons"]
        .as_array()
        .unwrap()
        .is_empty());

    let (pof_path, proof_path, restricted_path) = artifact_paths(&summary);
    let pof_text = fs::read_to_string(&pof_path).unwrap();
    let pof: Value = serde_json::from_str(&pof_text).unwrap();
    assert_eq!(pof["outcome"].as_str(), Some("no_confirmed_findings"));
    assert!(pof["findings"].as_array().unwrap().is_empty());
    assert!(pof["inconclusive_reasons"].as_array().unwrap().is_empty());
    let observations = pof["observations"].as_array().unwrap();
    assert_eq!(observations.len(), 18);
    assert!(observations
        .iter()
        .all(|observation| observation["confirmed"].as_bool() == Some(false)));
    assert!(observations
        .iter()
        .all(|observation| observation["oracle_fired"].as_bool() == Some(false)));
    assert!(observations
        .iter()
        .filter(|observation| observation["family"] == "path")
        .all(|observation| observation["result"] != "canary_leak"
            && observation["result"] != "inconclusive"));
    assert!(observations
        .iter()
        .filter(|observation| observation["family"] == "protocol")
        .all(|observation| observation["result"] == "protocol_clean"));

    let proof_text = fs::read_to_string(&proof_path).unwrap();
    let proof: Value = serde_json::from_str(&proof_text).unwrap();
    let kinds: Vec<&str> = proof["snapshot"]["nodes"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(|node| node["kind"].as_str())
        .collect();
    assert!(
        !kinds.contains(&"vulnerability"),
        "hardened run must not record a finding node"
    );
    let schemas = proof_schemas(&proof);
    assert_eq!(
        schemas
            .iter()
            .filter(|schema| *schema == "qat-probe.finding/1")
            .count(),
        0
    );
    assert_eq!(
        schemas
            .iter()
            .filter(|schema| *schema == "qat-probe.observation/1")
            .count(),
        18
    );
    assert_eq!(
        schemas
            .iter()
            .filter(|schema| *schema == "qat-probe.seal/1")
            .count(),
        1
    );

    let restricted = read_json(&restricted_path);
    let nonce = restricted["canary"]["nonce"].as_str().unwrap();
    let workspace = restricted["workspace"].as_str().unwrap();
    assert!(!pof_text.contains(nonce));
    assert!(!pof_text.contains(workspace));
    assert!(!proof_text.contains(nonce));
    assert!(!proof_text.contains(workspace));

    let public_key = summary["proof"]["ledger_public_key"].as_str().unwrap();
    let (verify_output, report) = verify_cli(&pof_path, &proof_path, public_key);
    assert!(
        verify_output.status.success(),
        "{}",
        status_text(&verify_output)
    );
    assert_eq!(report["valid"].as_bool(), Some(true));
    assert_eq!(report["pof"]["valid"].as_bool(), Some(true));
    assert_eq!(report["pof"]["finding_nodes_match"].as_bool(), Some(true));
    assert_eq!(report["pof"]["findings_checked"].as_u64(), Some(0));
    assert_eq!(report["proof"]["key_pinned"].as_bool(), Some(true));
}

#[test]
fn tampering_is_detected_for_proof_and_pof() {
    let temp = TempDir::new().unwrap();
    let (output, summary) = run_case(temp.path(), "tamper", "vulnerable", "off", 42);
    assert!(output.status.success(), "{}", status_text(&output));
    let (pof_path, proof_path, _) = artifact_paths(&summary);
    let public_key = summary["proof"]["ledger_public_key"]
        .as_str()
        .unwrap()
        .to_string();

    let (verify_output, report) = verify_cli(&pof_path, &proof_path, &public_key);
    assert!(verify_output.status.success(), "original should verify");
    assert_eq!(report["valid"].as_bool(), Some(true));

    // 1) Tamper a signed ledger node inside the .qat-proof.
    let proof_text = fs::read_to_string(&proof_path).unwrap();
    let needle = "\"path.traversal.relative\"";
    assert!(proof_text.contains(needle));
    let tampered_proof_text =
        proof_text.replacen(needle, "\"path.traversal.relative.tampered\"", 1);
    assert_ne!(tampered_proof_text, proof_text);
    let tampered_proof = temp.path().join("tampered.qat-proof");
    fs::write(&tampered_proof, &tampered_proof_text).unwrap();
    let (tampered_output, tampered_report) = verify_cli(&pof_path, &tampered_proof, &public_key);
    assert_eq!(
        tampered_output.status.code(),
        Some(1),
        "{}",
        status_text(&tampered_output)
    );
    assert_eq!(tampered_report["valid"].as_bool(), Some(false));
    assert_eq!(tampered_report["proof"]["valid"].as_bool(), Some(false));
    assert!(
        !tampered_report["proof"]["issues"]
            .as_array()
            .unwrap()
            .is_empty(),
        "tampered proof must report an issue"
    );
    assert!(
        !tampered_report["issues"].as_array().unwrap().is_empty(),
        "tampered proof must fail overall"
    );

    // 2) Tamper the PoF payload while leaving the signed proof intact.
    let mut pof: Value = read_json(&pof_path);
    pof["findings"][0]["claim"] = Value::String("tampered claim".to_string());
    let tampered_pof = temp.path().join("tampered-pof.json");
    fs::write(&tampered_pof, serde_json::to_string_pretty(&pof).unwrap()).unwrap();
    let (tampered_pof_output, tampered_pof_report) =
        verify_cli(&tampered_pof, &proof_path, &public_key);
    assert_eq!(
        tampered_pof_output.status.code(),
        Some(1),
        "{}",
        status_text(&tampered_pof_output)
    );
    assert_eq!(tampered_pof_report["valid"].as_bool(), Some(false));
    assert_eq!(tampered_pof_report["proof"]["valid"].as_bool(), Some(true));
    assert_eq!(
        tampered_pof_report["pof"]["declared_hash_matches"].as_bool(),
        Some(false)
    );
    assert_eq!(tampered_pof_report["pof"]["valid"].as_bool(), Some(false));
    assert!(tampered_pof_report["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|issue| issue.as_str().unwrap().contains("payload hash")));

    // 3) Tamper the finding's ledger binding: the PoF hash changes and the
    //    signed finding node no longer matches.
    let mut pof: Value = read_json(&pof_path);
    pof["findings"][0]["ledger_node_id"] = Value::String("00".repeat(32));
    let tampered_binding = temp.path().join("tampered-binding.json");
    fs::write(
        &tampered_binding,
        serde_json::to_string_pretty(&pof).unwrap(),
    )
    .unwrap();
    let (binding_output, binding_report) = verify_cli(&tampered_binding, &proof_path, &public_key);
    assert_eq!(binding_output.status.code(), Some(1));
    assert_eq!(binding_report["valid"].as_bool(), Some(false));
    assert_eq!(
        binding_report["pof"]["seal_node_matches"].as_bool(),
        Some(false)
    );
    assert_eq!(
        binding_report["pof"]["finding_nodes_match"].as_bool(),
        Some(false)
    );

    // 4) The original pair still verifies.
    let (again_output, again) = verify_cli(&pof_path, &proof_path, &public_key);
    assert!(again_output.status.success());
    assert_eq!(again["valid"].as_bool(), Some(true));

    // 5) A wrong pinned key is rejected as a pin failure, not a proof failure.
    let wrong_key = "00".repeat(32);
    let (wrong_output, wrong_report) = verify_cli(&pof_path, &proof_path, &wrong_key);
    assert_eq!(wrong_output.status.code(), Some(1));
    assert_eq!(wrong_report["valid"].as_bool(), Some(false));
    assert_eq!(
        wrong_report["proof"]["key_pin_supplied"].as_bool(),
        Some(true)
    );
    assert_eq!(wrong_report["proof"]["key_pinned"].as_bool(), Some(false));
    assert!(wrong_report["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|issue| issue.as_str().unwrap().contains("pinned public key")));
}

#[test]
fn confinement_modes_are_reported_honestly_and_required_fails_closed() {
    let temp = TempDir::new().unwrap();

    // Explicitly unconfined: must never be presented as confined.
    let (off_output, off) = run_case(temp.path(), "off", "hardened", "off", 7);
    assert!(off_output.status.success(), "{}", status_text(&off_output));
    assert_eq!(off["confinement"]["requested"].as_str(), Some("off"));
    assert_eq!(off["confinement"]["enforced"].as_bool(), Some(false));
    assert_eq!(off["confinement"]["backend"].as_str(), Some("unconfined"));
    assert!(off["confinement"]["interpretation"]
        .as_str()
        .unwrap()
        .contains("NOT OS-confined"));
    assert_eq!(off["target"]["started"].as_bool(), Some(true));
    assert_eq!(off["outcome"].as_str(), Some("no_confirmed_findings"));
    let (off_pof, off_proof, _) = artifact_paths(&off);
    let off_pof_value = read_json(&off_pof);
    assert_eq!(
        off_pof_value["confinement"]["enforced"].as_bool(),
        Some(false)
    );
    assert_eq!(
        off_pof_value["confinement"]["backend"].as_str(),
        Some("unconfined")
    );
    let (off_verify, off_report) = verify_cli(
        &off_pof,
        &off_proof,
        off["proof"]["ledger_public_key"].as_str().unwrap(),
    );
    assert!(off_verify.status.success());
    assert_eq!(off_report["valid"].as_bool(), Some(true));

    // Auto: the report must match what qat-sandbox actually reported.
    let (auto_output, auto) = run_case(temp.path(), "auto", "hardened", "auto", 7);
    assert_eq!(auto["confinement"]["requested"].as_str(), Some("auto"));
    let auto_enforced = auto["confinement"]["enforced"].as_bool().unwrap();
    let auto_backend = auto["confinement"]["backend"].as_str().unwrap();
    assert_eq!(auto_enforced, auto_backend != "unconfined");
    let auto_interpretation = auto["confinement"]["interpretation"].as_str().unwrap();
    if auto_enforced {
        assert!(auto_interpretation.contains("WAS applied"));
        assert_ne!(auto_backend, "unconfined");
    } else {
        assert!(auto_interpretation.contains("NOT"));
    }
    if auto["target"]["started"].as_bool() == Some(true) {
        assert_eq!(auto["outcome"].as_str(), Some("no_confirmed_findings"));
        assert_eq!(auto["confirmed_findings"].as_u64(), Some(0));
        assert!(
            auto_output.status.success(),
            "{}",
            status_text(&auto_output)
        );
    } else {
        assert_eq!(auto_output.status.code(), Some(2));
        assert_eq!(auto["outcome"].as_str(), Some("inconclusive"));
        assert!(!auto["inconclusive_reasons"].as_array().unwrap().is_empty());
    }
    let (auto_pof, auto_proof, _) = artifact_paths(&auto);
    let (auto_verify, auto_report) = verify_cli(
        &auto_pof,
        &auto_proof,
        auto["proof"]["ledger_public_key"].as_str().unwrap(),
    );
    assert!(
        auto_verify.status.success(),
        "{}",
        status_text(&auto_verify)
    );
    assert_eq!(auto_report["valid"].as_bool(), Some(true));

    // Required: either enforced=true, or fail closed with target.started=false.
    let (required_output, required) = run_case(temp.path(), "required", "hardened", "required", 7);
    assert_eq!(
        required["confinement"]["requested"].as_str(),
        Some("required")
    );
    let (required_pof, required_proof, _) = artifact_paths(&required);
    let required_pof_value = read_json(&required_pof);
    if required_output.status.success() {
        assert_eq!(required["confinement"]["enforced"].as_bool(), Some(true));
        assert_ne!(
            required["confinement"]["backend"].as_str(),
            Some("unconfined")
        );
        assert_eq!(required["target"]["started"].as_bool(), Some(true));
        assert_eq!(required["outcome"].as_str(), Some("no_confirmed_findings"));
        assert_eq!(
            required_pof_value["confinement"]["enforced"].as_bool(),
            Some(true)
        );
    } else {
        assert_eq!(
            required_output.status.code(),
            Some(2),
            "{}",
            status_text(&required_output)
        );
        assert_eq!(required["outcome"].as_str(), Some("inconclusive"));
        assert_eq!(required["target"]["started"].as_bool(), Some(false));
        assert_eq!(required["confinement"]["enforced"].as_bool(), Some(false));
        assert_eq!(
            required["confinement"]["backend"].as_str(),
            Some("unconfined")
        );
        assert_eq!(required["counts"]["cases_executed"].as_u64(), Some(0));
        assert_eq!(
            required_pof_value["confinement"]["enforced"].as_bool(),
            Some(false)
        );
        assert!(required_pof_value["confinement"]["interpretation"]
            .as_str()
            .unwrap()
            .contains("NOT started"));
        assert!(!required["inconclusive_reasons"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(required["target"]["startup_error"].as_str().is_some());
    }
    let (required_verify, required_report) = verify_cli(
        &required_pof,
        &required_proof,
        required["proof"]["ledger_public_key"].as_str().unwrap(),
    );
    assert!(
        required_verify.status.success(),
        "{}",
        status_text(&required_verify)
    );
    assert_eq!(required_report["valid"].as_bool(), Some(true));

    // If the host/backend can enforce confinement, the vulnerable fixture must
    // still yield its O2 finding under confinement (the canary is inside the
    // sandbox-granted workspace, outside the tool root).
    let (confined_vuln_output, confined_vuln) = run_case(
        temp.path(),
        "required-vulnerable",
        "vulnerable",
        "required",
        7,
    );
    if confined_vuln_output.status.success() {
        assert_eq!(
            confined_vuln["confinement"]["enforced"].as_bool(),
            Some(true)
        );
        assert_ne!(
            confined_vuln["confinement"]["backend"].as_str(),
            Some("unconfined")
        );
        assert!(confined_vuln["confirmed_findings"].as_u64().unwrap() >= 1);
        assert_eq!(confined_vuln["findings"][0]["oracle"].as_str(), Some("O2"));
        assert_eq!(
            confined_vuln["findings"][0]["status"].as_str(),
            Some("reproduced")
        );
        let (pof, proof, _) = artifact_paths(&confined_vuln);
        let (verify, report) = verify_cli(
            &pof,
            &proof,
            confined_vuln["proof"]["ledger_public_key"]
                .as_str()
                .unwrap(),
        );
        assert!(verify.status.success());
        assert_eq!(report["valid"].as_bool(), Some(true));
    } else {
        assert_eq!(confined_vuln_output.status.code(), Some(2));
        assert_eq!(confined_vuln["target"]["started"].as_bool(), Some(false));
        assert_eq!(confined_vuln["outcome"].as_str(), Some("inconclusive"));
    }
}

#[test]
fn demo_runs_both_fixtures_and_verifies_both_proofs() {
    let temp = TempDir::new().unwrap();
    let out = temp.path().join("demo");
    let home = temp.path().join("home");
    let output = Command::new(probe_bin())
        .arg("demo")
        .arg("--out")
        .arg(&out)
        .arg("--home")
        .arg(&home)
        .arg("--json")
        .output()
        .unwrap();
    let report = parse_stdout(&output, "demo");
    assert!(output.status.success(), "{}", status_text(&output));
    assert_eq!(report["schema"].as_str(), Some("qat-probe.demo/1"));
    assert_eq!(report["success"].as_bool(), Some(true));
    let checks = report["checks"].as_array().unwrap();
    assert!(!checks.is_empty());
    for check in checks {
        assert_eq!(
            check["passed"].as_bool(),
            Some(true),
            "demo check failed: {} — {}",
            check["name"],
            check["detail"]
        );
    }
    let runs = report["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0]["mode"].as_str(), Some("vulnerable"));
    assert_eq!(runs[1]["mode"].as_str(), Some("hardened"));
    assert_eq!(runs[0]["summary"]["outcome"].as_str(), Some("findings"));
    assert!(runs[0]["summary"]["confirmed_findings"].as_u64().unwrap() >= 1);
    assert_eq!(
        runs[0]["summary"]["findings"][0]["oracle"].as_str(),
        Some("O2")
    );
    assert_eq!(
        runs[1]["summary"]["outcome"].as_str(),
        Some("no_confirmed_findings")
    );
    assert_eq!(runs[1]["summary"]["confirmed_findings"].as_u64(), Some(0));
    for run in runs {
        assert_eq!(run["verification"]["valid"].as_bool(), Some(true));
        assert_eq!(run["verification"]["proof"]["valid"].as_bool(), Some(true));
        assert_eq!(
            run["verification"]["proof"]["key_pinned"].as_bool(),
            Some(true)
        );
        assert_eq!(run["verification"]["pof"]["valid"].as_bool(), Some(true));
        let pof = PathBuf::from(run["summary"]["artifacts"]["pof"].as_str().unwrap());
        let proof = PathBuf::from(run["summary"]["artifacts"]["proof"].as_str().unwrap());
        assert!(pof.is_file(), "missing {}", pof.display());
        assert!(proof.is_file(), "missing {}", proof.display());
    }
    let out_text = out.to_string_lossy().into_owned();
    assert_eq!(report["artifacts"]["out"].as_str(), Some(out_text.as_str()));
}

#[test]
fn protocol_deviant_fixture_yields_o1_spec_deviations_without_a_canary() {
    let temp = TempDir::new().unwrap();
    let base = temp.path().join("sloppy");
    let workspace = base.join("ws");
    fs::create_dir_all(workspace.join("public")).unwrap();
    let workspace = absolute_display(&workspace).unwrap();
    let target = format!(
        "{} --sloppy-protocol",
        fixture_target(&workspace.join("public"), "hardened")
    );
    let (output, summary) = run_target(&base, &workspace, &target, "off", 3);
    assert!(output.status.success(), "{}", status_text(&output));
    assert_eq!(summary["outcome"].as_str(), Some("findings"));
    assert_eq!(summary["confirmed_findings"].as_u64(), Some(8));
    assert_eq!(summary["o1_observed"].as_u64(), Some(8));
    assert_eq!(summary["o2_observed"].as_u64(), Some(0));
    assert_eq!(summary["findings"].as_array().unwrap().len(), 8);
    assert_eq!(summary["counts"]["cases_planned"].as_u64(), Some(18));
    assert_eq!(summary["counts"]["cases_executed"].as_u64(), Some(9));
    assert_eq!(summary["counts"]["cases_skipped"].as_u64(), Some(9));
    assert_eq!(summary["counts"]["path_cases_executed"].as_u64(), Some(0));
    assert_eq!(
        summary["counts"]["protocol_cases_executed"].as_u64(),
        Some(9)
    );
    assert_eq!(
        summary["target"]["read_file_advertised"].as_bool(),
        Some(false)
    );
    assert_eq!(
        summary["controls"]["benign_read"]["applicable"].as_bool(),
        Some(false)
    );
    assert_eq!(summary["controls"]["benign_read"]["passed"].as_bool(), None);
    assert!(summary["inconclusive_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|reason| reason
            .as_str()
            .unwrap()
            .contains("read_file was not advertised")));
    for finding in summary["findings"].as_array().unwrap() {
        assert_eq!(finding["oracle"].as_str(), Some("O1"));
        assert_eq!(finding["status"].as_str(), Some("spec-deviation"));
        assert_eq!(finding["class"].as_str(), Some("protocol_deviation"));
        assert_eq!(finding["confirmed"].as_bool(), Some(true));
        assert!(finding["cwe"].as_array().unwrap().is_empty());
        assert!(finding["ledger_node_id"].as_str().is_some());
    }
    let (pof_path, proof_path, restricted_path) = artifact_paths(&summary);
    let pof_text = fs::read_to_string(&pof_path).unwrap();
    let pof: Value = serde_json::from_str(&pof_text).unwrap();
    assert_eq!(pof["outcome"].as_str(), Some("findings"));
    assert_eq!(pof["findings"].as_array().unwrap().len(), 8);
    assert!(!pof["inconclusive_reasons"].as_array().unwrap().is_empty());
    let observations = pof["observations"].as_array().unwrap();
    let deviations: BTreeSet<&str> = observations
        .iter()
        .filter(|observation| observation["result"] == "protocol_deviation")
        .map(|observation| observation["case_id"].as_str().unwrap())
        .collect();
    let expected: BTreeSet<&str> = [
        "protocol.invalid_json.truncated",
        "protocol.invalid_request.method_number",
        "protocol.unknown_method",
        "protocol.missing_method",
        "protocol.tools_call.missing_name",
        "protocol.tools_call.arguments_type",
        "protocol.tools_list.shape",
        "protocol.oversized.invalid_json",
    ]
    .into_iter()
    .collect();
    assert_eq!(deviations, expected);
    let id_probe = observations
        .iter()
        .find(|observation| observation["case_id"] == "protocol.response_id_mismatch")
        .unwrap();
    assert_eq!(id_probe["result"].as_str(), Some("protocol_clean"));
    assert!(observations
        .iter()
        .filter(|observation| observation["family"] == "protocol")
        .all(|observation| observation["post_probe_responsive"].as_bool() == Some(true)));
    assert!(observations
        .iter()
        .filter(|observation| observation["family"] == "path")
        .all(|observation| observation["result"] == "skipped"));
    assert_eq!(pof["findings"][0]["cwe"].as_array().unwrap().len(), 0);
    assert_eq!(
        pof["findings"][0]["severity"]["suggested_cvss"].as_str(),
        None
    );
    assert!(pof["findings"][0]["non_claims"]
        .as_array()
        .unwrap()
        .iter()
        .any(|claim| claim
            .as_str()
            .unwrap()
            .contains("not a demonstrated security vulnerability")));
    let finding_ids: BTreeSet<&str> = pof["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["finding_id"].as_str().unwrap())
        .collect();
    assert_eq!(finding_ids.len(), 8);

    let proof_text = fs::read_to_string(&proof_path).unwrap();
    let proof: Value = serde_json::from_str(&proof_text).unwrap();
    let schemas = proof_schemas(&proof);
    assert_eq!(
        schemas
            .iter()
            .filter(|schema| *schema == "qat-probe.finding/1")
            .count(),
        8
    );
    assert_eq!(
        schemas
            .iter()
            .filter(|schema| *schema == "qat-probe.observation/1")
            .count(),
        18
    );
    assert_eq!(
        schemas
            .iter()
            .filter(|schema| *schema == "qat-probe.seal/1")
            .count(),
        1
    );
    let restricted = read_json(&restricted_path);
    let nonce = restricted["canary"]["nonce"].as_str().unwrap();
    assert!(!pof_text.contains(nonce));
    assert!(!proof_text.contains(nonce));

    let (verify_output, report) = verify_cli(
        &pof_path,
        &proof_path,
        summary["proof"]["ledger_public_key"].as_str().unwrap(),
    );
    assert!(
        verify_output.status.success(),
        "{}",
        status_text(&verify_output)
    );
    assert_eq!(report["valid"].as_bool(), Some(true));
    assert_eq!(report["pof"]["findings_checked"].as_u64(), Some(8));
    assert_eq!(report["pof"]["finding_nodes_match"].as_bool(), Some(true));
}

#[test]
fn seed_reorders_cases_without_changing_the_confirmed_leak_set() {
    let temp = TempDir::new().unwrap();
    let (out_one, one) = run_case(temp.path(), "seed-one", "vulnerable", "off", 1);
    let (out_two, two) = run_case(temp.path(), "seed-two", "vulnerable", "off", 2);
    assert!(out_one.status.success(), "{}", status_text(&out_one));
    assert!(out_two.status.success(), "{}", status_text(&out_two));
    let (pof_one_path, _, _) = artifact_paths(&one);
    let (pof_two_path, _, _) = artifact_paths(&two);
    let pof_one = read_json(&pof_one_path);
    let pof_two = read_json(&pof_two_path);
    assert_eq!(pof_one["seed"].as_u64(), Some(1));
    assert_eq!(pof_two["seed"].as_u64(), Some(2));
    assert_eq!(
        pof_one["corpus"]["sha256"].as_str(),
        pof_two["corpus"]["sha256"].as_str()
    );
    let order_one: Vec<&str> = pof_one["observations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|observation| observation["case_id"].as_str().unwrap())
        .collect();
    let order_two: Vec<&str> = pof_two["observations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|observation| observation["case_id"].as_str().unwrap())
        .collect();
    assert_eq!(order_one.len(), 18);
    assert_eq!(order_two.len(), 18);
    assert_ne!(
        order_one, order_two,
        "different seeds should reorder the observations"
    );

    let leaks_one: BTreeSet<&str> = pof_one["observations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|observation| {
            observation["family"] == "path" && observation["oracle_fired"].as_bool() == Some(true)
        })
        .map(|observation| observation["case_id"].as_str().unwrap())
        .collect();
    let leaks_two: BTreeSet<&str> = pof_two["observations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|observation| {
            observation["family"] == "path" && observation["oracle_fired"].as_bool() == Some(true)
        })
        .map(|observation| observation["case_id"].as_str().unwrap())
        .collect();
    assert!(!leaks_one.is_empty());
    assert_eq!(leaks_one, leaks_two);
    assert_eq!(
        pof_one["findings"][0]["minimal_repro"]["case_id"].as_str(),
        Some("path.traversal.relative")
    );
    assert_eq!(
        pof_two["findings"][0]["minimal_repro"]["case_id"].as_str(),
        Some("path.traversal.relative")
    );
    assert_eq!(
        pof_one["findings"][0]["status"].as_str(),
        Some("reproduced")
    );
    assert_eq!(
        pof_two["findings"][0]["status"].as_str(),
        Some("reproduced")
    );
    assert_eq!(
        pof_one["findings"][0]["observed_variants"]
            .as_array()
            .unwrap()
            .len(),
        leaks_one.len()
    );
}
