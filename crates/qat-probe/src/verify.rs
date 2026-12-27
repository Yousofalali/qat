//! Offline verification of a `.qat-proof` and, optionally, its PoF projection.
//!
//! Verification reads only local files. It does not contact the network, the
//! ledger database, or the target, and it does not run the target.

use std::fs;
use std::path::{Path, PathBuf};

use qat_ledger::{verify_sijill_json, LedgerNode, SijillBundle};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::pof::{payload_blake3_of_value, FINDING_SCHEMA, POF_SCHEMA, SEAL_SCHEMA};

/// Verification result for the Sijill proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofCheck {
    /// Whether a proof was checked.
    pub checked: bool,
    /// Whether the proof is valid (and matches a pinned key, if supplied).
    pub valid: bool,
    /// Proof format marker.
    pub format: Option<String>,
    /// Ledger public key embedded in the proof.
    pub signer: Option<String>,
    /// Whether a public key was supplied for pinning.
    pub key_pin_supplied: bool,
    /// Whether the supplied key matched the proof signer.
    pub key_pinned: bool,
    /// Number of records in the proof.
    pub record_count: usize,
    /// Proof head record id.
    pub head: String,
    /// Sijill bundle hash.
    pub bundle_hash: String,
    /// Problems found.
    pub issues: Vec<String>,
}

/// Verification result for the PoF projection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PofCheck {
    /// Whether a PoF was checked.
    pub checked: bool,
    /// Whether the PoF is valid against the proof.
    pub valid: bool,
    /// PoF schema marker.
    pub schema: Option<String>,
    /// Hash declared in the PoF.
    pub declared_payload_blake3: Option<String>,
    /// Hash recomputed by the verifier.
    pub recomputed_payload_blake3: Option<String>,
    /// Whether the declared hash equals the recomputed hash.
    pub declared_hash_matches: bool,
    /// Ledger node id of the matching seal record.
    pub seal_node_id: Option<String>,
    /// Whether a signed `qat-probe.seal/1` node commits to the recomputed hash.
    pub seal_node_matches: bool,
    /// Whether the PoF's proof metadata matches the verified bundle.
    pub proof_metadata_matches: bool,
    /// Whether every PoF finding matches a signed `qat-probe.finding/1` node.
    pub finding_nodes_match: bool,
    /// Number of findings checked.
    pub findings_checked: usize,
    /// Problems found.
    pub issues: Vec<String>,
}

impl PofCheck {
    fn empty() -> Self {
        Self {
            checked: false,
            valid: true,
            schema: None,
            declared_payload_blake3: None,
            recomputed_payload_blake3: None,
            declared_hash_matches: false,
            seal_node_id: None,
            seal_node_matches: false,
            proof_metadata_matches: false,
            finding_nodes_match: false,
            findings_checked: 0,
            issues: Vec::new(),
        }
    }
}

/// Full verification report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationReport {
    /// Report schema.
    pub schema: String,
    /// Overall verdict.
    pub valid: bool,
    /// Sijill proof check.
    pub proof: ProofCheck,
    /// PoF check.
    pub pof: PofCheck,
    /// What a valid result establishes.
    pub what_this_proves: Vec<String>,
    /// What a valid result does not establish.
    pub what_this_does_not_prove: Vec<String>,
    /// All issues from both checks.
    pub issues: Vec<String>,
}

fn attr_str<'a>(node: &'a LedgerNode, key: &str) -> Option<&'a str> {
    node.attributes.get(key).and_then(Value::as_str)
}

/// Check a parsed PoF against a verified Sijill bundle.
pub fn verify_pof_against_bundle(bundle: &SijillBundle, pof: &Value) -> PofCheck {
    let mut check = PofCheck::empty();
    check.checked = true;
    check.valid = false;

    check.schema = pof
        .get("schema")
        .and_then(Value::as_str)
        .map(str::to_string);
    if check.schema.as_deref() != Some(POF_SCHEMA) {
        check
            .issues
            .push(format!("unexpected PoF schema: expected {POF_SCHEMA}"));
    }

    match payload_blake3_of_value(pof) {
        Ok(recomputed) => {
            check.recomputed_payload_blake3 = Some(recomputed.clone());
            let declared = pof
                .get("pof_payload_blake3")
                .and_then(Value::as_str)
                .map(str::to_string);
            check.declared_hash_matches = declared.as_deref() == Some(recomputed.as_str());
            if !check.declared_hash_matches {
                check.issues.push(
                    "PoF payload hash does not match the declared pof_payload_blake3".to_string(),
                );
            }
            check.declared_payload_blake3 = declared;

            let seal = bundle.snapshot.nodes.values().find(|node| {
                attr_str(node, "schema") == Some(SEAL_SCHEMA)
                    && attr_str(node, "pof_payload_blake3") == Some(recomputed.as_str())
            });
            check.seal_node_matches = seal.is_some();
            check.seal_node_id = seal.map(|node| node.id.clone());
            if !check.seal_node_matches {
                check.issues.push(
                    "no signed qat-probe.seal/1 node commits to the recomputed PoF payload hash"
                        .to_string(),
                );
            }
        }
        Err(error) => {
            check
                .issues
                .push(format!("could not recompute the PoF payload hash: {error}"));
        }
    }

    let mut proof_metadata_matches = true;
    let proof = pof.get("proof");
    let metadata_checks = [
        ("bundle_hash", bundle.bundle_hash.as_str()),
        ("head", bundle.snapshot.head.as_str()),
        ("ledger_public_key", bundle.ledger_public_key.as_str()),
        ("format", bundle.format.as_str()),
    ];
    for (field, expected) in metadata_checks {
        let actual = proof
            .and_then(|value| value.get(field))
            .and_then(Value::as_str);
        if actual != Some(expected) {
            proof_metadata_matches = false;
            check.issues.push(format!(
                "PoF proof metadata `{field}` does not match the verified bundle"
            ));
        }
    }
    check.proof_metadata_matches = proof_metadata_matches;

    let mut findings_match = true;
    let findings = pof.get("findings").and_then(Value::as_array);
    match findings {
        None => {
            findings_match = false;
            check
                .issues
                .push("PoF does not contain a findings array".to_string());
        }
        Some(findings) => {
            check.findings_checked = findings.len();
            for finding in findings {
                let finding_id = finding.get("finding_id").and_then(Value::as_str);
                let ledger_id = finding.get("ledger_node_id").and_then(Value::as_str);
                let Some(ledger_id) = ledger_id else {
                    findings_match = false;
                    check.issues.push(
                        "a PoF finding has no ledger_node_id; it cannot be bound to the signed proof"
                            .to_string(),
                    );
                    continue;
                };
                let Some(node) = bundle.snapshot.nodes.get(ledger_id) else {
                    findings_match = false;
                    check.issues.push(format!(
                        "PoF finding node {ledger_id} is absent from the signed proof"
                    ));
                    continue;
                };
                let checks = [
                    ("schema", attr_str(node, "schema"), Some(FINDING_SCHEMA)),
                    ("finding_id", attr_str(node, "finding_id"), finding_id),
                    (
                        "oracle",
                        attr_str(node, "oracle"),
                        finding.get("oracle").and_then(Value::as_str),
                    ),
                    (
                        "status",
                        attr_str(node, "status"),
                        finding.get("status").and_then(Value::as_str),
                    ),
                    (
                        "claim",
                        attr_str(node, "claim"),
                        finding.get("claim").and_then(Value::as_str),
                    ),
                ];
                for (field, actual, expected) in checks {
                    if expected.is_none() || actual != expected {
                        findings_match = false;
                        check.issues.push(format!(
                            "PoF finding {ledger_id} field `{field}` does not match its signed node"
                        ));
                    }
                }
            }
        }
    }
    check.finding_nodes_match = findings_match;

    check.valid = check.schema.as_deref() == Some(POF_SCHEMA)
        && check.declared_hash_matches
        && check.seal_node_matches
        && check.proof_metadata_matches
        && check.finding_nodes_match;
    check
}

/// Verify a proof file and an optional PoF file offline.
pub fn verify_artifacts(
    proof_path: &Path,
    pof_path: Option<&Path>,
    pinned_key: Option<&str>,
) -> Result<VerificationReport, String> {
    let proof_text = fs::read_to_string(proof_path)
        .map_err(|error| format!("cannot read proof {}: {error}", proof_path.display()))?;
    let mut proof = ProofCheck {
        checked: true,
        valid: false,
        format: None,
        signer: None,
        key_pin_supplied: pinned_key.is_some(),
        key_pinned: false,
        record_count: 0,
        head: String::new(),
        bundle_hash: String::new(),
        issues: Vec::new(),
    };
    let mut bundle: Option<SijillBundle> = None;
    match verify_sijill_json(&proof_text) {
        Ok(verified) => {
            proof.format = Some(verified.format.clone());
            proof.signer = Some(verified.ledger_public_key.clone());
            proof.record_count = verified.record_count();
            proof.head = verified.head().to_string();
            proof.bundle_hash = verified.bundle_hash.clone();
            proof.valid = true;
            if let Some(pin) = pinned_key {
                if pin.trim().eq_ignore_ascii_case(&verified.ledger_public_key) {
                    proof.key_pinned = true;
                } else {
                    proof.valid = false;
                    proof.issues.push(
                        "pinned public key does not match the proof's ledger public key"
                            .to_string(),
                    );
                }
            }
            bundle = Some(verified);
        }
        Err(error) => {
            proof
                .issues
                .push(format!("Sijill verification failed: {error}"));
        }
    }

    let mut pof = PofCheck::empty();
    if let Some(pof_path) = pof_path {
        pof.checked = true;
        let text = fs::read_to_string(pof_path)
            .map_err(|error| format!("cannot read PoF {}: {error}", pof_path.display()))?;
        match serde_json::from_str::<Value>(&text) {
            Ok(value) => match &bundle {
                Some(bundle) if proof.valid => {
                    pof = verify_pof_against_bundle(bundle, &value);
                }
                _ => {
                    pof.valid = false;
                    if bundle.is_none() {
                        pof.issues.push(
                            "the proof did not verify, so the PoF seal and finding bindings were not checked"
                                .to_string(),
                        );
                    } else {
                        pof.issues.push(
                            "the proof did not verify under the pinned key, so the PoF seal and finding bindings were not trusted"
                                .to_string(),
                        );
                    }
                }
            },
            Err(error) => {
                pof.valid = false;
                pof.issues.push(format!("PoF is not valid JSON: {error}"));
            }
        }
    }

    let mut issues = Vec::new();
    issues.extend(proof.issues.iter().cloned());
    issues.extend(pof.issues.iter().cloned());
    let valid = proof.valid && (!pof.checked || pof.valid);

    let mut what_this_proves = Vec::new();
    let mut what_this_does_not_prove = Vec::new();
    if proof.valid {
        what_this_proves.push(
            "The Sijill bundle is internally consistent: canonical record preimages, BLAKE3 ids, SHA-256 digests, Ed25519 record and bundle signatures, chain links, and snapshot/head consistency verify."
                .to_string(),
        );
        if proof.key_pinned {
            what_this_proves.push(
                "The Sijill signing key matches the public key supplied with --public-key."
                    .to_string(),
            );
        } else {
            what_this_proves.push(
                "The Sijill signatures verify under the embedded ledger key; that key is self-asserted in this check because no --public-key was supplied."
                    .to_string(),
            );
        }
    }
    if pof.checked && pof.valid {
        what_this_proves.push(
            "The redacted PoF payload hashes to the value recorded in a signed qat-probe.seal/1 node, its proof metadata matches the bundle, and each PoF finding matches a signed qat-probe.finding/1 node."
                .to_string(),
        );
    }
    if proof.checked {
        what_this_does_not_prove.push(
            "That the target was tested, that the operator was authorized, or that the target is safe or vulnerable."
                .to_string(),
        );
        what_this_does_not_prove.push(
            "That the raw restricted evidence matches the hashes in the PoF; the restricted file is not included. Its SHA-256 is sealed in the PoF payload, and the oracle can only be re-derived from that restricted evidence."
                .to_string(),
        );
        what_this_does_not_prove.push(
            "That the finding is a CVE, severity determination, or complete assessment; qat-probe assigns no CVE IDs, CVSS, or SSVC."
                .to_string(),
        );
        what_this_does_not_prove.push(
            "That the embedded signing key belongs to a trusted operator unless --public-key pins it; self-contained verification trusts the embedded key."
                .to_string(),
        );
        what_this_does_not_prove.push(
            "That any earlier or later state of the ledger is included; the proof is a snapshot taken at export."
                .to_string(),
        );
    }

    Ok(VerificationReport {
        schema: "qat-probe.verify/1".to_string(),
        valid,
        proof,
        pof,
        what_this_proves,
        what_this_does_not_prove,
        issues,
    })
}

/// Resolve the proof path from a PoF's `proof.file` field, relative to the PoF.
pub fn resolve_proof_path_from_pof(pof_path: &Path) -> Result<PathBuf, String> {
    let text = fs::read_to_string(pof_path)
        .map_err(|error| format!("cannot read PoF {}: {error}", pof_path.display()))?;
    let value: Value = serde_json::from_str(&text)
        .map_err(|error| format!("PoF {} is not valid JSON: {error}", pof_path.display()))?;
    let file = value
        .get("proof")
        .and_then(|proof| proof.get("file"))
        .and_then(Value::as_str)
        .filter(|file| !file.is_empty())
        .ok_or_else(|| "PoF has no proof.file field; pass --proof explicitly".to_string())?;
    let candidate = PathBuf::from(file);
    if candidate.is_absolute() {
        Ok(candidate)
    } else {
        let parent = pof_path.parent().unwrap_or_else(|| Path::new("."));
        Ok(parent.join(candidate))
    }
}

/// Verify with optional proof and PoF paths. If the proof is omitted but a
/// PoF is given, the proof path is resolved from the PoF's `proof.file`.
pub fn verify_files(
    proof_path: Option<&Path>,
    pof_path: Option<&Path>,
    pinned_key: Option<&str>,
) -> Result<VerificationReport, String> {
    let proof = match (proof_path, pof_path) {
        (Some(proof), _) => proof.to_path_buf(),
        (None, Some(pof)) => resolve_proof_path_from_pof(pof)?,
        (None, None) => return Err("pass --proof and/or --pof".to_string()),
    };
    verify_artifacts(&proof, pof_path, pinned_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pof::POF_SCHEMA;
    use serde_json::json;

    #[test]
    fn empty_pof_check_is_not_applicable() {
        let check = PofCheck::empty();
        assert!(!check.checked);
        assert!(check.valid);
    }

    #[test]
    fn resolve_requires_a_proof_field() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("pof.json");
        std::fs::write(&path, json!({"schema": POF_SCHEMA}).to_string()).unwrap();
        assert!(resolve_proof_path_from_pof(&path).is_err());
        std::fs::write(
            &path,
            json!({"schema": POF_SCHEMA, "proof": {"file": "proof.qat-proof"}}).to_string(),
        )
        .unwrap();
        assert_eq!(
            resolve_proof_path_from_pof(&path).unwrap(),
            temp.path().join("proof.qat-proof")
        );
    }
}
