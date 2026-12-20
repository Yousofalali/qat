//! Record-sequence verification shared by the database verifier and Sijill
//! proof verification.
//!
//! The checks below are purely cryptographic and structural: they recompute the
//! canonical preimage, both digests, and the Ed25519 signature of every record;
//! check sequence contiguity, the `prev_hash` chain, timestamp monotonicity,
//! duplicate ids, and that every node parent and edge endpoint refers to an
//! earlier node in the same sequence.

use std::collections::{BTreeMap, BTreeSet};

use crate::canonical::{
    blake3_digest_of, blake3_hex_of, is_hash_hex, record_preimage, sha256_hex_of, verify_signature,
};
use crate::model::{LedgerRecord, GENESIS_HASH};

/// Verify a sequence of records and return one diagnostic per failed check.
///
/// An empty issue list means the sequence is internally consistent and every
/// record was signed by `expected_public_key` (when supplied).
pub(crate) fn verify_record_sequence(
    records: &[LedgerRecord],
    expected_public_key: Option<&str>,
) -> Vec<String> {
    let mut issues: Vec<String> = Vec::new();
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut nodes: BTreeMap<String, u64> = BTreeMap::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut last_timestamp: Option<i64> = None;

    for (index, record) in records.iter().enumerate() {
        let position = index as u64 + 1;
        let sequence = record.sequence();
        let label = format!("record at position {position} (sequence {sequence})");

        if sequence != position {
            issues.push(format!(
                "{label}: sequence is not contiguous from 1 (expected {position})"
            ));
        }

        let id = record.id().to_string();
        if !is_hash_hex(&id) {
            issues.push(format!(
                "{label}: id is not a 64-character lowercase hex digest"
            ));
        }
        if record.blake3() != id {
            issues.push(format!("{label}: blake3 field does not equal id"));
        }
        if !seen_ids.insert(id.clone()) {
            issues.push(format!("{label}: duplicate record id {id}"));
        }
        if record.prev_hash() != expected_prev {
            issues.push(format!(
                "{label}: prev_hash does not match the previous record id"
            ));
        }
        if let Some(expected) = expected_public_key {
            if record.public_key() != expected {
                issues.push(format!(
                    "{label}: public_key is not the ledger's public key"
                ));
            }
        }
        if let Some(previous) = last_timestamp {
            if record.created_at_us() < previous {
                issues.push(format!(
                    "{label}: timestamp goes backwards ({previous} -> {})",
                    record.created_at_us()
                ));
            }
        }
        last_timestamp = Some(record.created_at_us());

        match record_preimage(record) {
            Ok(preimage) => {
                let computed_blake3 = blake3_hex_of(preimage.as_bytes());
                let computed_sha256 = sha256_hex_of(preimage.as_bytes());
                if record.blake3() != computed_blake3 {
                    issues.push(format!(
                        "{label}: BLAKE3 digest does not match the canonical preimage"
                    ));
                }
                if record.sha256() != computed_sha256 {
                    issues.push(format!(
                        "{label}: SHA-256 digest does not match the canonical preimage"
                    ));
                }
                let digest = blake3_digest_of(preimage.as_bytes());
                if let Err(reason) =
                    verify_signature(record.public_key(), &digest, record.signature())
                {
                    issues.push(format!("{label}: {reason}"));
                }
            }
            Err(error) => issues.push(format!(
                "{label}: cannot rebuild canonical preimage: {error}"
            )),
        }

        match record {
            LedgerRecord::Node { node, .. } => {
                let mut seen_parents: BTreeSet<&str> = BTreeSet::new();
                for parent in &node.parents {
                    if !seen_parents.insert(parent.as_str()) {
                        issues.push(format!("{label}: duplicate parent {parent}"));
                    }
                    if !is_hash_hex(parent) {
                        issues.push(format!(
                            "{label}: parent {parent} is not a full lowercase node id"
                        ));
                    } else if !nodes.contains_key(parent) {
                        issues.push(format!(
                            "{label}: parent {parent} is not an earlier node in the chain"
                        ));
                    }
                }
                nodes.insert(node.id.clone(), sequence);
            }
            LedgerRecord::Edge { edge, .. } => {
                if !is_hash_hex(&edge.from) {
                    issues.push(format!(
                        "{label}: edge source {} is not a full lowercase node id",
                        edge.from
                    ));
                } else if !nodes.contains_key(&edge.from) {
                    issues.push(format!(
                        "{label}: edge source {} is not an earlier node in the chain",
                        edge.from
                    ));
                }
                if !is_hash_hex(&edge.to) {
                    issues.push(format!(
                        "{label}: edge target {} is not a full lowercase node id",
                        edge.to
                    ));
                } else if !nodes.contains_key(&edge.to) {
                    issues.push(format!(
                        "{label}: edge target {} is not an earlier node in the chain",
                        edge.to
                    ));
                }
            }
        }

        expected_prev = id;
    }

    issues
}
