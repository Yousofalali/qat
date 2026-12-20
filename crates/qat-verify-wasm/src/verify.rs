//! The verification engine: a line-for-line semantic port of
//! `qat-ledger`'s `SijillBundle::verify_self_consistency` + `verify_record_sequence`.
//!
//! The checks run in the same order, produce the same diagnostic strings, and
//! accept/reject exactly what the ledger verifier accepts/rejects. On top of
//! that, this crate localises the diagnostics per record and exposes the
//! individual check booleans for the browser inspector.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::Value;

use crate::canonical::{
    blake3_digest_of, blake3_hex_of, is_hash_hex, record_preimage, sha256_hex_of, verify_signature,
};
use crate::model::{
    LedgerEdge, LedgerNode, LedgerRecord, SijillBundle, GENESIS_HASH, SIJILL_FORMAT,
};
use crate::report::{
    Check, RecordChecks, RecordReport, SnapshotSummary, VerifyReport, REPORT_SCHEMA,
    VERDICT_INVALID, VERDICT_UNPINNED, VERDICT_VALID, VERIFIER,
};

/// A verification failure with the same `Display` text as the corresponding
/// `qat_ledger::LedgerError` variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// The document could not be parsed as a Sijill proof bundle.
    /// Displays as `record codec error: ...`.
    Codec(String),
    /// The bundle parsed but one or more verification checks failed.
    /// Displays as `sijill proof verification failed: ...`.
    ProofInvalid(String),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::Codec(message) => write!(f, "record codec error: {message}"),
            VerifyError::ProofInvalid(message) => {
                write!(f, "sijill proof verification failed: {message}")
            }
        }
    }
}

impl std::error::Error for VerifyError {}

impl SijillBundle {
    /// Parse a `.qat-proof` JSON document without verifying it.
    ///
    /// Parse diagnostics are identical to `qat-ledger`'s
    /// `SijillBundle::from_json` (both use the same serde shape).
    pub fn from_json(json: &str) -> Result<Self, VerifyError> {
        serde_json::from_str(json)
            .map_err(|error| VerifyError::Codec(format!("cannot parse sijill proof JSON: {error}")))
    }

    /// Verify the bundle end to end using the public key embedded in it.
    ///
    /// Self-contained verification proves internal consistency and possession
    /// of the embedded signing key; pinning identity requires an out-of-band
    /// comparison of `ledger_public_key`, exactly as with `qat-ledger`.
    pub fn verify(&self) -> Result<(), VerifyError> {
        verify_bundle(self)
    }

    /// Parse and verify a `.qat-proof` JSON document.
    pub fn verify_json(json: &str) -> Result<Self, VerifyError> {
        let bundle = Self::from_json(json)?;
        bundle.verify()?;
        Ok(bundle)
    }
}

/// Verify a parsed bundle, returning the ledger's joined diagnostics on failure.
///
/// `Ok` is self-consistency under the embedded key, not a full pass.
pub fn verify_bundle(bundle: &SijillBundle) -> Result<(), VerifyError> {
    let report = analyze_bundle(bundle);
    if report.self_consistent {
        Ok(())
    } else {
        Err(VerifyError::ProofInvalid(report.issues.join("; ")))
    }
}

/// Parse and inspect a `.qat-proof` JSON document. Never fails: malformed
/// input becomes a report with `verdict: "error"` and `ok: false`.
///
/// Without a pin, a self-consistent proof is `trust: "unpinned"` and `ok: false`.
pub fn inspect_json(json: &str) -> VerifyReport {
    inspect_json_with_public_key(json, None)
}

/// Parse and inspect a proof, pinning `public_key` when the caller supplies one.
pub fn inspect_json_with_public_key(json: &str, public_key: Option<&str>) -> VerifyReport {
    match SijillBundle::from_json(json) {
        Ok(bundle) => analyze_bundle_with_pin(&bundle, public_key),
        Err(error) => VerifyReport::for_error(error.to_string()),
    }
}

fn push_flag(flags: &mut Vec<&'static str>, flag: &'static str) {
    if !flags.contains(&flag) {
        flags.push(flag);
    }
}

/// Shorten an id for a human summary without ever panicking on arbitrary
/// (possibly non-ASCII) malformed ids.
fn short_id(id: &str) -> String {
    let mut chars = id.chars();
    let prefix: String = chars.by_ref().take(12).collect();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

/// Verify a bundle and build the full per-record report.
///
/// The `issues` vector is byte-for-byte the diagnostic list that
/// `SijillBundle::verify` would join with `"; "`; the per-record `issues`
/// vectors partition the record-localised entries in the same order.
pub fn analyze_bundle(bundle: &SijillBundle) -> VerifyReport {
    analyze_bundle_with_pin(bundle, None)
}

/// Verify a bundle and apply an optional ledger-key pin.
pub fn analyze_bundle_with_pin(
    bundle: &SijillBundle,
    pinned_public_key: Option<&str>,
) -> VerifyReport {
    let snapshot = &bundle.snapshot;
    let mut issues: Vec<String> = Vec::new();
    let mut checks: Vec<Check> = Vec::new();

    // --- envelope: format marker and embedded key (ledger order first) ---
    let format_ok = bundle.format == SIJILL_FORMAT;
    let format_detail = if format_ok {
        format!("format is {SIJILL_FORMAT:?}")
    } else {
        format!(
            "unexpected format {:?} (expected {SIJILL_FORMAT:?})",
            bundle.format
        )
    };
    if !format_ok {
        issues.push(format_detail.clone());
    }
    checks.push(Check {
        id: "format",
        group: "envelope",
        label: "Format marker",
        ok: format_ok,
        detail: format_detail,
    });

    let ledger_key_ok = is_hash_hex(&bundle.ledger_public_key);
    let key_detail = if ledger_key_ok {
        "64 lowercase hex characters".to_string()
    } else {
        "ledger_public_key is not a 64-character lowercase hex Ed25519 key".to_string()
    };
    if !ledger_key_ok {
        issues.push(key_detail.clone());
    }
    checks.push(Check {
        id: "ledger_public_key",
        group: "envelope",
        label: "Embedded ledger key",
        ok: ledger_key_ok,
        detail: key_detail,
    });

    // --- record sequence: the `verify_record_sequence` port ---
    let mut records: Vec<RecordReport> = Vec::new();
    let mut flagged_records: Vec<usize> = Vec::new();
    let mut expected_nodes: BTreeMap<String, LedgerNode> = BTreeMap::new();
    let mut expected_edges: BTreeMap<String, LedgerEdge> = BTreeMap::new();
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut nodes: BTreeMap<String, u64> = BTreeMap::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut last_timestamp: Option<i64> = None;
    let expected_public_key = bundle.ledger_public_key.as_str();

    for (index, record) in snapshot.records.iter().enumerate() {
        let position = index + 1;
        let sequence = record.sequence();
        let label = format!("record at position {position} (sequence {sequence})");
        let id = record.id().to_string();

        let mut rc = RecordChecks::all_pass();
        let mut flags: Vec<&'static str> = Vec::new();
        let mut rec_issues: Vec<String> = Vec::new();

        if sequence != position as u64 {
            rc.sequence = false;
            push_flag(&mut flags, "sequence");
            rec_issues.push(format!(
                "{label}: sequence is not contiguous from 1 (expected {position})"
            ));
        }
        if !is_hash_hex(&id) {
            rc.id_format = false;
            push_flag(&mut flags, "id-format");
            rec_issues.push(format!(
                "{label}: id is not a 64-character lowercase hex digest"
            ));
        }
        if record.blake3() != id {
            rc.blake3_equals_id = false;
            push_flag(&mut flags, "blake3-field");
            rec_issues.push(format!("{label}: blake3 field does not equal id"));
        }
        if !seen_ids.insert(id.clone()) {
            rc.id_unique = false;
            push_flag(&mut flags, "duplicate-id");
            rec_issues.push(format!("{label}: duplicate record id {id}"));
        }
        if record.prev_hash() != expected_prev {
            rc.prev_hash = false;
            push_flag(&mut flags, "prev-hash");
            rec_issues.push(format!(
                "{label}: prev_hash does not match the previous record id"
            ));
        }
        if record.public_key() != expected_public_key {
            rc.public_key_matches_bundle = false;
            push_flag(&mut flags, "public-key");
            rec_issues.push(format!(
                "{label}: public_key is not the ledger's public key"
            ));
        }
        if let Some(previous) = last_timestamp {
            if record.created_at_us() < previous {
                rc.timestamp_monotonic = false;
                push_flag(&mut flags, "timestamp");
                rec_issues.push(format!(
                    "{label}: timestamp goes backwards ({previous} -> {})",
                    record.created_at_us()
                ));
            }
        }
        last_timestamp = Some(record.created_at_us());

        // Canonical preimage, both content digests and the record signature.
        let preimage = record_preimage(record);
        let computed_blake3 = blake3_hex_of(preimage.as_bytes());
        let computed_sha256 = sha256_hex_of(preimage.as_bytes());
        if record.blake3() != computed_blake3 {
            rc.content_blake3 = false;
            push_flag(&mut flags, "content-blake3");
            rec_issues.push(format!(
                "{label}: BLAKE3 digest does not match the canonical preimage"
            ));
        }
        if record.sha256() != computed_sha256 {
            rc.content_sha256 = false;
            push_flag(&mut flags, "content-sha256");
            rec_issues.push(format!(
                "{label}: SHA-256 digest does not match the canonical preimage"
            ));
        }
        let digest = blake3_digest_of(preimage.as_bytes());
        if let Err(reason) = verify_signature(record.public_key(), &digest, record.signature()) {
            rc.signature = false;
            push_flag(&mut flags, "signature");
            rec_issues.push(format!("{label}: {reason}"));
        }

        // Parent DAG (nodes) and earlier-node endpoints (edges).
        let (record_type, node_kind, summary, evidence, parents, from, to, relation, attributes) =
            match record {
                LedgerRecord::Node { node, .. } => {
                    let mut seen_parents: BTreeSet<&str> = BTreeSet::new();
                    for parent in &node.parents {
                        if !seen_parents.insert(parent.as_str()) {
                            rc.dag = false;
                            push_flag(&mut flags, "duplicate-parent");
                            rec_issues.push(format!("{label}: duplicate parent {parent}"));
                        }
                        if !is_hash_hex(parent) {
                            rc.dag = false;
                            push_flag(&mut flags, "parent-format");
                            rec_issues.push(format!(
                                "{label}: parent {parent} is not a full lowercase node id"
                            ));
                        } else if !nodes.contains_key(parent) {
                            rc.dag = false;
                            push_flag(&mut flags, "parent-not-earlier");
                            rec_issues.push(format!(
                                "{label}: parent {parent} is not an earlier node in the chain"
                            ));
                        }
                    }
                    nodes.insert(node.id.clone(), sequence);
                    expected_nodes.insert(node.id.clone(), node.clone());
                    (
                        "node",
                        Some(node.kind.as_str()),
                        node.label.clone(),
                        node.evidence.as_str(),
                        node.parents.clone(),
                        None,
                        None,
                        None,
                        Some(Value::Object(
                            node.attributes
                                .iter()
                                .map(|(key, value)| (key.clone(), value.clone()))
                                .collect(),
                        )),
                    )
                }
                LedgerRecord::Edge { edge, .. } => {
                    if !is_hash_hex(&edge.from) {
                        rc.dag = false;
                        push_flag(&mut flags, "edge-source-format");
                        rec_issues.push(format!(
                            "{label}: edge source {} is not a full lowercase node id",
                            edge.from
                        ));
                    } else if !nodes.contains_key(&edge.from) {
                        rc.dag = false;
                        push_flag(&mut flags, "edge-source-not-earlier");
                        rec_issues.push(format!(
                            "{label}: edge source {} is not an earlier node in the chain",
                            edge.from
                        ));
                    }
                    if !is_hash_hex(&edge.to) {
                        rc.dag = false;
                        push_flag(&mut flags, "edge-target-format");
                        rec_issues.push(format!(
                            "{label}: edge target {} is not a full lowercase node id",
                            edge.to
                        ));
                    } else if !nodes.contains_key(&edge.to) {
                        rc.dag = false;
                        push_flag(&mut flags, "edge-target-not-earlier");
                        rec_issues.push(format!(
                            "{label}: edge target {} is not an earlier node in the chain",
                            edge.to
                        ));
                    }
                    expected_edges.insert(edge.id.clone(), edge.clone());
                    (
                        "edge",
                        None,
                        format!(
                            "{} -[{}]-> {}",
                            short_id(&edge.from),
                            edge.relation,
                            short_id(&edge.to)
                        ),
                        edge.evidence.as_str(),
                        Vec::new(),
                        Some(edge.from.clone()),
                        Some(edge.to.clone()),
                        Some(edge.relation.clone()),
                        None,
                    )
                }
            };

        debug_assert_eq!(
            rc.all_ok(),
            rec_issues.is_empty(),
            "per-record flags and checks must agree"
        );
        let status = if rec_issues.is_empty() {
            "ok"
        } else {
            flagged_records.push(position);
            "flagged"
        };
        issues.extend(rec_issues.iter().cloned());
        records.push(RecordReport {
            position,
            seq: sequence,
            record_type,
            node_kind,
            id: id.clone(),
            summary,
            status,
            evidence,
            created_at_us: record.created_at_us(),
            prev_hash: record.prev_hash().to_string(),
            sha256: record.sha256().to_string(),
            signature: record.signature().to_string(),
            public_key: record.public_key().to_string(),
            parents,
            from,
            to,
            relation,
            attributes,
            checks: rc,
            flags,
            computed_blake3,
            computed_sha256,
            issues: rec_issues,
        });
        expected_prev = id;
    }

    // --- snapshot mirrors, head and as_of_us (ledger order) ---
    let nodes_mirror_ok = expected_nodes == snapshot.nodes;
    let nodes_mirror_detail = if nodes_mirror_ok {
        format!("{} node record(s) mirrored by id", expected_nodes.len())
    } else {
        "snapshot.nodes does not exactly mirror the node records in the replay log".to_string()
    };
    if !nodes_mirror_ok {
        issues.push(nodes_mirror_detail.clone());
    }
    checks.push(Check {
        id: "nodes_mirror",
        group: "snapshot",
        label: "Nodes map mirrors replay log",
        ok: nodes_mirror_ok,
        detail: nodes_mirror_detail,
    });

    let edges_mirror_ok = expected_edges == snapshot.edges;
    let edges_mirror_detail = if edges_mirror_ok {
        format!("{} edge record(s) mirrored by id", expected_edges.len())
    } else {
        "snapshot.edges does not exactly mirror the edge records in the replay log".to_string()
    };
    if !edges_mirror_ok {
        issues.push(edges_mirror_detail.clone());
    }
    checks.push(Check {
        id: "edges_mirror",
        group: "snapshot",
        label: "Edges map mirrors replay log",
        ok: edges_mirror_ok,
        detail: edges_mirror_detail,
    });

    let expected_head = snapshot
        .records
        .last()
        .map(|record| record.id().to_string())
        .unwrap_or_default();
    let head_ok = snapshot.head == expected_head;
    let head_detail = if head_ok {
        if snapshot.head.is_empty() {
            "empty ledger: head is \"\"".to_string()
        } else {
            format!("head = {}", snapshot.head)
        }
    } else {
        format!(
            "snapshot head {:?} does not equal the newest record id {:?}",
            snapshot.head, expected_head
        )
    };
    if !head_ok {
        issues.push(head_detail.clone());
    }
    checks.push(Check {
        id: "head",
        group: "snapshot",
        label: "Head equals newest record",
        ok: head_ok,
        detail: head_detail,
    });

    let mut as_of_ok = true;
    let as_of_detail;
    match snapshot.records.last() {
        Some(last) if snapshot.as_of_us < last.created_at_us() => {
            as_of_ok = false;
            as_of_detail = format!(
                "snapshot as_of_us {} precedes the newest included record timestamp {}",
                snapshot.as_of_us,
                last.created_at_us()
            );
            issues.push(as_of_detail.clone());
        }
        Some(last) => {
            as_of_detail = format!(
                "as_of_us {} is not earlier than the newest record timestamp {}",
                snapshot.as_of_us,
                last.created_at_us()
            );
        }
        None => {
            as_of_detail = "empty snapshot: no as_of_us bound to check".to_string();
        }
    }
    checks.push(Check {
        id: "as_of",
        group: "snapshot",
        label: "as_of_us covers newest record",
        ok: as_of_ok,
        detail: as_of_detail,
    });

    // --- bundle payload hash and Ed25519 bundle signature (ledger order last) ---
    let mut computed_bundle_hash: Option<String> = None;
    let mut bundle_hash_ok = false;
    let mut bundle_signature_ok = false;
    let (bundle_hash_detail, bundle_signature_detail) = match bundle.canonical_payload() {
        Ok(payload) => {
            let digest = blake3_digest_of(payload.as_bytes());
            let computed = hex::encode(digest);
            bundle_hash_ok = bundle.bundle_hash == computed;
            let hash_detail = if bundle_hash_ok {
                format!("computed BLAKE3 {computed}")
            } else {
                let message = "bundle_hash does not match the canonical bundle payload".to_string();
                issues.push(message.clone());
                message
            };
            let signature_detail =
                match verify_signature(&bundle.ledger_public_key, &digest, &bundle.signature) {
                    Ok(()) => {
                        bundle_signature_ok = true;
                        "Ed25519 verify_strict over the 32-byte BLAKE3 payload digest".to_string()
                    }
                    Err(reason) => {
                        let message = format!("bundle signature: {reason}");
                        issues.push(message.clone());
                        message
                    }
                };
            computed_bundle_hash = Some(computed);
            (hash_detail, signature_detail)
        }
        Err(error) => {
            let message = format!("cannot rebuild the canonical bundle payload: {error}");
            issues.push(message.clone());
            (message.clone(), message)
        }
    };
    checks.push(Check {
        id: "bundle_hash",
        group: "envelope",
        label: "Bundle hash (BLAKE3)",
        ok: bundle_hash_ok,
        detail: bundle_hash_detail,
    });
    checks.push(Check {
        id: "bundle_signature",
        group: "envelope",
        label: "Bundle Ed25519 signature",
        ok: bundle_signature_ok,
        detail: bundle_signature_detail,
    });

    let self_consistent = issues.is_empty();
    let pinned = pinned_public_key
        .map(str::trim)
        .filter(|key| !key.is_empty())
        .map(str::to_ascii_lowercase);
    let identity_verified = self_consistent
        && pinned
            .as_deref()
            .is_some_and(|expected| expected == bundle.ledger_public_key);
    let trust = if !self_consistent {
        "invalid"
    } else if pinned.is_none() {
        "unpinned"
    } else if identity_verified {
        "pinned"
    } else {
        "mismatch"
    };
    let ok = identity_verified;
    let error = if !self_consistent {
        Some(format!(
            "sijill proof verification failed: {}",
            issues.join("; ")
        ))
    } else if trust == "mismatch" {
        Some(format!(
            "bundle was signed by {} but the pinned public key is {}",
            bundle.ledger_public_key,
            pinned.as_deref().unwrap_or("")
        ))
    } else {
        None
    };
    let verdict = if ok {
        VERDICT_VALID
    } else if trust == "unpinned" {
        VERDICT_UNPINNED
    } else {
        VERDICT_INVALID
    };

    VerifyReport {
        schema: REPORT_SCHEMA,
        verifier: VERIFIER,
        ok,
        self_consistent,
        identity_verified,
        trust,
        pinned_public_key: pinned,
        key_pinned: identity_verified,
        verdict,
        error,
        format: Some(bundle.format.clone()),
        issued_at_us: Some(bundle.issued_at_us),
        ledger_public_key: Some(bundle.ledger_public_key.clone()),
        bundle_hash: Some(bundle.bundle_hash.clone()),
        computed_bundle_hash,
        snapshot: Some(SnapshotSummary {
            as_of_us: snapshot.as_of_us,
            head: snapshot.head.clone(),
            record_count: snapshot.records.len(),
            node_count: snapshot.node_record_count(),
            edge_count: snapshot.edge_record_count(),
            map_node_count: snapshot.nodes.len(),
            map_edge_count: snapshot.edges.len(),
        }),
        checks,
        records,
        flagged_records,
        issues,
    }
}
