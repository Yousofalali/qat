//! Signed Sijill (سجل) proof bundles: portable, self-contained proof of a
//! ledger snapshot.
//!
//! A [`SijillBundle`] carries the full ordered replay log (including every
//! `prev_hash` link), the node and edge indices, the ledger's Ed25519 public
//! key, and a signature over the canonical payload:
//!
//! ```text
//! canonical_payload = canonical_json({ "format", "issued_at_us",
//!                                      "ledger_public_key", "snapshot" })
//! bundle_hash       = BLAKE3 hex of canonical_payload bytes
//! signature         = Ed25519 over the 32 raw BLAKE3 digest bytes
//! ```
//!
//! [`SijillBundle::verify_self_consistency`] checks all of the following
//! without touching the ledger database:
//!
//! * the bundle format marker and the `bundle_hash` / Ed25519 bundle signature;
//! * every record's canonical preimage, BLAKE3 id, SHA-256 digest, and Ed25519
//!   record signature against the bundle's ledger public key;
//! * contiguous sequences, the `prev_hash` chain from the genesis constant,
//!   non-decreasing timestamps, and unique ids;
//! * every node parent and edge endpoint refers to an earlier node;
//! * the snapshot's `nodes` and `edges` maps exactly mirror the replay log,
//!   the recorded head is the newest record, and `as_of_us` does not precede
//!   it.
//!
//! Self-contained verification proves internal consistency and possession of
//! the embedded signing key. [`SijillBundle::verify`] has no pin, so it never
//! returns `Ok`: a self-consistent bundle is refused as unpinned, and an
//! inconsistent bundle returns the chain diagnostics.
//! [`SijillBundle::verify_json`] parses a document and checks that chain only;
//! its `Ok` is not a full pass. [`SijillBundle::check_trust`] is the
//! machine-readable result: `ok` is true only when a caller-supplied pin
//! matches the ledger key. To anchor a proof to an identity you already
//! trust, call [`SijillBundle::verify_with_public_key`] with the ledger's
//! public key obtained out of band (for example from the runtime that created
//! the ledger).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::canonical::{blake3_digest_of, canonical_json, is_hash_hex, verify_signature};
use crate::error::LedgerError;
use crate::keys::LedgerKey;
use crate::model::{LedgerEdge, LedgerNode, LedgerRecord, Snapshot, SIJILL_FORMAT};
use crate::verify::verify_record_sequence;

/// A signed `.qat-proof` bundle: a complete, portable evidence snapshot.
///
/// The JSON form produced by [`SijillBundle::to_json_pretty`] is the
/// authoritative representation; [`SijillBundle::to_markdown`] renders the same
/// data for human review.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SijillBundle {
    /// Bundle format marker ([`SIJILL_FORMAT`]).
    pub format: String,
    /// Export time in Unix microseconds.
    pub issued_at_us: i64,
    /// Ed25519 public key (hex) of the ledger that produced the bundle.
    pub ledger_public_key: String,
    /// The exported point-in-time snapshot, including the replay log.
    pub snapshot: Snapshot,
    /// BLAKE3 hex digest of the canonical bundle payload.
    pub bundle_hash: String,
    /// Ed25519 signature (hex) over the 32-byte BLAKE3 digest of the payload.
    pub signature: String,
}

/// The subset of a bundle that its hash and signature cover.
#[derive(Serialize)]
struct SijillPayload<'a> {
    format: &'a str,
    issued_at_us: i64,
    ledger_public_key: &'a str,
    snapshot: &'a Snapshot,
}

impl SijillBundle {
    /// Seal a snapshot with the ledger key. Used by
    /// [`crate::Ledger::export_sijill`].
    pub(crate) fn seal(
        key: &LedgerKey,
        snapshot: Snapshot,
        issued_at_us: i64,
    ) -> Result<Self, LedgerError> {
        let mut bundle = Self {
            format: SIJILL_FORMAT.to_string(),
            issued_at_us,
            ledger_public_key: key.public_key_hex().to_string(),
            snapshot,
            bundle_hash: String::new(),
            signature: String::new(),
        };
        let payload = bundle.canonical_payload()?;
        let digest = blake3_digest_of(payload.as_bytes());
        bundle.bundle_hash = hex::encode(digest);
        bundle.signature = key.sign_digest_hex(&digest);
        Ok(bundle)
    }

    /// Canonical JSON of the signed payload (everything except `bundle_hash`
    /// and `signature`).
    pub fn canonical_payload(&self) -> Result<String, LedgerError> {
        let payload = SijillPayload {
            format: &self.format,
            issued_at_us: self.issued_at_us,
            ledger_public_key: &self.ledger_public_key,
            snapshot: &self.snapshot,
        };
        let value = serde_json::to_value(&payload).map_err(|error| {
            LedgerError::Codec(format!("cannot encode the sijill payload: {error}"))
        })?;
        Ok(canonical_json(&value))
    }

    /// Check internal consistency using the public key embedded in the bundle.
    ///
    /// Returns `Ok(())` only when every chain, digest, signature, graph,
    /// snapshot-consistency, and bundle-signature check succeeds. `Ok` is
    /// self-consistency, not a full pass: any key can sign a consistent
    /// bundle. Use [`SijillBundle::check_trust`] for the result a consumer
    /// should display. On failure the error lists the diagnostics.
    pub fn verify_self_consistency(&self) -> Result<(), LedgerError> {
        let mut issues: Vec<String> = Vec::new();

        if self.format != SIJILL_FORMAT {
            issues.push(format!(
                "unexpected format {:?} (expected {SIJILL_FORMAT:?})",
                self.format
            ));
        }
        if !is_hash_hex(&self.ledger_public_key) {
            issues.push(
                "ledger_public_key is not a 64-character lowercase hex Ed25519 key".to_string(),
            );
        }

        let snapshot = &self.snapshot;
        issues.extend(verify_record_sequence(
            &snapshot.records,
            Some(self.ledger_public_key.as_str()),
        ));

        let mut expected_nodes: BTreeMap<String, LedgerNode> = BTreeMap::new();
        let mut expected_edges: BTreeMap<String, LedgerEdge> = BTreeMap::new();
        for record in &snapshot.records {
            match record {
                LedgerRecord::Node { node, .. } => {
                    expected_nodes.insert(node.id.clone(), node.clone());
                }
                LedgerRecord::Edge { edge, .. } => {
                    expected_edges.insert(edge.id.clone(), edge.clone());
                }
            }
        }
        if expected_nodes != snapshot.nodes {
            issues.push(
                "snapshot.nodes does not exactly mirror the node records in the replay log"
                    .to_string(),
            );
        }
        if expected_edges != snapshot.edges {
            issues.push(
                "snapshot.edges does not exactly mirror the edge records in the replay log"
                    .to_string(),
            );
        }

        let expected_head = snapshot
            .records
            .last()
            .map(|record| record.id().to_string())
            .unwrap_or_default();
        if snapshot.head != expected_head {
            issues.push(format!(
                "snapshot head {:?} does not equal the newest record id {:?}",
                snapshot.head, expected_head
            ));
        }
        if let Some(last) = snapshot.records.last() {
            if snapshot.as_of_us < last.created_at_us() {
                issues.push(format!(
                    "snapshot as_of_us {} precedes the newest included record timestamp {}",
                    snapshot.as_of_us,
                    last.created_at_us()
                ));
            }
        }

        match self.canonical_payload() {
            Ok(payload) => {
                let digest = blake3_digest_of(payload.as_bytes());
                let computed_hash = hex::encode(digest);
                if self.bundle_hash != computed_hash {
                    issues.push(
                        "bundle_hash does not match the canonical bundle payload".to_string(),
                    );
                }
                if let Err(reason) =
                    verify_signature(&self.ledger_public_key, &digest, &self.signature)
                {
                    issues.push(format!("bundle signature: {reason}"));
                }
            }
            Err(error) => issues.push(format!(
                "cannot rebuild the canonical bundle payload: {error}"
            )),
        }

        if issues.is_empty() {
            Ok(())
        } else {
            Err(LedgerError::ProofInvalid(issues.join("; ")))
        }
    }

    /// Full-pass check. This method has no pin, so it never returns `Ok`.
    ///
    /// A self-consistent bundle fails because an unpinned proof is not a full
    /// pass. An inconsistent bundle fails with the chain diagnostics from
    /// [`SijillBundle::verify_self_consistency`]. Call
    /// [`SijillBundle::check_trust`] or
    /// [`SijillBundle::verify_with_public_key`] when the ledger key is known.
    pub fn verify(&self) -> Result<(), LedgerError> {
        self.verify_self_consistency()?;
        Err(LedgerError::ProofInvalid(
            "unpinned proof is not a full pass; pin the ledger public key with check_trust or verify_with_public_key"
                .to_string(),
        ))
    }

    /// Verify the bundle and require it to be signed by the pinned public key.
    ///
    /// [`SijillBundle::verify`] refuses an unpinned proof even when the chain
    /// is intact. This method checks self-consistency and then rejects bundles
    /// produced by a different key, which is what an independent verifier
    /// wants when the ledger identity is known out of band.
    pub fn verify_with_public_key(&self, expected_public_key_hex: &str) -> Result<(), LedgerError> {
        self.verify_self_consistency()?;
        let expected = expected_public_key_hex.trim().to_ascii_lowercase();
        if expected != self.ledger_public_key {
            return Err(LedgerError::ProofInvalid(format!(
                "bundle was signed by {} but the pinned public key is {expected}",
                self.ledger_public_key
            )));
        }
        Ok(())
    }

    /// Parse a `.qat-proof` JSON document without verifying it.
    pub fn from_json(json: &str) -> Result<Self, LedgerError> {
        serde_json::from_str(json)
            .map_err(|error| LedgerError::Codec(format!("cannot parse sijill proof JSON: {error}")))
    }

    /// Parse a `.qat-proof` JSON document and check internal consistency.
    ///
    /// `Ok` means the bundle is self-consistent under its embedded key. It is
    /// not a full pass. Use [`SijillBundle::check_trust`] to separate that
    /// result from a pinned identity check.
    pub fn verify_json(json: &str) -> Result<Self, LedgerError> {
        let bundle = Self::from_json(json)?;
        bundle.verify_self_consistency()?;
        Ok(bundle)
    }

    /// Separate self-consistency from a pinned identity check.
    ///
    /// `ok` and `identity_verified` are true only when `pinned_public_key` is
    /// supplied and equals this bundle's ledger key, and
    /// [`Self::verify_self_consistency`] succeeds. A missing pin leaves a
    /// self-consistent bundle at `trust: "unpinned"` with `ok: false`. A pin
    /// that does not match is `trust: "mismatch"`. An inconsistent bundle is
    /// `trust: "invalid"`.
    pub fn check_trust(&self, pinned_public_key: Option<&str>) -> ProofTrustReport {
        let consistency = self.verify_self_consistency();
        let self_consistent = consistency.is_ok();
        let mut issues = match consistency {
            Ok(()) => Vec::new(),
            Err(LedgerError::ProofInvalid(message)) => {
                message.split("; ").map(str::to_string).collect()
            }
            Err(error) => vec![error.to_string()],
        };
        let pinned = pinned_public_key
            .map(str::trim)
            .filter(|key| !key.is_empty())
            .map(str::to_ascii_lowercase);
        let (identity_verified, trust) = match pinned.as_deref() {
            None if self_consistent => (false, "unpinned"),
            None => (false, "invalid"),
            Some(expected) if self_consistent && expected == self.ledger_public_key => {
                (true, "pinned")
            }
            Some(expected) if self_consistent => {
                issues.push(format!(
                    "bundle was signed by {} but the pinned public key is {expected}",
                    self.ledger_public_key
                ));
                (false, "mismatch")
            }
            Some(_) => (false, "invalid"),
        };
        ProofTrustReport {
            ok: identity_verified,
            self_consistent,
            identity_verified,
            trust,
            ledger_public_key: self.ledger_public_key.clone(),
            pinned_public_key: pinned,
            key_pinned: identity_verified,
            issues,
        }
    }

    /// Pretty-printed JSON for writing a `.qat-proof` file.
    ///
    /// Serialization of this type cannot fail in practice; in the unreachable
    /// error case a JSON object describing the failure is returned instead of
    /// panicking.
    pub fn to_json_pretty(&self) -> String {
        match serde_json::to_string_pretty(self) {
            Ok(text) => text,
            Err(error) => serde_json::json!({
                "error": format!("sijill serialization failed: {error}")
            })
            .to_string(),
        }
    }

    /// Human-readable Markdown rendering of the same proof.
    ///
    /// The Markdown starts with the unpinned trust verdict so that a reader
    /// sees immediately whether the bundle is intact and that a missing pin
    /// is not a full pass. The JSON form remains the authoritative artifact.
    pub fn to_markdown(&self) -> String {
        let snapshot = &self.snapshot;
        let verdict = match self.verify_self_consistency() {
            Ok(()) => {
                "UNPINNED - self-consistent under the embedded key; not a full pass".to_string()
            }
            Err(error) => format!("INVALID - {error}"),
        };
        let mut out = String::new();
        let _ = writeln!(out, "# QAT Sijill Proof");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Signed, hash-chained evidence snapshot exported from a QAT ledger."
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "- **Format:** `{}`", md_cell(&self.format));
        let _ = writeln!(
            out,
            "- **Issued (UTC):** {} (`{}` us)",
            utc_text(self.issued_at_us),
            self.issued_at_us
        );
        let _ = writeln!(
            out,
            "- **Ledger public key (Ed25519):** `{}`",
            md_cell(&self.ledger_public_key)
        );
        if snapshot.head.is_empty() {
            let _ = writeln!(out, "- **Head:** `(empty ledger)`");
        } else {
            let _ = writeln!(out, "- **Head:** `{}`", md_cell(&snapshot.head));
        }
        let _ = writeln!(
            out,
            "- **As of (UTC):** {} (`{}` us)",
            utc_text(snapshot.as_of_us),
            snapshot.as_of_us
        );
        let _ = writeln!(
            out,
            "- **Records:** {} ({} node(s), {} edge(s))",
            snapshot.record_count(),
            snapshot.node_count(),
            snapshot.edge_count()
        );
        let _ = writeln!(
            out,
            "- **Bundle hash (BLAKE3):** `{}`",
            md_cell(&self.bundle_hash)
        );
        let _ = writeln!(
            out,
            "- **Bundle signature (Ed25519):** `{}`",
            md_cell(&self.signature)
        );
        let _ = writeln!(out, "- **Self-verification:** {}", md_cell(&verdict));
        let _ = writeln!(out);

        let _ = writeln!(out, "## Hash chain");
        let _ = writeln!(out);
        if snapshot.records.is_empty() {
            let _ = writeln!(out, "The snapshot contains no records.");
        } else {
            let _ = writeln!(
                out,
                "| # | Type | Id (BLAKE3) | Created (UTC) | Evidence | Record | Previous hash |"
            );
            let _ = writeln!(out, "|---:|---|---|---|---|---|---|");
            for record in &snapshot.records {
                let (record_type, evidence, summary) = match record {
                    LedgerRecord::Node { node, .. } => (
                        "node",
                        node.evidence,
                        format!("{}: {}", node.kind, node.label),
                    ),
                    LedgerRecord::Edge { edge, .. } => (
                        "edge",
                        edge.evidence,
                        format!(
                            "{} -[{}]-> {}",
                            short_id(&edge.from),
                            edge.relation,
                            short_id(&edge.to)
                        ),
                    ),
                };
                let _ = writeln!(
                    out,
                    "| {} | {} | `{}` | {} | {} | {} | `{}` |",
                    record.sequence(),
                    record_type,
                    md_cell(record.id()),
                    utc_text(record.created_at_us()),
                    evidence,
                    md_cell(&shorten(&summary, 140)),
                    md_cell(record.prev_hash())
                );
            }
        }
        let _ = writeln!(out);

        let _ = writeln!(out, "## Nodes");
        let _ = writeln!(out);
        if snapshot.nodes.is_empty() {
            let _ = writeln!(out, "No nodes in this snapshot.");
        } else {
            let _ = writeln!(
                out,
                "| Sequence | Id | Kind | Label | Evidence | Parents | Attributes |"
            );
            let _ = writeln!(out, "|---:|---|---|---|---|---|---|");
            for node in snapshot.nodes.values() {
                let parents = if node.parents.is_empty() {
                    "-".to_string()
                } else {
                    node.parents
                        .iter()
                        .map(|parent| format!("`{}`", md_cell(parent)))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let attributes = canonical_json(&serde_json::Value::Object(
                    node.attributes
                        .iter()
                        .map(|(key, value)| (key.clone(), value.clone()))
                        .collect(),
                ));
                let _ = writeln!(
                    out,
                    "| {} | `{}` | {} | {} | {} | {} | `{}` |",
                    node.sequence,
                    md_cell(&node.id),
                    node.kind,
                    md_cell(&shorten(&node.label, 160)),
                    node.evidence,
                    parents,
                    md_cell(&shorten(&attributes, 240))
                );
            }
        }
        let _ = writeln!(out);

        let _ = writeln!(out, "## Edges");
        let _ = writeln!(out);
        if snapshot.edges.is_empty() {
            let _ = writeln!(out, "No edges in this snapshot.");
        } else {
            let _ = writeln!(
                out,
                "| Sequence | Id | From | Relation | To | Evidence | Created (UTC) |"
            );
            let _ = writeln!(out, "|---:|---|---|---|---|---|---|");
            for edge in snapshot.edges.values() {
                let _ = writeln!(
                    out,
                    "| {} | `{}` | `{}` | {} | `{}` | {} | {} |",
                    edge.sequence,
                    md_cell(&edge.id),
                    md_cell(&edge.from),
                    md_cell(&edge.relation),
                    md_cell(&edge.to),
                    edge.evidence,
                    utc_text(edge.created_at_us)
                );
            }
        }
        let _ = writeln!(out);

        let _ = writeln!(out, "## Verification");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Each record's canonical preimage is compact JSON with object keys sorted at every level. \
             The record id is the lowercase hex BLAKE3-256 digest of the preimage bytes, `sha256` is \
             the SHA-256 digest of the same bytes, and `signature` is the Ed25519 signature over the \
             32 raw BLAKE3 digest bytes. The chain links each record to the previous record id; the \
             first record links to the 32-zero-byte genesis hash. Every node parent and edge \
             endpoint must be an earlier node."
        );
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "A verifier recomputes all of the above, then checks the bundle hash and signature over \
             the canonical payload. `SijillBundle::verify` refuses an unpinned proof. Use \
             `SijillBundle::verify_self_consistency` for the chain check, and pin the ledger \
             identity with `SijillBundle::check_trust` or `SijillBundle::verify_with_public_key`."
        );
        out
    }

    /// The head record id recorded in the bundle (empty for an empty snapshot).
    pub fn head(&self) -> &str {
        &self.snapshot.head
    }

    /// Number of records in the bundle's replay log.
    pub fn record_count(&self) -> usize {
        self.snapshot.record_count()
    }
}

/// Parse a `.qat-proof` JSON document and check internal consistency.
///
/// `Ok` is self-consistency under the embedded key, not a full pass.
pub fn verify_sijill_json(json: &str) -> Result<SijillBundle, LedgerError> {
    SijillBundle::verify_json(json)
}

/// Machine-readable proof check. `ok` is true only for a pinned match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProofTrustReport {
    /// True only when the proof is self-consistent and signed by the pinned key.
    pub ok: bool,
    /// True when every chain, digest, signature, and bundle check succeeds.
    pub self_consistent: bool,
    /// True only when a pin was supplied and matches the ledger key.
    pub identity_verified: bool,
    /// `pinned`, `unpinned`, `mismatch`, or `invalid`.
    pub trust: &'static str,
    /// Ledger key embedded in the bundle.
    pub ledger_public_key: String,
    /// Caller-supplied pin, lowercased, when one was given.
    pub pinned_public_key: Option<String>,
    /// True only for a pinned full pass.
    pub key_pinned: bool,
    /// Consistency diagnostics, plus a pin mismatch when the bundle is otherwise consistent.
    pub issues: Vec<String>,
}

fn utc_text(micros: i64) -> String {
    match DateTime::<Utc>::from_timestamp_micros(micros) {
        Some(instant) => instant.to_rfc3339_opts(SecondsFormat::Micros, true),
        None => format!("{micros} us (out of RFC 3339 range)"),
    }
}

fn shorten(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let mut shortened: String = text.chars().take(max_chars).collect();
        shortened.push('…');
        shortened
    }
}

fn short_id(id: &str) -> String {
    if id.len() > 12 {
        format!("{}…", &id[..12])
    } else {
        id.to_string()
    }
}

/// Escape arbitrary text for a Markdown table cell or inline field.
fn md_cell(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '|' => out.push_str("\\|"),
            '\n' | '\r' => out.push(' '),
            '`' => out.push('\''),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EvidenceClass, NodeDraft, NodeKind};

    fn ledger_with_chain() -> crate::Ledger {
        let ledger = crate::Ledger::in_memory().expect("in-memory ledger");
        let root = ledger
            .append_node(
                NodeDraft::new(NodeKind::Host, "root-host", EvidenceClass::Observed)
                    .attribute("ip", "10.0.0.9")
                    .at(1_700_000_000_000_000),
            )
            .expect("append root");
        let service = ledger
            .append_node(
                NodeDraft::new(NodeKind::Service, "ssh", EvidenceClass::Observed)
                    .parent(&root.id)
                    .attribute("port", 22)
                    .at(1_700_000_001_000_000),
            )
            .expect("append service");
        ledger
            .append_edge(
                crate::model::EdgeDraft::new(
                    &service.id,
                    &root.id,
                    "runs_on",
                    EvidenceClass::Inferred,
                )
                .at(1_700_000_002_000_000),
            )
            .expect("append edge");
        ledger
    }

    #[test]
    fn proof_round_trip_verifies_as_json_and_markdown() {
        let ledger = ledger_with_chain();
        let bundle = ledger.export_sijill("").expect("export");
        bundle.verify_self_consistency().expect("valid proof");
        let unpinned = bundle
            .verify()
            .expect_err("unpinned proof is not a full pass");
        assert!(
            unpinned
                .to_string()
                .contains("unpinned proof is not a full pass"),
            "{unpinned}"
        );
        bundle
            .verify_with_public_key(&ledger.public_key_hex())
            .expect("pinned proof");

        let json = bundle.to_json_pretty();
        let parsed: SijillBundle = serde_json::from_str(&json).expect("parse proof JSON");
        assert_eq!(parsed, bundle);
        parsed
            .verify_self_consistency()
            .expect("parsed proof verifies");
        assert_eq!(
            SijillBundle::verify_json(&json)
                .expect("verify_json")
                .snapshot,
            bundle.snapshot
        );

        let markdown = bundle.to_markdown();
        assert!(markdown.contains("# QAT Sijill Proof"));
        assert!(markdown.contains(&bundle.snapshot.head));
        assert!(markdown.contains(&bundle.bundle_hash));
        assert!(markdown.contains(
            "**Self-verification:** UNPINNED - self-consistent under the embedded key; not a full pass"
        ));
        assert!(markdown.contains("root-host"));
        assert!(markdown.contains("runs_on"));
    }

    #[test]
    fn empty_snapshot_proof_is_valid() {
        let ledger = crate::Ledger::in_memory().expect("ledger");
        let bundle = ledger.export_sijill("").expect("export empty");
        bundle
            .verify_self_consistency()
            .expect("empty proof verifies");
        assert_eq!(bundle.snapshot.head, "");
        assert_eq!(bundle.record_count(), 0);
        let markdown = bundle.to_markdown();
        assert!(markdown.contains("The snapshot contains no records."));
        assert!(markdown.contains(
            "**Self-verification:** UNPINNED - self-consistent under the embedded key; not a full pass"
        ));
    }

    #[test]
    fn proof_with_a_different_key_does_not_satisfy_key_pinning() {
        let first = ledger_with_chain();
        let second = ledger_with_chain();
        let bundle = first.export_sijill("").expect("export");
        bundle.verify_self_consistency().expect("self-consistent");
        assert!(bundle.verify().is_err());
        assert!(bundle
            .verify_with_public_key(&second.public_key_hex())
            .is_err());
        assert_ne!(first.public_key_hex(), second.public_key_hex());
    }

    #[test]
    fn tampering_any_signed_field_breaks_proof_verification() {
        let ledger = ledger_with_chain();
        let bundle = ledger.export_sijill("").expect("export");

        // Change a node label without touching the signature.
        let mut tampered = bundle.clone();
        if let LedgerRecord::Node { node, .. } = &mut tampered.snapshot.records[0] {
            node.label = "forged-host".to_string();
        }
        assert!(matches!(
            tampered.verify_self_consistency(),
            Err(LedgerError::ProofInvalid(_))
        ));

        // Reflect the same edit in the maps to defeat the map-mirror check;
        // the record signature still detects it.
        let mut mirrored = tampered.clone();
        if let Some(node) = mirrored.snapshot.nodes.get_mut(&bundled_first_id(&bundle)) {
            node.label = "forged-host".to_string();
        }
        assert!(matches!(
            mirrored.verify_self_consistency(),
            Err(LedgerError::ProofInvalid(_))
        ));

        // Change the bundle signature.
        let mut bad_signature = bundle.clone();
        bad_signature.signature = "00".repeat(64);
        assert!(matches!(
            bad_signature.verify_self_consistency(),
            Err(LedgerError::ProofInvalid(_))
        ));

        // Change issued_at_us (covered by the bundle signature).
        let mut bad_issue_time = bundle.clone();
        bad_issue_time.issued_at_us += 1;
        assert!(matches!(
            bad_issue_time.verify_self_consistency(),
            Err(LedgerError::ProofInvalid(_))
        ));

        // Change the ledger public key and re-target record signatures to it.
        let mut swapped_key = bundle.clone();
        swapped_key.ledger_public_key = "11".repeat(32);
        assert!(matches!(
            swapped_key.verify_self_consistency(),
            Err(LedgerError::ProofInvalid(_))
        ));

        // Change the hash chain link of a record.
        let mut bad_chain = bundle.clone();
        if let LedgerRecord::Node { prev_hash, .. } = &mut bad_chain.snapshot.records[1] {
            *prev_hash = "22".repeat(32);
        }
        assert!(matches!(
            bad_chain.verify_self_consistency(),
            Err(LedgerError::ProofInvalid(_))
        ));
    }

    fn bundled_first_id(bundle: &SijillBundle) -> String {
        bundle.snapshot.records[0].id().to_string()
    }

    #[test]
    fn dropped_or_duplicated_records_are_rejected() {
        let ledger = ledger_with_chain();
        let bundle = ledger.export_sijill("").expect("export");

        let mut dropped = bundle.clone();
        dropped.snapshot.records.pop();
        assert!(matches!(
            dropped.verify_self_consistency(),
            Err(LedgerError::ProofInvalid(_))
        ));

        let mut duplicated = bundle.clone();
        let copy = duplicated.snapshot.records[0].clone();
        duplicated.snapshot.records.push(copy);
        assert!(matches!(
            duplicated.verify_self_consistency(),
            Err(LedgerError::ProofInvalid(_))
        ));

        let mut reordered = bundle.clone();
        reordered.snapshot.records.swap(0, 1);
        assert!(matches!(
            reordered.verify_self_consistency(),
            Err(LedgerError::ProofInvalid(_))
        ));
    }

    #[test]
    fn correctly_re_signed_but_structurally_broken_bundles_are_rejected() {
        let ledger = ledger_with_chain();
        let bundle = ledger.export_sijill("").expect("export");
        let key = ledger.test_key();

        // A forged parent that is syntactically a hash but does not exist.
        let mut bad_parent = bundle.clone();
        if let LedgerRecord::Node { node, .. } = &mut bad_parent.snapshot.records[1] {
            node.parents = vec!["ab".repeat(32)];
        }
        if let Some(node) = bad_parent
            .snapshot
            .nodes
            .get_mut(bundle.snapshot.records[1].id())
        {
            node.parents = vec!["ab".repeat(32)];
        }
        let resealed = SijillBundle::seal(key, bad_parent.snapshot.clone(), 1).expect("resign");
        resealed
            .verify_self_consistency()
            .expect_err("structural parent violation must not verify");

        // Head that does not match the newest record.
        let mut bad_head = bundle.clone();
        bad_head.snapshot.head = "cd".repeat(32);
        let resealed = SijillBundle::seal(key, bad_head.snapshot.clone(), 1).expect("resign");
        resealed
            .verify_self_consistency()
            .expect_err("wrong head must not verify");

        // Snapshot timestamp preceding the newest record.
        let mut early = bundle.clone();
        early.snapshot.as_of_us = 1;
        let resealed = SijillBundle::seal(key, early.snapshot.clone(), 1).expect("resign");
        resealed
            .verify_self_consistency()
            .expect_err("as_of_us before head must not verify");

        // nodes map that no longer mirrors the replay log.
        let mut mirror_break = bundle.clone();
        mirror_break
            .snapshot
            .nodes
            .remove(bundle.snapshot.records[0].id());
        let resealed = SijillBundle::seal(key, mirror_break.snapshot.clone(), 1).expect("resign");
        resealed
            .verify_self_consistency()
            .expect_err("map mismatch must not verify");

        // Sanity: re-sealing the untouched snapshot still verifies.
        let intact = SijillBundle::seal(key, bundle.snapshot.clone(), 1).expect("resign");
        intact
            .verify_self_consistency()
            .expect("intact re-seal verifies");
    }

    #[test]
    fn wrong_format_marker_is_rejected() {
        let ledger = ledger_with_chain();
        let mut bundle = ledger.export_sijill("").expect("export");
        bundle.format = "qat-sijill/0".to_string();
        assert!(bundle.verify_self_consistency().is_err());
    }
}
