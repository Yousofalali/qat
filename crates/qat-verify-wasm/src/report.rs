//! Serialisable verification report (`qat-verify-report/1`).
//!
//! The report is what the wasm CLI prints and what `docs/verify.html` renders:
//! a top-level verdict, bundle-level check list, an exact copy of the
//! `qat-ledger` diagnostics, and one status row per record with the
//! individual hash / signature / chain / DAG checks and tamper flags.

use serde::Serialize;
use serde_json::Value;

/// Schema tag for the JSON report.
pub const REPORT_SCHEMA: &str = "qat-verify-report/1";
/// Verifier identity written into every report.
pub const VERIFIER: &str = concat!("qat-verify-wasm ", env!("CARGO_PKG_VERSION"));

/// Top-level verdict: every check passed and the caller pinned the ledger key.
pub const VERDICT_VALID: &str = "valid";
/// Top-level verdict: the bundle is self-consistent, and no pin was supplied.
pub const VERDICT_UNPINNED: &str = "unpinned";
/// Top-level verdict: the bundle parsed but at least one verification check failed.
pub const VERDICT_INVALID: &str = "invalid";
/// Top-level verdict: the input was not a parsable `.qat-proof` document.
pub const VERDICT_ERROR: &str = "error";

/// One bundle-level or snapshot-level check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    /// Stable machine id, e.g. `bundle_hash`.
    pub id: &'static str,
    /// `envelope` (format/key/bundle hash/signature) or `snapshot` (mirrors/head/as_of).
    pub group: &'static str,
    /// Short human label for the UI.
    pub label: &'static str,
    /// Whether this check passed.
    pub ok: bool,
    /// The failure diagnostic (identical to the `qat-ledger` issue) or a pass summary.
    pub detail: String,
}

/// Point-in-time snapshot summary shown above the per-record table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotSummary {
    /// Instant the snapshot describes, Unix microseconds.
    pub as_of_us: i64,
    /// Declared head record id (`""` for an empty snapshot).
    pub head: String,
    /// Number of records in the replay log.
    pub record_count: usize,
    /// Number of node records in the replay log.
    pub node_count: usize,
    /// Number of edge records in the replay log.
    pub edge_count: usize,
    /// Number of entries in the `snapshot.nodes` map.
    pub map_node_count: usize,
    /// Number of entries in the `snapshot.edges` map.
    pub map_edge_count: usize,
}

/// The individual per-record checks, in the order the ledger verifier performs them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordChecks {
    /// `sequence` is the record's one-based position in the replay log.
    pub sequence: bool,
    /// `id` is 64 lowercase hex characters.
    pub id_format: bool,
    /// `id` has not appeared on an earlier record.
    pub id_unique: bool,
    /// `blake3` equals `id`.
    pub blake3_equals_id: bool,
    /// `prev_hash` equals the previous record's id (genesis for the first).
    pub prev_hash: bool,
    /// Record `public_key` equals the bundle's embedded `ledger_public_key`.
    pub public_key_matches_bundle: bool,
    /// `created_at_us` does not go backwards along the replay log.
    pub timestamp_monotonic: bool,
    /// Recomputed BLAKE3 digest of the canonical preimage equals the `blake3` field.
    pub content_blake3: bool,
    /// Recomputed SHA-256 digest of the canonical preimage equals the `sha256` field.
    pub content_sha256: bool,
    /// Ed25519 `verify_strict` over the 32-byte BLAKE3 preimage digest passes.
    pub signature: bool,
    /// Node parents / edge endpoints are full ids of earlier nodes; no duplicate parent.
    pub dag: bool,
}

impl RecordChecks {
    /// Start with every per-record check marked as passing.
    pub fn all_pass() -> Self {
        Self {
            sequence: true,
            id_format: true,
            id_unique: true,
            blake3_equals_id: true,
            prev_hash: true,
            public_key_matches_bundle: true,
            timestamp_monotonic: true,
            content_blake3: true,
            content_sha256: true,
            signature: true,
            dag: true,
        }
    }

    /// Whether every per-record check passed.
    pub fn all_ok(&self) -> bool {
        self.sequence
            && self.id_format
            && self.id_unique
            && self.blake3_equals_id
            && self.prev_hash
            && self.public_key_matches_bundle
            && self.timestamp_monotonic
            && self.content_blake3
            && self.content_sha256
            && self.signature
            && self.dag
    }
}

/// One row of the per-record forensic table.
#[derive(Debug, Clone, Serialize)]
pub struct RecordReport {
    /// One-based position in the replay log.
    pub position: usize,
    /// The record's own `sequence` field.
    pub seq: u64,
    /// `"node"` or `"edge"`.
    pub record_type: &'static str,
    /// For nodes: the node kind (`host`, `vulnerability`, ...). `None` for edges.
    pub node_kind: Option<&'static str>,
    /// Content id (from the record, as presented — compare `computed_blake3`).
    pub id: String,
    /// Human summary: node label, or `from -[relation]-> to` with short ids.
    pub summary: String,
    /// `"ok"` or `"flagged"`.
    pub status: &'static str,
    /// Evidence class (`observed` / `inferred`).
    pub evidence: &'static str,
    /// Creation timestamp in Unix microseconds.
    pub created_at_us: i64,
    /// Declared link to the previous record id.
    pub prev_hash: String,
    /// Declared SHA-256 content digest.
    pub sha256: String,
    /// Declared Ed25519 signature (hex).
    pub signature: String,
    /// Declared public key (hex).
    pub public_key: String,
    /// Node parents (empty for edges).
    pub parents: Vec<String>,
    /// Edge source node id, for edges.
    pub from: Option<String>,
    /// Edge target node id, for edges.
    pub to: Option<String>,
    /// Edge relation, for edges.
    pub relation: Option<String>,
    /// Node attributes, for nodes.
    pub attributes: Option<Value>,
    /// Per-record check booleans.
    pub checks: RecordChecks,
    /// Machine-readable tamper flags for the failed checks.
    pub flags: Vec<&'static str>,
    /// Recomputed BLAKE3 hex of the canonical preimage.
    pub computed_blake3: String,
    /// Recomputed SHA-256 hex of the canonical preimage.
    pub computed_sha256: String,
    /// Exact `qat-ledger` diagnostics attributed to this record, in order.
    pub issues: Vec<String>,
}

/// The full verification report (`qat-verify-report/1`).
#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    /// Schema tag ([`REPORT_SCHEMA`]).
    pub schema: &'static str,
    /// Verifier identity ([`VERIFIER`]).
    pub verifier: &'static str,
    /// `true` only when the proof is self-consistent and signed by the pinned key.
    pub ok: bool,
    /// True when every chain, digest, signature, and bundle check succeeds.
    pub self_consistent: bool,
    /// True only when a pin was supplied and matches the ledger key.
    pub identity_verified: bool,
    /// `pinned`, `unpinned`, `mismatch`, or `invalid`.
    pub trust: &'static str,
    /// Caller-supplied pin, lowercased, when one was given.
    pub pinned_public_key: Option<String>,
    /// True only for a pinned full pass.
    pub key_pinned: bool,
    /// `valid`, `unpinned`, `invalid` or `error`.
    pub verdict: &'static str,
    /// `None` when valid; otherwise the exact verifier error text
    /// (`sijill proof verification failed: ...` or `record codec error: ...`).
    pub error: Option<String>,
    /// Bundle format marker (when the bundle parsed).
    pub format: Option<String>,
    /// Export time in Unix microseconds (when the bundle parsed).
    pub issued_at_us: Option<i64>,
    /// Embedded ledger Ed25519 public key (when the bundle parsed).
    pub ledger_public_key: Option<String>,
    /// Declared bundle hash (when the bundle parsed).
    pub bundle_hash: Option<String>,
    /// Recomputed BLAKE3 of the canonical bundle payload.
    pub computed_bundle_hash: Option<String>,
    /// Snapshot summary (when the bundle parsed).
    pub snapshot: Option<SnapshotSummary>,
    /// Bundle- and snapshot-level checks, in display order.
    pub checks: Vec<Check>,
    /// One report per record in replay-log order.
    pub records: Vec<RecordReport>,
    /// One-based positions of records with at least one diagnostic.
    pub flagged_records: Vec<usize>,
    /// Exact verifier diagnostics, in the same order as `qat-ledger`.
    pub issues: Vec<String>,
}

impl VerifyReport {
    /// Build the report for input that could not be parsed as a Sijill bundle.
    pub fn for_error(message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            schema: REPORT_SCHEMA,
            verifier: VERIFIER,
            ok: false,
            self_consistent: false,
            identity_verified: false,
            trust: "invalid",
            pinned_public_key: None,
            key_pinned: false,
            verdict: VERDICT_ERROR,
            error: Some(message.clone()),
            format: None,
            issued_at_us: None,
            ledger_public_key: None,
            bundle_hash: None,
            computed_bundle_hash: None,
            snapshot: None,
            checks: Vec::new(),
            records: Vec::new(),
            flagged_records: Vec::new(),
            issues: vec![message],
        }
    }
}
