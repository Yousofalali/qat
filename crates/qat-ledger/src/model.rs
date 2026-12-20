//! Data model for ledger records, drafts, snapshots, and integrity reports.
//!
//! Every public type in this module is `serde`-serializable so that snapshots
//! and Sijill proofs can be exchanged as JSON without loss.

use std::collections::BTreeMap;
use std::fmt;

use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Format identifier written into the ledger metadata table.
pub const LEDGER_FORMAT: &str = "qat-ledger/1";
/// Format identifier written into every Sijill proof bundle.
pub const SIJILL_FORMAT: &str = "qat-sijill/1";
/// SQLite schema version understood by this crate.
pub const SCHEMA_VERSION: u32 = 1;
/// The `prev_hash` of the first record in a chain: 32 zero bytes in hex.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Whether a statement is a raw observation or an inference layered on top of
/// observations. Serialized in lowercase (`"observed"` / `"inferred"`).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceClass {
    /// Directly observed fact (sensor, scan output, reproducible command).
    Observed,
    /// Inference or correlation derived from observed facts.
    Inferred,
}

impl EvidenceClass {
    /// Both evidence classes in declaration order.
    pub const ALL: [EvidenceClass; 2] = [EvidenceClass::Observed, EvidenceClass::Inferred];

    /// Stable lowercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            EvidenceClass::Observed => "observed",
            EvidenceClass::Inferred => "inferred",
        }
    }

    /// Parse the lowercase wire name.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "observed" => Some(EvidenceClass::Observed),
            "inferred" => Some(EvidenceClass::Inferred),
            _ => None,
        }
    }
}

impl fmt::Display for EvidenceClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The eleven node kinds of the QAT evidence graph. Serialized in `snake_case`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    /// A physical or virtual host.
    Host,
    /// A network service listening on a host.
    Service,
    /// An executable binary artifact.
    Binary,
    /// A symbol (function, import, export) inside a binary.
    Symbol,
    /// A vulnerability or weakness.
    Vulnerability,
    /// A composed exploitation chain.
    ExploitChain,
    /// A synthesized or verified patch.
    Patch,
    /// A deception asset or honeypot node.
    DecoyNode,
    /// A syscall observation or enforcement event.
    SyscallEvent,
    /// An artifact produced by a skill or tool.
    SkillArtifact,
    /// A signed operator consent or denial decision (approve, limit or deny).
    OperatorDecision,
}

impl NodeKind {
    /// All node kinds in declaration order.
    pub const ALL: [NodeKind; 11] = [
        NodeKind::Host,
        NodeKind::Service,
        NodeKind::Binary,
        NodeKind::Symbol,
        NodeKind::Vulnerability,
        NodeKind::ExploitChain,
        NodeKind::Patch,
        NodeKind::DecoyNode,
        NodeKind::SyscallEvent,
        NodeKind::SkillArtifact,
        NodeKind::OperatorDecision,
    ];

    /// Stable `snake_case` wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            NodeKind::Host => "host",
            NodeKind::Service => "service",
            NodeKind::Binary => "binary",
            NodeKind::Symbol => "symbol",
            NodeKind::Vulnerability => "vulnerability",
            NodeKind::ExploitChain => "exploit_chain",
            NodeKind::Patch => "patch",
            NodeKind::DecoyNode => "decoy_node",
            NodeKind::SyscallEvent => "syscall_event",
            NodeKind::SkillArtifact => "skill_artifact",
            NodeKind::OperatorDecision => "operator_decision",
        }
    }

    /// Parse a `snake_case` wire name.
    pub fn from_name(name: &str) -> Option<Self> {
        NodeKind::ALL
            .iter()
            .copied()
            .find(|kind| kind.as_str() == name)
    }
}

impl fmt::Display for NodeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A request to append a node to the ledger.
///
/// `parents` contains references to earlier nodes: either a full 64-character
/// lowercase BLAKE3 id or a unique prefix of one. References are resolved and
/// stored as full ids; duplicates are collapsed while preserving first-seen
/// order. `created_at_us` is a Unix timestamp in microseconds; `None` means
/// "now, but never earlier than the current head" (so the chain stays
/// monotonic even if the wall clock steps backwards).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeDraft {
    /// Kind of node being asserted.
    pub kind: NodeKind,
    /// Short human-readable label.
    pub label: String,
    /// Structured attributes; serialized canonically for hashing.
    pub attributes: BTreeMap<String, Value>,
    /// Evidence class of this assertion.
    pub evidence: EvidenceClass,
    /// Parent node references (full ids or unique prefixes).
    pub parents: Vec<String>,
    /// Explicit creation timestamp in Unix microseconds.
    pub created_at_us: Option<i64>,
}

impl NodeDraft {
    /// Create a draft with the mandatory fields and no attributes or parents.
    pub fn new(kind: NodeKind, label: impl Into<String>, evidence: EvidenceClass) -> Self {
        Self {
            kind,
            label: label.into(),
            attributes: BTreeMap::new(),
            evidence,
            parents: Vec::new(),
            created_at_us: None,
        }
    }

    /// Add or replace one attribute.
    pub fn attribute(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }

    /// Add a parent reference.
    pub fn parent(mut self, parent: impl Into<String>) -> Self {
        self.parents.push(parent.into());
        self
    }

    /// Pin an explicit creation timestamp in Unix microseconds.
    pub fn at(mut self, created_at_us: i64) -> Self {
        self.created_at_us = Some(created_at_us);
        self
    }
}

/// A request to append a directed, labelled edge to the ledger.
///
/// `from` and `to` reference existing nodes (full id or unique prefix) and are
/// stored as full node ids.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EdgeDraft {
    /// Source node reference.
    pub from: String,
    /// Target node reference.
    pub to: String,
    /// Relation name, for example ``runs_on`` or `exploits`.
    pub relation: String,
    /// Evidence class of this assertion.
    pub evidence: EvidenceClass,
    /// Explicit creation timestamp in Unix microseconds.
    pub created_at_us: Option<i64>,
}

impl EdgeDraft {
    /// Create an edge draft with the mandatory fields.
    pub fn new(
        from: impl Into<String>,
        to: impl Into<String>,
        relation: impl Into<String>,
        evidence: EvidenceClass,
    ) -> Self {
        Self {
            from: from.into(),
            to: to.into(),
            relation: relation.into(),
            evidence,
            created_at_us: None,
        }
    }

    /// Pin an explicit creation timestamp in Unix microseconds.
    pub fn at(mut self, created_at_us: i64) -> Self {
        self.created_at_us = Some(created_at_us);
        self
    }
}

/// A signed, hash-chained ledger node as persisted and replayed from the log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LedgerNode {
    /// Content id: BLAKE3 hex of the canonical preimage (equal to `blake3`).
    pub id: String,
    /// Kind of node.
    pub kind: NodeKind,
    /// Human-readable label.
    pub label: String,
    /// Structured attributes.
    pub attributes: BTreeMap<String, Value>,
    /// Evidence class.
    pub evidence: EvidenceClass,
    /// Full ids of parent nodes (all earlier in the chain).
    pub parents: Vec<String>,
    /// One-based position in the global ledger chain.
    pub sequence: u64,
    /// Creation timestamp in Unix microseconds (non-decreasing along the chain).
    pub created_at_us: i64,
    /// BLAKE3 hex of the canonical preimage (equal to `id`).
    pub blake3: String,
    /// SHA-256 hex of the canonical preimage.
    pub sha256: String,
    /// Ed25519 signature (hex) over the 32-byte BLAKE3 digest.
    pub signature: String,
    /// Signing public key (32-byte Ed25519 key, hex).
    pub public_key: String,
}

/// A signed, hash-chained ledger edge as persisted and replayed from the log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LedgerEdge {
    /// Content id: BLAKE3 hex of the canonical preimage (equal to `blake3`).
    pub id: String,
    /// Source node id.
    pub from: String,
    /// Target node id.
    pub to: String,
    /// Relation name.
    pub relation: String,
    /// Evidence class.
    pub evidence: EvidenceClass,
    /// One-based position in the global ledger chain.
    pub sequence: u64,
    /// Creation timestamp in Unix microseconds (non-decreasing along the chain).
    pub created_at_us: i64,
    /// BLAKE3 hex of the canonical preimage (equal to `id`).
    pub blake3: String,
    /// SHA-256 hex of the canonical preimage.
    pub sha256: String,
    /// Ed25519 signature (hex) over the 32-byte BLAKE3 digest.
    pub signature: String,
    /// Signing public key (32-byte Ed25519 key, hex).
    pub public_key: String,
}

/// Discriminator for the two kinds of record in the hash chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecordType {
    /// A node record.
    Node,
    /// An edge record.
    Edge,
}

impl RecordType {
    /// Lowercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            RecordType::Node => "node",
            RecordType::Edge => "edge",
        }
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One position in the hash chain, including the `prev_hash` link that the
/// public node/edge structs do not carry.
///
/// JSON form: `{"record_type": "node", "prev_hash": "...", "node": {...}}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "record_type", rename_all = "snake_case")]
pub enum LedgerRecord {
    /// A node record and the id of the record before it.
    Node {
        /// Id of the previous record (the genesis constant for sequence 1).
        prev_hash: String,
        /// The signed node payload.
        node: LedgerNode,
    },
    /// An edge record and the id of the record before it.
    Edge {
        /// Id of the previous record (the genesis constant for sequence 1).
        prev_hash: String,
        /// The signed edge payload.
        edge: LedgerEdge,
    },
}

impl LedgerRecord {
    /// Content id of this record.
    pub fn id(&self) -> &str {
        match self {
            LedgerRecord::Node { node, .. } => &node.id,
            LedgerRecord::Edge { edge, .. } => &edge.id,
        }
    }

    /// One-based chain position.
    pub fn sequence(&self) -> u64 {
        match self {
            LedgerRecord::Node { node, .. } => node.sequence,
            LedgerRecord::Edge { edge, .. } => edge.sequence,
        }
    }

    /// Id of the previous record (`GENESIS_HASH` for the first record).
    pub fn prev_hash(&self) -> &str {
        match self {
            LedgerRecord::Node { prev_hash, .. } => prev_hash,
            LedgerRecord::Edge { prev_hash, .. } => prev_hash,
        }
    }

    /// Creation timestamp in Unix microseconds.
    pub fn created_at_us(&self) -> i64 {
        match self {
            LedgerRecord::Node { node, .. } => node.created_at_us,
            LedgerRecord::Edge { edge, .. } => edge.created_at_us,
        }
    }

    /// BLAKE3 hex digest stored on the record.
    pub fn blake3(&self) -> &str {
        match self {
            LedgerRecord::Node { node, .. } => &node.blake3,
            LedgerRecord::Edge { edge, .. } => &edge.blake3,
        }
    }

    /// SHA-256 hex digest stored on the record.
    pub fn sha256(&self) -> &str {
        match self {
            LedgerRecord::Node { node, .. } => &node.sha256,
            LedgerRecord::Edge { edge, .. } => &edge.sha256,
        }
    }

    /// Ed25519 signature hex stored on the record.
    pub fn signature(&self) -> &str {
        match self {
            LedgerRecord::Node { node, .. } => &node.signature,
            LedgerRecord::Edge { edge, .. } => &edge.signature,
        }
    }

    /// Signing public key hex stored on the record.
    pub fn public_key(&self) -> &str {
        match self {
            LedgerRecord::Node { node, .. } => &node.public_key,
            LedgerRecord::Edge { edge, .. } => &edge.public_key,
        }
    }

    /// Whether this is a node or an edge record.
    pub fn record_type(&self) -> RecordType {
        match self {
            LedgerRecord::Node { .. } => RecordType::Node,
            LedgerRecord::Edge { .. } => RecordType::Edge,
        }
    }

    /// The node payload, if this is a node record.
    pub fn node(&self) -> Option<&LedgerNode> {
        match self {
            LedgerRecord::Node { node, .. } => Some(node),
            LedgerRecord::Edge { .. } => None,
        }
    }

    /// The edge payload, if this is an edge record.
    pub fn edge(&self) -> Option<&LedgerEdge> {
        match self {
            LedgerRecord::Node { .. } => None,
            LedgerRecord::Edge { edge, .. } => Some(edge),
        }
    }
}

/// A deterministic, point-in-time view of the ledger.
///
/// `records` is the complete ordered replay log (node and edge records up to
/// the cutoff, each with its `prev_hash`); `nodes` and `edges` are the same
/// records indexed by id. `head` is the id of the last included record or the
/// empty string for an empty snapshot.
///
/// `as_of_us` is the instant the snapshot describes: for a hash/head checkout
/// it is the head record's timestamp; for a timestamp checkout it is the
/// requested instant (which may fall between records or precede the first
/// record); an empty snapshot of an empty ledger uses `0`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Snapshot {
    /// Instant the snapshot describes, in Unix microseconds.
    pub as_of_us: i64,
    /// Id of the last included record, or empty when the snapshot is empty.
    pub head: String,
    /// Ordered replay log of every included record.
    pub records: Vec<LedgerRecord>,
    /// Included nodes indexed by content id.
    pub nodes: BTreeMap<String, LedgerNode>,
    /// Included edges indexed by content id.
    pub edges: BTreeMap<String, LedgerEdge>,
}

impl Snapshot {
    /// Number of records in the replay log.
    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    /// Number of nodes in the snapshot.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Number of edges in the snapshot.
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Whether the snapshot contains no records.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Look up a node by full id.
    pub fn node(&self, id: &str) -> Option<&LedgerNode> {
        self.nodes.get(id)
    }

    /// Look up an edge by full id.
    pub fn edge(&self, id: &str) -> Option<&LedgerEdge> {
        self.edges.get(id)
    }

    /// The newest record in the snapshot, if any.
    pub fn latest(&self) -> Option<&LedgerRecord> {
        self.records.last()
    }
}

/// Result of a full integrity verification run.
///
/// `valid` is `true` only when `issues` is empty. `records` is the number of
/// stored rows that were examined and `head` is the id of the last stored
/// record (empty for an empty ledger). Issues are human-readable diagnostics;
/// every failed check appends at least one entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityReport {
    /// True when every chain, digest, signature, parent, endpoint and metadata
    /// check succeeded.
    pub valid: bool,
    /// Number of stored records examined.
    pub records: usize,
    /// Id of the last stored record, or empty.
    pub head: String,
    /// Diagnostics for every failed check.
    pub issues: Vec<String>,
}

impl IntegrityReport {
    /// Build a report from the accumulated issue list.
    pub(crate) fn from_issues(records: usize, head: String, issues: Vec<String>) -> Self {
        Self {
            valid: issues.is_empty(),
            records,
            head,
            issues,
        }
    }

    /// Convenience alias for `self.valid`.
    pub fn is_valid(&self) -> bool {
        self.valid
    }
}

impl fmt::Display for IntegrityReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.valid {
            write!(
                f,
                "valid ledger: {} record(s), head {}",
                self.records, self.head
            )
        } else {
            write!(
                f,
                "invalid ledger: {} record(s), {} issue(s): {}",
                self.records,
                self.issues.len(),
                self.issues.join("; ")
            )
        }
    }
}
