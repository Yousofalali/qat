//! Wire model for Sijill proof bundles (`qat-sijill/1`).
//!
//! These types mirror the serde shape of the corresponding `qat-ledger` types
//! field for field (names, declaration order and enum variant order), so that
//! JSON acceptance and rejection — including serde's parse diagnostics — match
//! the real verifier. The verifier deliberately does not depend on
//! `qat-ledger` or SQLite at runtime.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Format identifier of a Sijill proof bundle.
pub const SIJILL_FORMAT: &str = "qat-sijill/1";
/// `prev_hash` of the first record: 32 zero bytes in lowercase hex.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Record format version covered by every canonical preimage.
pub const BODY_VERSION: u32 = 1;

/// Whether a statement is a raw observation or an inference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceClass {
    /// Directly observed fact.
    Observed,
    /// Inference or correlation derived from observed facts.
    Inferred,
}

impl EvidenceClass {
    /// Stable lowercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            EvidenceClass::Observed => "observed",
            EvidenceClass::Inferred => "inferred",
        }
    }
}

/// The eleven node kinds, serialized in `snake_case`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    /// A physical or virtual host.
    Host,
    /// A network service.
    Service,
    /// An executable binary artifact.
    Binary,
    /// A symbol inside a binary.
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
    /// A signed operator consent or denial decision.
    OperatorDecision,
}

impl NodeKind {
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
}

/// A signed ledger node as it appears inside a snapshot record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LedgerNode {
    /// Content id: BLAKE3 hex of the canonical preimage (equal to `blake3`).
    pub id: String,
    /// Kind of node.
    pub kind: NodeKind,
    /// Human-readable label.
    pub label: String,
    /// Structured attributes, hashed as canonical JSON.
    pub attributes: BTreeMap<String, Value>,
    /// Evidence class.
    pub evidence: EvidenceClass,
    /// Full ids of earlier nodes (the parent DAG).
    pub parents: Vec<String>,
    /// One-based position in the global chain.
    pub sequence: u64,
    /// Creation timestamp in Unix microseconds.
    pub created_at_us: i64,
    /// BLAKE3 hex of the canonical preimage (equal to `id`).
    pub blake3: String,
    /// SHA-256 hex of the canonical preimage.
    pub sha256: String,
    /// Ed25519 signature (hex) over the 32-byte BLAKE3 preimage digest.
    pub signature: String,
    /// Signing public key (32-byte Ed25519 key, hex).
    pub public_key: String,
}

/// A signed ledger edge as it appears inside a snapshot record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LedgerEdge {
    /// Content id: BLAKE3 hex of the canonical preimage (equal to `blake3`).
    pub id: String,
    /// Source node id (closed under earlier nodes).
    pub from: String,
    /// Target node id (closed under earlier nodes).
    pub to: String,
    /// Relation name.
    pub relation: String,
    /// Evidence class.
    pub evidence: EvidenceClass,
    /// One-based position in the global chain.
    pub sequence: u64,
    /// Creation timestamp in Unix microseconds.
    pub created_at_us: i64,
    /// BLAKE3 hex of the canonical preimage (equal to `id`).
    pub blake3: String,
    /// SHA-256 hex of the canonical preimage.
    pub sha256: String,
    /// Ed25519 signature (hex) over the 32-byte BLAKE3 preimage digest.
    pub signature: String,
    /// Signing public key (32-byte Ed25519 key, hex).
    pub public_key: String,
}

/// One position in the hash chain: `{record_type, prev_hash, node|edge}`.
///
/// The shape (internally tagged enum with the same variant order) is copied
/// from `qat-ledger::LedgerRecord` so that serde accepts and rejects exactly
/// the same JSON documents.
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

    /// `"node"` or `"edge"`.
    pub fn record_type(&self) -> &'static str {
        match self {
            LedgerRecord::Node { .. } => "node",
            LedgerRecord::Edge { .. } => "edge",
        }
    }
}

/// A point-in-time snapshot: the replay log plus id-indexed mirrors.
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

    /// Number of node records in the replay log.
    pub fn node_record_count(&self) -> usize {
        self.records
            .iter()
            .filter(|record| matches!(record, LedgerRecord::Node { .. }))
            .count()
    }

    /// Number of edge records in the replay log.
    pub fn edge_record_count(&self) -> usize {
        self.records
            .iter()
            .filter(|record| matches!(record, LedgerRecord::Edge { .. }))
            .count()
    }
}

/// The complete signed `.qat-proof` bundle (`qat-sijill/1`).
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
