//! # qat-flow — dynamic taint lattice and causal blame replay
//!
//! `qat-flow` replays a Sijill `.qat-proof` structurally and assigns every node
//! a confidentiality × integrity taint label. Local labels come from explicit
//! attributes, label-bearing fields and documented heuristics; a node's
//! effective label is its local label joined with those of every ancestor in
//! the node `parent_ids` DAG. An egress sink is blocked when the joined label
//! is `SECRET/UNTRUSTED_EXTERNAL` (the confused-deputy condition).
//!
//! For each flagged egress sink the crate also computes deterministic upstream
//! causal blame: the exact number of directed paths from each ancestor to the
//! sink, normalised into a share of all upstream path counts.
//!
//! # Scope and honesty
//!
//! This is a **rule-based heuristic over proof fields**, not a semantic
//! information-flow analysis and not an oracle. Taint depends on the labels a
//! proof author supplied and on the heuristics in [`labels`]. It makes **no
//! soundness claim** about what an execution really read, wrote or sent. It
//! also does not verify signatures, hashes or the ledger chain: use
//! `qat proof verify` or `qat-verify-wasm` first when authenticity matters.
//! See `docs/TAINT_LATTICE.md`.
//!
//! ```
//! use qat_flow::{analyze, Proof, Taint};
//!
//! let proof = Proof::from_json_str(r#"{
//!   "format": "qat-sijill/1",
//!   "snapshot": {"records": [
//!     {"record_type": "node", "node": {"id": "secret", "kind": "syscall_event",
//!       "label": "read secret", "evidence": "observed",
//!       "attributes": {"confidentiality": "SECRET"}, "parents": []}},
//!     {"record_type": "node", "node": {"id": "sink", "kind": "syscall_event",
//!       "label": "post report", "evidence": "observed",
//!       "attributes": {"tool": "http.post"}, "parents": ["secret"]}}
//!   ]}
//! }"#).unwrap();
//! let report = analyze(&proof).unwrap();
//! assert!(!report.ok);
//! assert_eq!(report.violations.len(), 1);
//! assert_eq!(report.nodes[1].effective_taint, Taint::top());
//! ```
//!
//! The binary is `qat-flow`:
//!
//! ```text
//! qat-flow blame --proof FILE [--json]
//! qat-flow check --proof FILE [--json]
//! ```
//!
//! Exit status: `0` clean, `1` at least one blocked egress sink, `2` usage,
//! I/O, JSON or structural error. Both subcommands use the same analysis; both
//! return `1` on a violation.

#![forbid(unsafe_code)]

pub mod analysis;
pub mod labels;
pub mod lattice;
pub mod proof;
pub mod session;

pub use analysis::{
    analyze, AnalysisReport, BlameEntry, BlameReport, NodeAnalysis, ProofSummary, Violation,
    BLAME_METHOD, ENGINE, REPORT_SCHEMA,
};
pub use labels::{classify_node, is_egress_sink, NodeLabel, EGRESS_TOOLS};
pub use lattice::{
    Confidentiality, Integrity, Taint, TaintDecision, ALLOWED_EGRESS_RULE, CONFUSED_DEPUTY_RULE,
    NON_EGRESS_RULE,
};
pub use proof::{FlowError, Node, Proof};
pub use session::{
    collect_strings, fingerprint, Declassifications, FlowDecision, FlowMatch, FlowPolicy,
    SecretRead, SessionFlow, DECLASSIFY_SCHEMA, FLOW_SCHEMA, MIN_FINGERPRINT_LEN,
};
