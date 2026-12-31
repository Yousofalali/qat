//! Verifier for SCITT AgentInteractionRecord chains.
//!
//! Written from draft-emirdag-scitt-ai-agent-execution-01, sections 5.7, 5.8,
//! and 6.1. A verified chain shows that each record is a COSE_Sign1 signed by
//! the supplied P-256 key, that the content and chain hashes recompute, and
//! that sequence numbers are contiguous. Section 5.7 defines
//! `prev_chain_hash` as the preceding record's `chain_hash`, and Section 6.3
//! requires that link, so a presented chain is checked for it. When the
//! payload also carries `action_timestamp_ms` or `agent_id`, those copies
//! must agree with the header. A later record may share a timestamp with the
//! preceding record; an earlier timestamp is rejected.
//!
//! It does not show that the recorded action is true, and it does not check
//! a Transparency Service receipt. This revision of the draft does not
//! define an RFC 9942 inclusion proof.

#![forbid(unsafe_code)]

pub mod cbor;
pub mod verify;

pub use verify::{verify_case, Report};
