//! Verifier for Agent Audit Trail sessions.
//!
//! Written from draft-sharif-agent-audit-trail-12, sections 3, 4.2, 6, and
//! 8.3. The public conformance repository for this draft is not used: its
//! licence is the Business Source License 1.1, and its vectors target draft
//! 09. The vectors under `testdata/` were generated for this crate.
//!
//! A successful chain check shows that the presented records are linked and,
//! when signatures and keys are supplied, that those signatures verify. It
//! does not show that every action was recorded. A session whose last record
//! is not a close record is not reported as complete. Record timestamps are
//! signer-written unless an external timestamp is verified; this verifier
//! does not verify RFC 3161 tokens.

#![forbid(unsafe_code)]

pub mod jcs;
pub mod verify;

pub use verify::{verify, Report};
