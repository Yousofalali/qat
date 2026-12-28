//! # QAT Aegis — proof-of-effect transactions for autonomous action
//!
//! Aegis joins three things QAT already had — a signed ledger, a default-deny
//! capability model and operating-system confinement — into one execution
//! primitive:
//!
//! 1. snapshot a workspace and copy it into a trial sandbox;
//! 2. run the command there under OS confinement;
//! 3. diff the real filesystem effects (creates, modifies, deletes);
//! 4. rule on those effects with a declarative policy, not on command text;
//! 5. optionally commit the allowed effects to the real workspace with
//!    optimistic-concurrency preconditions and rollback on failure;
//! 6. seal a content-addressed **proof-of-effect receipt** into the QAT
//!    ledger and export a portable, offline-verifiable `.qat-proof` bundle.
//!
//! The receipt, tree manifests and proof are bundled together so a third party
//! can verify the ledger signatures, recompute SHA-256 roots, recompute the
//! diff, recompute the policy verdict, and inspect commit consistency. The
//! browser verifier in `docs/aegis.html` performs the same checks without QAT's
//! Rust verifier.
//!
//! ## Honest boundary
//!
//! * OS confinement is real only when a backend reports `enforced: true`.
//!   Without it, Aegis still observes effects inside the trial copy but cannot
//!   stop or observe effects outside it.
//! * The receipt proves what the recorder observed and signed. It is not a
//!   remote attestation of the host; a compromised host can lie. See
//!   `research/02-sandbox-replay-blackbox.md` and the Aegis specification.
//! * Previews and stdout/stderr previews are signed display hints, not
//!   independently recomputable facts.
//! * Commit is optimistic and best-effort across files; Aegis validates
//!   preconditions and rolls back on a detected failure, but it is not a
//!   crash-atomic filesystem transaction.

#![forbid(unsafe_code)]

pub mod compose;
pub mod crypto;
pub mod engine;
pub mod glob;
pub mod policy;
pub mod receipt;
pub mod snapshot;
pub mod verify;

use thiserror::Error;

/// Errors returned by Aegis.
#[derive(Debug, Error)]
pub enum AegisError {
    /// Filesystem or process I/O.
    #[error("io: {0}")]
    Io(String),
    /// Invalid or inconsistent policy.
    #[error("policy: {0}")]
    Policy(String),
    /// Workspace snapshot/copy/diff failure.
    #[error("snapshot: {0}")]
    Snapshot(String),
    /// Command execution failure.
    #[error("execution: {0}")]
    Execution(String),
    /// OS confinement failure.
    #[error("sandbox: {0}")]
    Sandbox(String),
    /// Ledger failure.
    #[error("ledger: {0}")]
    Ledger(String),
    /// Commit failure.
    #[error("commit: {0}")]
    Commit(String),
    /// Verification failure.
    #[error("verify: {0}")]
    Verify(String),
    /// Invalid input.
    #[error("invalid: {0}")]
    Invalid(String),
    /// JSON serialization failure.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

impl From<qat_ledger::LedgerError> for AegisError {
    fn from(error: qat_ledger::LedgerError) -> Self {
        AegisError::Ledger(error.to_string())
    }
}

impl From<qat_sandbox::SandboxError> for AegisError {
    fn from(error: qat_sandbox::SandboxError) -> Self {
        AegisError::Sandbox(error.to_string())
    }
}

pub use compose::{
    compose, compose_now, AggregatedEffect, ComposeInput, ComposePolicy, CompositionAggregate,
    CompositionDecision, CompositionReport, COMPOSE_POLICY_SCHEMA, COMPOSITION_SCHEMA,
};
pub use crypto::{blake3_hex, canonical_json, now_us, sha256_hex, sha256_prefixed};
pub use engine::{
    attestation_challenge, attestation_subject_digest, confinement_available, default_actor, run,
    ConfineMode, RunOutcome, RunRequest,
};
pub use policy::{AegisPolicy, POLICY_SCHEMA};
pub use qat_attest;
pub use receipt::{
    effect_root, evaluate_effects, AegisVerifyReport, AuthorizationBinding,
    AuthorizationExpectation, CommitRecord, CommitStatus, ConfinementSummary, Decision,
    DecisionOutcome, Effect, EffectBundle, EffectReceipt, Execution, LedgerRef, Operation,
    VerifyCheck, WorkspaceRef, AUTHORIZATION_BINDING_SCHEMA, BUNDLE_SCHEMA,
    CONFINEMENT_REPORT_SCHEMA, DECISION_NODE_SCHEMA, EFFECT_NODE_SCHEMA, RECEIPT_SCHEMA,
    TRANSACTION_NODE_SCHEMA, VERIFY_REPORT_SCHEMA,
};
pub use snapshot::{
    diff, hash_file, preview_bytes, preview_file, safe_join, DiffEntry, EffectKind, FileDigest,
    TreeEntry, TreeManifest, TREE_SCHEMA,
};
pub use verify::{
    report_json, verify_bundle, verify_bundle_with_auth, verify_bundle_with_bindings,
    AttestationExpectation,
};
