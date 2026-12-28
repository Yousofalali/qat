//! # qat-approval — exact-call approval binding (experimental prototype)
//!
//! **Status: experimental prototype.** This crate is not wired into the QAT
//! CLI, gateway, policy engine, or release receipts, and it is not part of the
//! v3.0.0 release. Its `qat-approval.*` schema labels are its own and are not
//! wire-compatible with the `qat-exact-call.*` design draft in
//! `docs/EXACT_CALL_APPROVAL.md`. No conformance, audit, or production claim
//! is made.
//!
//! ## The gap it addresses
//!
//! A signed approval that names only a request id or a human-readable summary
//! can be *signed but wrong*: the call that finally executes may carry
//! different arguments, a different target state, a different recipient, a
//! higher limit, or arrive after the approval has expired or already been
//! used once. This crate binds an approval to **one exact call**:
//!
//! 1. Build an [`ActionEnvelope`] from the normalized call — server, tool,
//!    operation, argument digest ([`digest_arguments`]), target-state digest
//!    ([`digest_target_state`]), side-effect class, recipient, limits,
//!    expected postcondition, policy digest, single-use id, and validity
//!    window.
//! 2. Compute its deterministic, domain-separated [`ActionEnvelope::approval_digest`].
//! 3. The approver signs an [`ApprovalTicket`] binding that digest, an
//!    approval-instance `nonce`, and a ticket expiry (never later than the
//!    envelope expiry) with Ed25519 ([`ApprovalTicket::sign`]).
//! 4. At dispatch, [`verify_and_consume`] re-validates the presented envelope
//!    and ticket, recomputes the digest, checks signature, binding, nonce, and
//!    time window, and atomically claims the single-use id in a
//!    [`SingleUseRegistry`] (with [`InMemoryRegistry`] as the prototype
//!    implementation).
//!
//! Any change to any envelope field produces a different digest, so the old
//! ticket fails with [`ApprovalError::DigestMismatch`]. Expired tickets fail
//! with [`ApprovalError::TicketExpired`] / [`ApprovalError::EnvelopeExpired`];
//! reused tickets fail with [`ApprovalError::TicketReplayed`]; wrong domains
//! or schemas fail signature or schema checks.
//!
//! ## Quick start
//!
//! ```
//! use qat_approval::{
//!     digest_arguments, digest_target_state, generate_nonce, generate_single_use_id,
//!     verify_and_consume, ActionEnvelope, ApprovalError, ApprovalTicket, Digest,
//!     InMemoryRegistry, SideEffectClass, ACTION_ENVELOPE_SCHEMA,
//! };
//! use qat_approval::SigningKey;
//! use serde_json::json;
//!
//! let approver = SigningKey::from_bytes(&[7u8; 32]);
//! let now = 1_800_000_000i64;
//!
//! let envelope = ActionEnvelope {
//!     schema: ACTION_ENVELOPE_SCHEMA.to_string(),
//!     single_use_id: generate_single_use_id(),
//!     server: "mcp://files.example".to_string(),
//!     tool: "write_file".to_string(),
//!     operation: "fs.write".to_string(),
//!     arguments_digest: digest_arguments(&json!({"path": "/tmp/report.txt", "content": "hello"}))
//!         .unwrap(),
//!     target_state_digest: digest_target_state("file:///tmp/report.txt", &json!({"sha256": "00"}))
//!         .unwrap(),
//!     side_effect_class: SideEffectClass::Reversible,
//!     recipient: None,
//!     limits: Some(json!({"max_bytes": 5})),
//!     expected_postcondition: "file content is `hello`".to_string(),
//!     policy_digest: Digest::parse(&format!("sha256:{}", "ab".repeat(32))).unwrap(),
//!     issued_at_unix: now,
//!     expires_at_unix: now + 600,
//! };
//!
//! // The approver answers a specific challenge nonce and signs the exact digest.
//! let nonce = generate_nonce();
//! let ticket = ApprovalTicket::sign(&approver, &envelope, &nonce, now, now + 300).unwrap();
//!
//! let registry = InMemoryRegistry::new();
//! let verified = verify_and_consume(
//!     &envelope,
//!     &ticket,
//!     &approver.verifying_key(),
//!     &nonce,
//!     now + 10,
//!     &registry,
//! )
//! .unwrap();
//! assert_eq!(verified.approval_digest, envelope.approval_digest().unwrap());
//!
//! // The same ticket cannot be redeemed a second time.
//! let replay = verify_and_consume(
//!     &envelope,
//!     &ticket,
//!     &approver.verifying_key(),
//!     &nonce,
//!     now + 11,
//!     &registry,
//! );
//! assert!(matches!(replay, Err(ApprovalError::TicketReplayed { .. })));
//! ```
//!
//! ## Canonical digest encoding
//!
//! The approval digest is **not** computed over JSON text. Values are encoded
//! with a typed, length-prefixed binary grammar (canonical value encoding v1,
//! documented in [`canonical`] and in the crate README), then hashed as
//! `SHA-256(ASCII(domain) || 0x0A || canonical_bytes)`. JSON strings and keys
//! are NFC-normalized; numbers must be integers in the signed 64-bit range
//! (floats are rejected, never rounded); object keys are sorted by their NFC
//! UTF-8 bytes and must be unique. All protocol labels are constants in this
//! module: [`ACTION_ENVELOPE_SCHEMA`], [`APPROVAL_TICKET_SCHEMA`],
//! [`ARGUMENTS_DIGEST_DOMAIN`], [`TARGET_STATE_DIGEST_DOMAIN`],
//! [`APPROVAL_DIGEST_DOMAIN`], and [`TICKET_SIGNATURE_DOMAIN`].
//!
//! ## What this prototype does not do
//!
//! * It is not integrated into the CLI, gateway, receipts, ledger, or verifier.
//! * It does not enforce policy per [`SideEffectClass`], evaluate
//!   `expected_postcondition`, or re-observe the target state. The caller must
//!   recompute arguments and target-state digests from the actual outbound
//!   payload immediately before calling [`verify_and_consume`].
//! * [`InMemoryRegistry`] is process-local and does not survive restart, so it
//!   cannot by itself prevent replay across restarts or hosts; durable
//!   registries implement [`SingleUseRegistry`].
//! * It does not manage keys, revocation, approver authorization, or
//!   hardware-backed signing. The verifying key is pinned by the caller.
//! * It is not proof of the approver's intent or comprehension, and it cannot
//!   protect against a compromised gate, OS, RNG, or clock.
//! * It does not provide RFC 8785 JCS, WebAuthn assertions, EAT/CWT binding,
//!   typed money amounts, or idempotent dispatch — those belong to the design
//!   draft, not this crate.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod canonical;
pub mod digest;
pub mod envelope;
pub mod error;
pub mod limits;
pub mod registry;
pub mod ticket;
mod validate;
pub mod verify;

pub use canonical::{canonical_encode, domain_digest, domain_message};
pub use digest::Digest;
pub use ed25519_dalek::{SigningKey, VerifyingKey};
pub use envelope::{
    digest_arguments, digest_target_state, generate_single_use_id, ActionEnvelope, SideEffectClass,
};
pub use error::ApprovalError;
pub use limits::*;
pub use registry::{Claim, InMemoryRegistry, RegistryError, SingleUseRegistry};
pub use ticket::{generate_nonce, parse_verifying_key_hex, verifying_key_hex, ApprovalTicket};
pub use verify::{verify_and_consume, verify_ticket, VerifiedApproval};

/// Schema string required in [`ActionEnvelope::schema`].
pub const ACTION_ENVELOPE_SCHEMA: &str = "qat-approval.action-envelope/1";

/// Schema string required in [`ApprovalTicket::schema`].
pub const APPROVAL_TICKET_SCHEMA: &str = "qat-approval.ticket/1";

/// Domain label for the arguments digest ([`digest_arguments`]).
pub const ARGUMENTS_DIGEST_DOMAIN: &str = "qat-approval.arguments/1";

/// Domain label for the target-state digest ([`digest_target_state`]).
pub const TARGET_STATE_DIGEST_DOMAIN: &str = "qat-approval.target-state/1";

/// Domain label for the approval digest ([`ActionEnvelope::approval_digest`]).
pub const APPROVAL_DIGEST_DOMAIN: &str = "qat-approval.approval-digest/1";

/// Domain label for the ticket signature preimage ([`ApprovalTicket::signing_bytes`]).
pub const TICKET_SIGNATURE_DOMAIN: &str = "qat-approval.ticket-signature/1";
