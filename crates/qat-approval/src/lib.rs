//! # qat-approval — experimental approval digest / ticket binding primitive
//!
//! **Status: experimental primitive — not shipped, and not the v3.1 wire
//! profile.** This crate binds an Ed25519 approval ticket to a canonical
//! [`ActionEnvelope`] digest and verifies that binding. It is a narrow,
//! testable core of the exact-call idea, not an end-to-end gate:
//!
//! * It verifies **digests and tickets** over envelope values and JSON inputs
//!   that the caller supplies.
//! * It does **not** observe the target or its live state, does **not** see,
//!   canonicalize, or constrain the bytes actually dispatched, does **not**
//!   cross-check `recipient` / `limits` / `expected_postcondition` against
//!   `arguments_digest`, and does **not** enforce policy per
//!   [`SideEffectClass`].
//! * It does **not** implement the `qat-exact-call.*` wire profile drafted in
//!   `docs/EXACT_CALL_APPROVAL.md` (RFC 8785 JCS, typed recipient/amount/
//!   target, WebAuthn/EAT ceremonies, idempotency keys, dispatch boundary).
//!   Its `qat-approval.*` schemas and binary encoding are its own.
//! * As of 2026-12-28 an experimental local CLI wrapper (`qat approve`) wires
//!   this crate to request/sign/verify commands and a durable on-disk
//!   [`FileRegistry`]. It is still not wired into the gateway, policy engine,
//!   ledger, release receipts or verifier, and it is not part of the v3.0.0
//!   release. No conformance, audit, or production claim is made.
//!
//! The gap it does address is narrow: a signed approval that names only a
//! request id or a human-readable summary can be *signed but wrong* — replayed
//! against changed arguments, a different target state, a different recipient,
//! a higher limit, after expiry, or a second time. Given an envelope built
//! from the exact call, this crate makes any change to any envelope field
//! produce a different approval digest, so the old ticket fails with
//! [`ApprovalError::DigestMismatch`].
//!
//! ## Flow (inside a gate that this crate does not provide)
//!
//! 1. The gate normalizes the call once and builds an [`ActionEnvelope`] from
//!    the exact canonical form: server, tool, operation, argument digest
//!    ([`digest_arguments_json`] over strict raw JSON, or [`digest_arguments`]
//!    for an already-parsed value), target-state digest
//!    ([`digest_target_state_json`] / [`digest_target_state`]), side-effect
//!    class, recipient, limits, expected postcondition, policy digest,
//!    single-use id, and validity window. The digests are **opaque
//!    commitments**: this crate never sees the raw arguments or target
//!    observation behind them.
//! 2. Compute the deterministic, domain-separated [`ActionEnvelope::approval_digest`].
//! 3. The approver signs an [`ApprovalTicket`] binding that digest, an
//!    approval-instance `nonce`, and a ticket expiry (never later than the
//!    envelope expiry) with Ed25519 ([`ApprovalTicket::sign`]).
//! 4. Immediately before dispatch, the gate must itself recompute the digests
//!    from the actual outbound payload and freshly observed target state,
//!    dispatch exactly those canonical bytes, and call [`verify_and_consume`]
//!    to re-validate both artifacts, recompute the digest, check signature,
//!    binding, nonce, and time window, and atomically claim the single-use id
//!    in a [`SingleUseRegistry`] ([`InMemoryRegistry`] is process-local only).
//!
//! Any change to any envelope field produces a different digest, so the old
//! ticket fails with [`ApprovalError::DigestMismatch`]. Expired tickets fail
//! with [`ApprovalError::TicketExpired`] / [`ApprovalError::EnvelopeExpired`];
//! reused tickets fail with [`ApprovalError::TicketReplayed`]; wrong domains
//! or schemas fail signature or schema checks.
//!
//! ## Strict input rules — no silent rewriting
//!
//! The crate never normalizes or rewrites text: an approval over a normalized
//! spelling would not bind the bytes a gate might dispatch.
//!
//! * Non-NFC strings and object keys are rejected, never normalized
//!   ([`ApprovalError::NonCanonicalUnicode`] for JSON values,
//!   [`ApprovalError::MalformedField`] for top-level text fields). Normalize
//!   once at the adapter boundary and dispatch exactly that form.
//! * Raw JSON entry points ([`digest_arguments_json`],
//!   [`digest_target_state_json`], [`canonical_encode_json`],
//!   [`ActionEnvelope::from_json`], [`ApprovalTicket::from_json`]) reject
//!   duplicate object keys at any depth ([`ApprovalError::DuplicateJsonKey`]),
//!   including duplicates spelled with different JSON escapes.
//! * Numbers must be integers in the signed 64-bit range; fractions,
//!   exponents, `-0`, and out-of-range integers are rejected, never rounded.
//! * The `&Value` helpers cannot detect duplicate keys already collapsed by
//!   `serde_json`; gates consuming wire JSON must use the raw JSON entry
//!   points.
//!
//! ## Quick start
//!
//! ```
//! use qat_approval::{
//!     digest_arguments_json, digest_target_state_json, generate_nonce,
//!     generate_single_use_id, verify_and_consume, ActionEnvelope, ApprovalError,
//!     ApprovalTicket, Digest, InMemoryRegistry, SideEffectClass, ACTION_ENVELOPE_SCHEMA,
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
//!     arguments_digest: digest_arguments_json(
//!         r#"{"path":"/tmp/report.txt","content":"hello"}"#,
//!     )
//!     .unwrap(),
//!     target_state_digest: digest_target_state_json(
//!         "file:///tmp/report.txt",
//!         r#"{"sha256":"00"}"#,
//!     )
//!     .unwrap(),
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
//! `SHA-256(ASCII(domain) || 0x0A || canonical_bytes)`. Strings and object
//! keys must already be Unicode NFC (non-NFC input is rejected); numbers must
//! be integers in the signed 64-bit range (floats are rejected, never
//! rounded); object keys are sorted by their UTF-8 bytes and must be unique.
//! All protocol labels are constants in this module:
//! [`ACTION_ENVELOPE_SCHEMA`], [`APPROVAL_TICKET_SCHEMA`],
//! [`ARGUMENTS_DIGEST_DOMAIN`], [`TARGET_STATE_DIGEST_DOMAIN`],
//! [`APPROVAL_DIGEST_DOMAIN`], and [`TICKET_SIGNATURE_DOMAIN`].
//!
//! ## What this prototype does not do
//!
//! * The crate itself is not integrated into the gateway, receipts, ledger, or
//!   verifier, and it is not the v3.1 wire profile. The separate experimental
//!   `qat approve` CLI can compare supplied raw arguments/target state against
//!   the envelope before calling [`verify_and_consume`], but a caller can
//!   still invoke this crate directly without those checks.
//! * It does not observe the target or the dispatch: [`verify_ticket`] and
//!   [`verify_and_consume`] never see raw arguments, target observations,
//!   policy state, or outbound bytes. A buggy or malicious gate can verify an
//!   approved envelope and dispatch different bytes, or sign an envelope whose
//!   `recipient` text disagrees with `arguments_digest`; the digests are
//!   opaque commitments and this crate cannot detect that.
//! * It does not enforce policy per [`SideEffectClass`], evaluate
//!   `expected_postcondition`, or cross-check `recipient` / `limits` against
//!   arguments. The caller must normalize once, compute digests from the
//!   actual outbound payload and freshly observed target state, dispatch
//!   exactly those bytes, and call [`verify_and_consume`].
//! * [`InMemoryRegistry`] is process-local and does not survive restart, so it
//!   cannot by itself prevent replay across restarts or hosts; durable
//!   registries implement [`SingleUseRegistry`].
//! * Ticket keys are local Ed25519 secrets; there is no hardware-backed
//!   signing for [`ApprovalTicket`]. The new experimental `webauthn` and
//!   `credential_registry` modules verify pinned ES256/EdDSA WebAuthn
//!   assertions and local role/audience/RP/origin/operation allowlists, but
//!   they are separate building blocks not yet connected to ticket issuance,
//!   a browser relying-party server, gateway dispatch, or Aegis receipts.
//! * It is not proof of the approver's intent or comprehension, and it cannot
//!   protect against a compromised gate, OS, RNG, or clock.
//! * It does not provide RFC 8785 JCS, browser registration/attestation
//!   verification, EAT/CWT binding, typed money amounts, or idempotent
//!   dispatch — those belong to the design draft, not this crate. The
//!   `webauthn` module verifies assertions only, and its limits are documented
//!   there.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod canonical;
pub mod credential_registry;
pub mod digest;
pub mod envelope;
pub mod error;
pub mod limits;
pub mod registry;
mod strict;
pub mod ticket;
mod validate;
pub mod verify;
pub mod webauthn;

pub use canonical::{canonical_encode, canonical_encode_json, domain_digest, domain_message};
pub use credential_registry::{
    ApprovalContext, CredentialEntry, CredentialRegistry, CredentialStatus, PolicyError,
    CREDENTIAL_REGISTRY_SCHEMA,
};
pub use digest::Digest;
pub use ed25519_dalek::{SigningKey, VerifyingKey};
pub use envelope::{
    digest_arguments, digest_arguments_json, digest_target_state, digest_target_state_json,
    generate_single_use_id, ActionEnvelope, SideEffectClass,
};
pub use error::ApprovalError;
pub use limits::*;
pub use registry::{Claim, FileRegistry, InMemoryRegistry, RegistryError, SingleUseRegistry};
pub use ticket::{generate_nonce, parse_verifying_key_hex, verifying_key_hex, ApprovalTicket};
pub use verify::{verify_and_consume, verify_ticket, VerifiedApproval};
pub use webauthn::{
    verify_webauthn_assertion, VerifiedWebAuthnAssertion, WebAuthnAlgorithm, WebAuthnAssertion,
    WebAuthnError, WebAuthnExpectations,
};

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
