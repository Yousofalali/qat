//! Hard limits enforced on approval-bound fields.
//!
//! Every limit is a compile-time constant so that a verifier can cite the
//! exact bound it enforces. Oversized input is rejected with
//! [`ApprovalError::FieldTooLarge`](crate::ApprovalError::FieldTooLarge)
//! before any digest or signature check.

/// Maximum length in bytes of an envelope identifier (`server`, `tool`, `operation`).
pub const MAX_IDENTIFIER_BYTES: usize = 128;

/// Minimum length in bytes of a single-use id (`single_use_id`).
pub const MIN_SINGLE_USE_ID_BYTES: usize = 8;

/// Maximum length in bytes of a single-use id (`single_use_id`).
pub const MAX_SINGLE_USE_ID_BYTES: usize = 64;

/// Minimum length in bytes of a ticket nonce.
pub const MIN_NONCE_BYTES: usize = 16;

/// Maximum length in bytes of a ticket nonce.
pub const MAX_NONCE_BYTES: usize = 128;

/// Maximum length in bytes of the `recipient` text field.
pub const MAX_RECIPIENT_BYTES: usize = 512;

/// Maximum length in bytes of the `expected_postcondition` text field.
pub const MAX_POSTCONDITION_BYTES: usize = 2048;

/// Maximum length in bytes of the `target` text passed to
/// [`digest_target_state`](crate::digest_target_state).
pub const MAX_TARGET_BYTES: usize = 1024;

/// Maximum canonical-encoding size in bytes of the envelope's optional `limits` object.
pub const MAX_LIMITS_CANONICAL_BYTES: usize = 4096;

/// Maximum canonical-encoding size in bytes of tool arguments passed to
/// [`digest_arguments`](crate::digest_arguments),
/// [`digest_arguments_json`](crate::digest_arguments_json), or
/// [`canonical_encode`](crate::canonical_encode).
pub const MAX_ARGUMENT_CANONICAL_BYTES: usize = 65_536;

/// Maximum size in bytes of the raw JSON text accepted by
/// [`digest_arguments_json`](crate::digest_arguments_json), checked before parsing.
pub const MAX_ARGUMENT_JSON_BYTES: usize = 256 * 1024;

/// Maximum size in bytes of the raw JSON text accepted for the target state by
/// [`digest_target_state_json`](crate::digest_target_state_json), checked before parsing.
pub const MAX_TARGET_STATE_JSON_BYTES: usize = 256 * 1024;

/// Maximum canonical-encoding size in bytes of the target-state value passed to
/// [`digest_target_state`](crate::digest_target_state).
pub const MAX_TARGET_STATE_CANONICAL_BYTES: usize = 65_536;

/// Maximum nesting depth of JSON values accepted by the canonical encoder.
///
/// A scalar at depth `MAX_JSON_DEPTH` is accepted; anything deeper is rejected.
pub const MAX_JSON_DEPTH: usize = 32;

/// Maximum lifetime of an [`ActionEnvelope`](crate::ActionEnvelope) in seconds
/// (`expires_at_unix - issued_at_unix`). One day; longer approvals must be re-issued.
pub const MAX_ENVELOPE_TTL_SECS: i64 = 86_400;

/// Maximum size in bytes of the JSON transport form accepted by
/// [`ActionEnvelope::from_json`](crate::ActionEnvelope::from_json).
pub const MAX_ENVELOPE_JSON_BYTES: usize = 16 * 1024;

/// Maximum size in bytes of the JSON transport form accepted by
/// [`ApprovalTicket::from_json`](crate::ApprovalTicket::from_json).
pub const MAX_TICKET_JSON_BYTES: usize = 4 * 1024;

/// Length in bytes of an Ed25519 signature.
pub const ED25519_SIGNATURE_BYTES: usize = 64;

/// Length of an Ed25519 signature encoded as lowercase hex.
pub const ED25519_SIGNATURE_HEX_LEN: usize = 128;
