//! Explicit error taxonomy for exact-call approval binding.
//!
//! Every failure mode is a distinct variant so callers can tell a bad
//! signature from a changed argument, an expired ticket, or a replay.

/// Errors returned when building, signing, or verifying approvals.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalError {
    /// The artifact's `schema` field is not the schema this crate implements.
    #[error("unsupported {artifact} schema {found:?}; expected {expected:?}")]
    UnsupportedSchema {
        /// Which artifact carried the wrong schema (`action-envelope` or `approval-ticket`).
        artifact: &'static str,
        /// The schema string this crate requires.
        expected: &'static str,
        /// The schema string that was found (truncated for very long values).
        found: String,
    },

    /// A field is empty, has a disallowed character, or is otherwise malformed.
    #[error("malformed field `{field}`: {reason}")]
    MalformedField {
        /// Name of the offending field (or `digest` / `expected_nonce`).
        field: &'static str,
        /// Why the value was rejected.
        reason: String,
    },

    /// A field exceeds its hard size limit.
    #[error("field `{field}` is oversized: {actual} bytes exceeds the limit of {limit} bytes")]
    FieldTooLarge {
        /// Name of the offending field.
        field: &'static str,
        /// Actual size in bytes (or characters for JSON text).
        actual: usize,
        /// Enforced limit in bytes.
        limit: usize,
    },

    /// The JSON transport form of an envelope or ticket could not be parsed.
    #[error("malformed JSON for `{artifact}`: {reason}")]
    MalformedJson {
        /// Which artifact failed to parse (`action-envelope` or `approval-ticket`).
        artifact: &'static str,
        /// Parser or embedded validation error.
        reason: String,
    },

    /// A JSON number is not an integer representable as `i64` (for example `1.0` or `1e2`).
    #[error("non-integer number in `{field}` at `{path}`: approval-bound values accept only integers in the signed 64-bit range")]
    NonIntegerNumber {
        /// Top-level field being canonicalized (`arguments`, `limits`, `target_state`).
        field: &'static str,
        /// Location of the number inside the value, e.g. `$["amount"]`.
        path: String,
    },

    /// A value inside a JSON argument/limits/target-state field cannot be canonicalized.
    #[error("invalid value in `{field}` at `{path}`: {reason}")]
    InvalidValue {
        /// Top-level field being canonicalized (`arguments`, `limits`, `target_state`).
        field: &'static str,
        /// Location of the value, e.g. `$["items"][0]`.
        path: String,
        /// Why the value was rejected (out-of-range integer, depth limit, duplicate key).
        reason: String,
    },

    /// A JSON object repeats a key at the reported path.
    ///
    /// Detected only by the strict raw-JSON entry points
    /// ([`ActionEnvelope::from_json`](crate::ActionEnvelope::from_json),
    /// [`ApprovalTicket::from_json`](crate::ApprovalTicket::from_json),
    /// [`digest_arguments_json`](crate::digest_arguments_json),
    /// [`digest_target_state_json`](crate::digest_target_state_json),
    /// [`canonical_encode_json`](crate::canonical_encode_json)). A
    /// `serde_json::Value` passed to the `&Value` helpers may already have lost
    /// earlier duplicates during parsing, which is why raw wire JSON must go
    /// through the strict entry points.
    #[error("duplicate JSON object key {key:?} at {path} in `{field}`")]
    DuplicateJsonKey {
        /// Which input was parsed (`arguments`, `target_state`, `limits`, `action-envelope`, `approval-ticket`).
        field: &'static str,
        /// JSON path of the object that contains the repeated key, e.g. `$["limits"]`.
        path: String,
        /// The repeated key, after JSON unescaping.
        key: String,
    },

    /// A JSON string or object key is not in Unicode NFC.
    ///
    /// The crate never rewrites text: normalize to NFC at the adapter boundary
    /// and bind the exact canonical bytes that will be dispatched.
    #[error("non-NFC text at {path} in `{field}`: normalize to Unicode NFC at the adapter boundary; the crate never rewrites text")]
    NonCanonicalUnicode {
        /// Which input was parsed (`arguments`, `target_state`, `limits`, `action-envelope`, `approval-ticket`).
        field: &'static str,
        /// JSON path of the offending string or key.
        path: String,
    },

    /// Envelope validity window is inverted (`expires_at_unix <= issued_at_unix`).
    #[error("invalid envelope window: issued_at_unix {issued_at_unix} must be earlier than expires_at_unix {expires_at_unix}")]
    InvalidEnvelopeWindow {
        /// Envelope issue time (Unix seconds).
        issued_at_unix: i64,
        /// Envelope expiry (Unix seconds).
        expires_at_unix: i64,
    },

    /// Envelope lifetime exceeds [`MAX_ENVELOPE_TTL_SECS`](crate::MAX_ENVELOPE_TTL_SECS).
    #[error("envelope lifetime {actual_secs}s exceeds the maximum of {limit_secs}s")]
    EnvelopeTtlTooLong {
        /// Requested lifetime in seconds.
        actual_secs: i64,
        /// Enforced maximum lifetime in seconds.
        limit_secs: i64,
    },

    /// Ticket validity window is inverted (`expires_at_unix <= issued_at_unix`).
    #[error("invalid ticket window: issued_at_unix {issued_at_unix} must be earlier than expires_at_unix {expires_at_unix}")]
    InvalidTicketWindow {
        /// Ticket issue time (Unix seconds).
        issued_at_unix: i64,
        /// Ticket expiry (Unix seconds).
        expires_at_unix: i64,
    },

    /// Ticket expiry is later than the expiry of the envelope it is bound to.
    #[error("ticket expiry {ticket_expires_at_unix} is later than envelope expiry {envelope_expires_at_unix}")]
    TicketOutlivesEnvelope {
        /// Ticket expiry (Unix seconds).
        ticket_expires_at_unix: i64,
        /// Envelope expiry (Unix seconds).
        envelope_expires_at_unix: i64,
    },

    /// Verification time is before the envelope's issue time.
    #[error(
        "envelope not yet valid: issued_at_unix {issued_at_unix} is after now_unix {now_unix}"
    )]
    EnvelopeNotYetValid {
        /// Envelope issue time (Unix seconds).
        issued_at_unix: i64,
        /// Verification time (Unix seconds).
        now_unix: i64,
    },

    /// Verification time is at or after the envelope's expiry.
    #[error("envelope expired at expires_at_unix {expires_at_unix} (now_unix {now_unix})")]
    EnvelopeExpired {
        /// Envelope expiry (Unix seconds); exclusive.
        expires_at_unix: i64,
        /// Verification time (Unix seconds).
        now_unix: i64,
    },

    /// Verification time is before the ticket's issue time.
    #[error("ticket not yet valid: issued_at_unix {issued_at_unix} is after now_unix {now_unix}")]
    TicketNotYetValid {
        /// Ticket issue time (Unix seconds).
        issued_at_unix: i64,
        /// Verification time (Unix seconds).
        now_unix: i64,
    },

    /// Verification time is at or after the ticket's expiry.
    #[error("ticket expired at expires_at_unix {expires_at_unix} (now_unix {now_unix})")]
    TicketExpired {
        /// Ticket expiry (Unix seconds); exclusive.
        expires_at_unix: i64,
        /// Verification time (Unix seconds).
        now_unix: i64,
    },

    /// The ticket is bound to a different single-use id than the presented envelope.
    #[error("single-use id mismatch: ticket binds {ticket_single_use_id:?} but envelope carries {envelope_single_use_id:?}")]
    SingleUseIdMismatch {
        /// Single-use id recorded in the ticket.
        ticket_single_use_id: String,
        /// Single-use id carried by the presented envelope.
        envelope_single_use_id: String,
    },

    /// The ticket is bound to a different envelope digest than the presented envelope.
    #[error("approval digest mismatch: ticket binds {ticket_digest} but the presented envelope hashes to {envelope_digest}")]
    DigestMismatch {
        /// Digest recorded in the ticket.
        ticket_digest: String,
        /// Digest recomputed from the presented envelope.
        envelope_digest: String,
    },

    /// The ticket nonce differs from the nonce expected by the verifier.
    #[error("ticket nonce does not match the expected nonce")]
    NonceMismatch,

    /// The pinned Ed25519 public key could not be parsed.
    #[error("invalid Ed25519 public key")]
    InvalidPublicKey,

    /// The Ed25519 signature does not verify over the expected domain-separated bytes.
    #[error("invalid Ed25519 ticket signature")]
    InvalidSignature,

    /// The single-use id has already been claimed; the ticket is a replay.
    #[error("approval ticket for single-use id {single_use_id:?} has already been used")]
    TicketReplayed {
        /// The single-use id whose ticket was presented again.
        single_use_id: String,
    },

    /// The single-use registry backend failed.
    #[error("single-use registry error: {0}")]
    Registry(String),
}

impl ApprovalError {
    /// Stable, machine-readable error code (snake_case).
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedSchema { .. } => "unsupported_schema",
            Self::MalformedField { .. } => "malformed_field",
            Self::FieldTooLarge { .. } => "field_too_large",
            Self::MalformedJson { .. } => "malformed_json",
            Self::NonIntegerNumber { .. } => "non_integer_number",
            Self::InvalidValue { .. } => "invalid_value",
            Self::DuplicateJsonKey { .. } => "duplicate_json_key",
            Self::NonCanonicalUnicode { .. } => "non_canonical_unicode",
            Self::InvalidEnvelopeWindow { .. } => "invalid_envelope_window",
            Self::EnvelopeTtlTooLong { .. } => "envelope_ttl_too_long",
            Self::InvalidTicketWindow { .. } => "invalid_ticket_window",
            Self::TicketOutlivesEnvelope { .. } => "ticket_outlives_envelope",
            Self::EnvelopeNotYetValid { .. } => "envelope_not_yet_valid",
            Self::EnvelopeExpired { .. } => "envelope_expired",
            Self::TicketNotYetValid { .. } => "ticket_not_yet_valid",
            Self::TicketExpired { .. } => "ticket_expired",
            Self::SingleUseIdMismatch { .. } => "single_use_id_mismatch",
            Self::DigestMismatch { .. } => "digest_mismatch",
            Self::NonceMismatch => "nonce_mismatch",
            Self::InvalidPublicKey => "invalid_public_key",
            Self::InvalidSignature => "invalid_signature",
            Self::TicketReplayed { .. } => "ticket_replayed",
            Self::Registry(_) => "registry_error",
        }
    }
}
