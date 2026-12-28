//! The [`ActionEnvelope`]: the canonical description of one call an approver
//! signs for.
//!
//! An envelope is built before approval from the *fully normalized* call the
//! gate intends to dispatch. Raw arguments never enter the envelope; they are
//! represented by [`ActionEnvelope::arguments_digest`], computed with
//! [`digest_arguments_json`] (raw JSON text, the strict path) or
//! [`digest_arguments`] (an already-parsed value) over the same bytes the
//! tool will receive. The envelope is then hashed with
//! [`ActionEnvelope::approval_digest`] and that digest is what an
//! [`ApprovalTicket`](crate::ApprovalTicket) signs.
//!
//! Every field participates in the digest. Changing one byte of the
//! operation, an argument, the target state, a limit, the recipient, the
//! policy digest, the side-effect class, or either timestamp therefore yields
//! a different digest and invalidates every ticket bound to the old envelope.
//!
//! **Scope caveat.** The argument, target-state, and policy digests are opaque
//! commitments supplied by the caller. This crate does not see the raw
//! arguments, the target, or the dispatched bytes, does not check that
//! `recipient` / `limits` / `expected_postcondition` agree with
//! `arguments_digest`, and cannot prevent a gate from verifying one envelope
//! while dispatching something else.

use std::collections::BTreeMap;

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canonical::{canonical_encode, domain_digest, domain_message, CValue};
use crate::digest::Digest;
use crate::error::ApprovalError;
use crate::limits::{
    MAX_ARGUMENT_CANONICAL_BYTES, MAX_ARGUMENT_JSON_BYTES, MAX_ENVELOPE_JSON_BYTES,
    MAX_ENVELOPE_TTL_SECS, MAX_LIMITS_CANONICAL_BYTES, MAX_POSTCONDITION_BYTES,
    MAX_RECIPIENT_BYTES, MAX_TARGET_BYTES, MAX_TARGET_STATE_CANONICAL_BYTES,
    MAX_TARGET_STATE_JSON_BYTES,
};
use crate::validate::{
    truncate_for_error, validate_identifier, validate_single_use_id, validate_text,
};
use crate::{
    ACTION_ENVELOPE_SCHEMA, APPROVAL_DIGEST_DOMAIN, ARGUMENTS_DIGEST_DOMAIN,
    TARGET_STATE_DIGEST_DOMAIN,
};

/// Classification of the action's side effect, bound into the envelope digest.
///
/// The class is assigned by the adapter/policy and merely bound by this crate;
/// this prototype does not enforce per-class TTL or ceremony rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SideEffectClass {
    /// No intended persistent effect (lookup, read). Still bound because reads
    /// can leak data or gate later actions.
    ReadOnly,
    /// The effect can be undone by a compensating action named in the postcondition.
    Reversible,
    /// The effect cannot be reliably undone (external message, payment, destructive write).
    Irreversible,
}

impl SideEffectClass {
    /// Canonical wire label used in JSON and in the digest preimage.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Reversible => "reversible",
            Self::Irreversible => "irreversible",
        }
    }
}

/// The canonical description of one exact tool call awaiting approval.
///
/// All fields are covered by [`ActionEnvelope::approval_digest`]. The JSON
/// transport form (derived `Serialize`/`Deserialize`) is *not* the digest
/// preimage; the preimage is the canonical value encoding of the envelope
/// body documented in [`ActionEnvelope::canonical_body_bytes`].
///
/// # Field constraints
///
/// * `schema` — must equal [`ACTION_ENVELOPE_SCHEMA`].
/// * `single_use_id` — 8..=64 ASCII bytes from `[A-Za-z0-9._:-]`, starting
///   alphanumeric; the id claimed in the single-use registry.
/// * `server`, `tool`, `operation` — 1..=128 ASCII bytes from
///   `[A-Za-z0-9._:/-@+]`, no whitespace or wildcards.
/// * `arguments_digest`, `target_state_digest`, `policy_digest` — canonical
///   `sha256:` digests (see [`digest_arguments`], [`digest_target_state`]).
/// * `recipient` — `None` or 1..=512 bytes of UTF-8 text that is already
///   Unicode NFC, without control or bidirectional-format characters.
/// * `limits` — `None` or a JSON object that canonicalizes within
///   [`MAX_LIMITS_CANONICAL_BYTES`]; integer-only numbers, already-NFC strings
///   and keys (non-NFC text is rejected, never normalized).
/// * `expected_postcondition` — 1..=2048 bytes of UTF-8 text that is already
///   Unicode NFC; newlines allowed, other control characters and
///   bidirectional controls rejected.
/// * `issued_at_unix`, `expires_at_unix` — non-negative Unix seconds with
///   `issued_at_unix < expires_at_unix` and lifetime at most
///   [`MAX_ENVELOPE_TTL_SECS`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionEnvelope {
    /// Envelope schema version; must be [`ACTION_ENVELOPE_SCHEMA`].
    pub schema: String,
    /// Single-use identifier claimed in the registry when the approval is consumed.
    pub single_use_id: String,
    /// Identity of the tool server (for example `mcp://files.example`).
    pub server: String,
    /// Name of the tool within that server.
    pub tool: String,
    /// Exact operation the tool will perform (for example `fs.write`).
    pub operation: String,
    /// Domain-separated digest of the exact canonical tool arguments.
    pub arguments_digest: Digest,
    /// Domain-separated digest of the target resource identity and its observed state.
    pub target_state_digest: Digest,
    /// Side-effect classification bound into the approval.
    pub side_effect_class: SideEffectClass,
    /// Intended recipient (message address, account id, ...) when relevant.
    #[serde(default)]
    pub recipient: Option<String>,
    /// Policy limits (caps, quotas, ...) when relevant; a JSON object.
    #[serde(default)]
    pub limits: Option<Value>,
    /// Expected postcondition statement the approval is conditioned on.
    ///
    /// This crate binds the statement into the digest; it does not evaluate it.
    pub expected_postcondition: String,
    /// Digest of the policy snapshot the approval was evaluated under.
    pub policy_digest: Digest,
    /// Envelope issue time in Unix seconds.
    pub issued_at_unix: i64,
    /// Envelope expiry in Unix seconds (exclusive upper bound).
    pub expires_at_unix: i64,
}

impl ActionEnvelope {
    /// Parse an envelope from its JSON transport form and validate it.
    ///
    /// The raw JSON text is scanned strictly before typed parsing: duplicate
    /// object keys at any depth (including inside `limits`) are rejected with
    /// [`ApprovalError::DuplicateJsonKey`], non-NFC strings or keys with
    /// [`ApprovalError::NonCanonicalUnicode`], and trailing data or syntax
    /// errors with [`ApprovalError::MalformedJson`]. Input larger than
    /// [`MAX_ENVELOPE_JSON_BYTES`], unknown or missing fields, malformed
    /// digests, and any field that fails [`ActionEnvelope::validate`] are
    /// also rejected.
    pub fn from_json(json: &str) -> Result<Self, ApprovalError> {
        if json.len() > MAX_ENVELOPE_JSON_BYTES {
            return Err(ApprovalError::FieldTooLarge {
                field: "envelope_json",
                actual: json.len(),
                limit: MAX_ENVELOPE_JSON_BYTES,
            });
        }
        crate::strict::scan_strict_json("action-envelope", json)?;
        let envelope: Self =
            serde_json::from_str(json).map_err(|error| ApprovalError::MalformedJson {
                artifact: "action-envelope",
                reason: error.to_string(),
            })?;
        envelope.validate()?;
        Ok(envelope)
    }

    /// Check every structural invariant of the envelope.
    ///
    /// Checks run in a fixed order: schema, single-use id, server, tool,
    /// operation, recipient, limits, expected postcondition, then the time
    /// window. Verification calls this before any signature check.
    pub fn validate(&self) -> Result<(), ApprovalError> {
        if self.schema != ACTION_ENVELOPE_SCHEMA {
            return Err(ApprovalError::UnsupportedSchema {
                artifact: "action-envelope",
                expected: ACTION_ENVELOPE_SCHEMA,
                found: truncate_for_error(&self.schema),
            });
        }
        validate_single_use_id("single_use_id", &self.single_use_id)?;
        validate_identifier("server", &self.server)?;
        validate_identifier("tool", &self.tool)?;
        validate_identifier("operation", &self.operation)?;
        if let Some(recipient) = &self.recipient {
            validate_text("recipient", recipient, MAX_RECIPIENT_BYTES, false)?;
        }
        if let Some(limits) = &self.limits {
            if !limits.is_object() {
                return Err(ApprovalError::MalformedField {
                    field: "limits",
                    reason: "must be a JSON object when present".to_string(),
                });
            }
            canonical_encode("limits", limits, MAX_LIMITS_CANONICAL_BYTES)?;
        }
        validate_text(
            "expected_postcondition",
            &self.expected_postcondition,
            MAX_POSTCONDITION_BYTES,
            true,
        )?;
        if self.issued_at_unix < 0 {
            return Err(ApprovalError::MalformedField {
                field: "issued_at_unix",
                reason: "must not be negative".to_string(),
            });
        }
        if self.expires_at_unix <= self.issued_at_unix {
            return Err(ApprovalError::InvalidEnvelopeWindow {
                issued_at_unix: self.issued_at_unix,
                expires_at_unix: self.expires_at_unix,
            });
        }
        // Safe from overflow: issued_at_unix >= 0 and expires_at_unix > issued_at_unix.
        let lifetime = self.expires_at_unix - self.issued_at_unix;
        if lifetime > MAX_ENVELOPE_TTL_SECS {
            return Err(ApprovalError::EnvelopeTtlTooLong {
                actual_secs: lifetime,
                limit_secs: MAX_ENVELOPE_TTL_SECS,
            });
        }
        Ok(())
    }

    /// Validate structural invariants and require `issued_at_unix <= now_unix < expires_at_unix`.
    ///
    /// Verification and authorization gates must call this before accepting an
    /// assertion or consuming an approval. The upper bound is exclusive.
    pub fn validate_at(&self, now_unix: i64) -> Result<(), ApprovalError> {
        self.validate()?;
        if now_unix < self.issued_at_unix {
            return Err(ApprovalError::EnvelopeNotYetValid {
                issued_at_unix: self.issued_at_unix,
                now_unix,
            });
        }
        if now_unix >= self.expires_at_unix {
            return Err(ApprovalError::EnvelopeExpired {
                expires_at_unix: self.expires_at_unix,
                now_unix,
            });
        }
        Ok(())
    }

    /// The canonical envelope body (without domain label), encoded with the
    /// canonical value encoding v1.
    ///
    /// The body is an object with exactly these fourteen keys, each holding
    /// the corresponding field: `schema`, `single_use_id`, `server`, `tool`,
    /// `operation`, `arguments_digest`, `target_state_digest`,
    /// `side_effect_class`, `recipient` (text or `null`), `limits` (canonical
    /// object or `null`), `expected_postcondition`, `policy_digest`,
    /// `issued_at_unix`, `expires_at_unix`. Text values must already be
    /// Unicode NFC (non-NFC envelopes are rejected by `validate`; nothing is
    /// normalized); digests appear as their canonical `sha256:...` strings;
    /// the side-effect class appears as its wire label (`read_only`,
    /// `reversible`, `irreversible`).
    pub fn canonical_body_bytes(&self) -> Result<Vec<u8>, ApprovalError> {
        self.validate()?;
        self.build_canonical_body().map(|body| body.encode())
    }

    /// The exact bytes hashed for the approval digest:
    /// `ASCII("qat-approval.approval-digest/1") || 0x0A || canonical_body_bytes()`.
    pub fn approval_digest_preimage(&self) -> Result<Vec<u8>, ApprovalError> {
        let body = self.canonical_body_bytes()?;
        Ok(domain_message(APPROVAL_DIGEST_DOMAIN, &body))
    }

    /// The deterministic approval digest bound by [`ApprovalTicket`](crate::ApprovalTicket):
    /// `sha256:` + hex(SHA-256(`APPROVAL_DIGEST_DOMAIN || 0x0A || canonical_body_bytes()`)).
    ///
    /// Returns an error if the envelope is malformed; validation runs first.
    pub fn approval_digest(&self) -> Result<Digest, ApprovalError> {
        let body = self.canonical_body_bytes()?;
        Ok(domain_digest(APPROVAL_DIGEST_DOMAIN, &body))
    }

    fn build_canonical_body(&self) -> Result<CValue, ApprovalError> {
        let mut body = BTreeMap::new();
        body.insert("schema".to_string(), CValue::text(&self.schema));
        body.insert(
            "single_use_id".to_string(),
            CValue::text(&self.single_use_id),
        );
        body.insert("server".to_string(), CValue::text(&self.server));
        body.insert("tool".to_string(), CValue::text(&self.tool));
        body.insert("operation".to_string(), CValue::text(&self.operation));
        body.insert(
            "arguments_digest".to_string(),
            CValue::text(self.arguments_digest.as_str()),
        );
        body.insert(
            "target_state_digest".to_string(),
            CValue::text(self.target_state_digest.as_str()),
        );
        body.insert(
            "side_effect_class".to_string(),
            CValue::text(self.side_effect_class.as_str()),
        );
        body.insert(
            "recipient".to_string(),
            match &self.recipient {
                Some(recipient) => CValue::text(recipient),
                None => CValue::Null,
            },
        );
        body.insert(
            "limits".to_string(),
            match &self.limits {
                Some(limits) => CValue::from_json("limits", limits)?,
                None => CValue::Null,
            },
        );
        body.insert(
            "expected_postcondition".to_string(),
            CValue::text(&self.expected_postcondition),
        );
        body.insert(
            "policy_digest".to_string(),
            CValue::text(self.policy_digest.as_str()),
        );
        body.insert(
            "issued_at_unix".to_string(),
            CValue::Int(self.issued_at_unix),
        );
        body.insert(
            "expires_at_unix".to_string(),
            CValue::Int(self.expires_at_unix),
        );
        Ok(CValue::Object(body))
    }
}

/// Generate a fresh single-use id: `ec-` followed by 32 lowercase hex
/// characters (128 bits from the operating system CSPRNG).
pub fn generate_single_use_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    format!("ec-{}", hex::encode(bytes))
}

/// Digest of the exact tool arguments.
///
/// `sha256:` + hex(SHA-256(`"qat-approval.arguments/1" || 0x0A || canonical_encode(arguments)`)).
/// Integers must fit in `i64`; floating-point numbers are rejected (see
/// [`crate::canonical`]).
///
/// This helper takes an already-parsed [`Value`], which may have lost
/// duplicate object keys during parsing. For raw JSON text received over a
/// wire, use [`digest_arguments_json`], which rejects duplicate keys at any
/// depth and non-NFC text before hashing.
pub fn digest_arguments(arguments: &Value) -> Result<Digest, ApprovalError> {
    let encoded = canonical_encode("arguments", arguments, MAX_ARGUMENT_CANONICAL_BYTES)?;
    Ok(domain_digest(ARGUMENTS_DIGEST_DOMAIN, &encoded))
}

/// Digest of the exact tool arguments, parsed strictly from raw JSON text.
///
/// Raw JSON entry point (preferred for wire input): rejects duplicate object
/// keys at any depth ([`ApprovalError::DuplicateJsonKey`]), non-NFC strings
/// and keys ([`ApprovalError::NonCanonicalUnicode`]), floating-point numbers,
/// exponents and `-0` ([`ApprovalError::NonIntegerNumber`]), integers outside
/// `i64`, nesting deeper than [`MAX_JSON_DEPTH`](crate::MAX_JSON_DEPTH), and
/// trailing data. Text larger than [`MAX_ARGUMENT_JSON_BYTES`] is rejected
/// before parsing; the canonical encoding must fit within
/// [`MAX_ARGUMENT_CANONICAL_BYTES`].
///
/// Because non-NFC text is rejected rather than normalized and no duplicate
/// keys can be collapsed, the digest binds exactly the value the JSON text
/// denotes. The gate must still dispatch exactly those canonical bytes; this
/// crate does not see the dispatch.
pub fn digest_arguments_json(arguments_json: &str) -> Result<Digest, ApprovalError> {
    if arguments_json.len() > MAX_ARGUMENT_JSON_BYTES {
        return Err(ApprovalError::FieldTooLarge {
            field: "arguments_json",
            actual: arguments_json.len(),
            limit: MAX_ARGUMENT_JSON_BYTES,
        });
    }
    let encoded = crate::canonical::canonical_encode_json(
        "arguments",
        arguments_json,
        MAX_ARGUMENT_CANONICAL_BYTES,
    )?;
    Ok(domain_digest(ARGUMENTS_DIGEST_DOMAIN, &encoded))
}

/// Digest of a target resource identity and its observed state.
///
/// `target` is a 1..=1024 byte text (no control characters) identifying the
/// resource, such as a file URL, record key, or browser observation id.
/// `state` is any canonicalizable JSON value describing the observed resource
/// state (version, ETag, digest, row revision, ...). The preimage is
/// `"qat-approval.target-state/1" || 0x0A || canonical_encode({"state": state, "target": target})`.
/// `target` must already be Unicode NFC. `state` is an already-parsed value;
/// for raw JSON state text use [`digest_target_state_json`].
pub fn digest_target_state(target: &str, state: &Value) -> Result<Digest, ApprovalError> {
    validate_text("target", target, MAX_TARGET_BYTES, false)?;
    let state_value = CValue::from_json("target_state", state)?;
    let mut body = BTreeMap::new();
    body.insert("state".to_string(), state_value);
    body.insert("target".to_string(), CValue::text(target));
    let encoded = CValue::Object(body).encode();
    if encoded.len() > MAX_TARGET_STATE_CANONICAL_BYTES {
        return Err(ApprovalError::FieldTooLarge {
            field: "target_state",
            actual: encoded.len(),
            limit: MAX_TARGET_STATE_CANONICAL_BYTES,
        });
    }
    Ok(domain_digest(TARGET_STATE_DIGEST_DOMAIN, &encoded))
}

/// Digest of a target resource identity and its observed state, with `state`
/// parsed strictly from raw JSON text.
///
/// Same rules as [`digest_target_state`], plus strict raw JSON parsing of
/// `state_json`: duplicate keys at any depth and non-NFC text are rejected
/// before hashing. `state_json` larger than [`MAX_TARGET_STATE_JSON_BYTES`] is
/// rejected before parsing; the canonical state encoding must fit within
/// [`MAX_TARGET_STATE_CANONICAL_BYTES`].
pub fn digest_target_state_json(target: &str, state_json: &str) -> Result<Digest, ApprovalError> {
    validate_text("target", target, MAX_TARGET_BYTES, false)?;
    if state_json.len() > MAX_TARGET_STATE_JSON_BYTES {
        return Err(ApprovalError::FieldTooLarge {
            field: "target_state_json",
            actual: state_json.len(),
            limit: MAX_TARGET_STATE_JSON_BYTES,
        });
    }
    let state_value = crate::strict::parse_canonical_json("target_state", state_json)?;
    let mut body = BTreeMap::new();
    body.insert("state".to_string(), state_value);
    body.insert("target".to_string(), CValue::text(target));
    let encoded = CValue::Object(body).encode();
    if encoded.len() > MAX_TARGET_STATE_CANONICAL_BYTES {
        return Err(ApprovalError::FieldTooLarge {
            field: "target_state",
            actual: encoded.len(),
            limit: MAX_TARGET_STATE_CANONICAL_BYTES,
        });
    }
    Ok(domain_digest(TARGET_STATE_DIGEST_DOMAIN, &encoded))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn digest(byte: &str) -> Digest {
        Digest::parse(&format!("sha256:{}", byte.repeat(32))).unwrap()
    }

    fn valid_envelope() -> ActionEnvelope {
        ActionEnvelope {
            schema: ACTION_ENVELOPE_SCHEMA.to_string(),
            single_use_id: "ec-0123456789abcdef0123456789abcdef".to_string(),
            server: "mcp://files.example".to_string(),
            tool: "write_file".to_string(),
            operation: "fs.write".to_string(),
            arguments_digest: digest("aa"),
            target_state_digest: digest("bb"),
            side_effect_class: SideEffectClass::Reversible,
            recipient: Some("acct:1234".to_string()),
            limits: Some(json!({"max_bytes": 1024})),
            expected_postcondition: "file content equals payload".to_string(),
            policy_digest: digest("cc"),
            issued_at_unix: 1_800_000_000,
            expires_at_unix: 1_800_000_600,
        }
    }

    #[test]
    fn valid_envelope_passes_and_is_unchanged_by_digest_computation() {
        let envelope = valid_envelope();
        let before = envelope.clone();
        envelope.validate().unwrap();
        let first = envelope.approval_digest().unwrap();
        let second = envelope.approval_digest().unwrap();
        assert_eq!(first, second);
        assert_eq!(envelope, before);
    }

    #[test]
    fn identifier_size_boundaries_are_inclusive() {
        let mut envelope = valid_envelope();
        envelope.server = "s".repeat(128);
        envelope.tool = "t".repeat(128);
        envelope.operation = "o".repeat(128);
        envelope.validate().unwrap();

        envelope.server = "s".repeat(129);
        assert!(matches!(
            envelope.validate().unwrap_err(),
            ApprovalError::FieldTooLarge {
                field: "server",
                actual: 129,
                limit: 128
            }
        ));
    }

    #[test]
    fn single_use_id_boundaries() {
        let mut envelope = valid_envelope();
        envelope.single_use_id = "ec-0123".to_string(); // 7 bytes
        assert!(matches!(
            envelope.validate().unwrap_err(),
            ApprovalError::MalformedField {
                field: "single_use_id",
                ..
            }
        ));
        envelope.single_use_id = format!("a{}", "b".repeat(63)); // 64 bytes
        envelope.validate().unwrap();
        envelope.single_use_id = format!("a{}", "b".repeat(64)); // 65 bytes
        assert!(matches!(
            envelope.validate().unwrap_err(),
            ApprovalError::FieldTooLarge {
                field: "single_use_id",
                actual: 65,
                limit: 64
            }
        ));
    }

    #[test]
    fn text_fields_enforce_size_and_content() {
        let mut envelope = valid_envelope();
        envelope.recipient = Some("r".repeat(512));
        envelope.expected_postcondition = "p".repeat(2048);
        envelope.validate().unwrap();

        envelope.recipient = Some("r".repeat(513));
        assert!(matches!(
            envelope.validate().unwrap_err(),
            ApprovalError::FieldTooLarge {
                field: "recipient",
                actual: 513,
                limit: 512
            }
        ));

        let mut envelope = valid_envelope();
        envelope.expected_postcondition = "p".repeat(2049);
        assert!(matches!(
            envelope.validate().unwrap_err(),
            ApprovalError::FieldTooLarge {
                field: "expected_postcondition",
                actual: 2049,
                limit: 2048
            }
        ));

        let mut envelope = valid_envelope();
        envelope.expected_postcondition = "line 1\nline 2\r\n\tindented".to_string();
        envelope.validate().unwrap();

        envelope.expected_postcondition = "bad\u{0007}bell".to_string();
        assert!(matches!(
            envelope.validate().unwrap_err(),
            ApprovalError::MalformedField {
                field: "expected_postcondition",
                ..
            }
        ));
    }

    #[test]
    fn limits_must_be_a_bounded_integer_object() {
        let mut envelope = valid_envelope();
        envelope.limits = Some(json!([1, 2, 3]));
        assert!(matches!(
            envelope.validate().unwrap_err(),
            ApprovalError::MalformedField {
                field: "limits",
                ..
            }
        ));

        envelope.limits = Some(json!({"rate": 0.5}));
        assert!(matches!(
            envelope.validate().unwrap_err(),
            ApprovalError::NonIntegerNumber {
                field: "limits",
                ..
            }
        ));

        envelope.limits = Some(json!({"blob": "x".repeat(5000)}));
        assert!(matches!(
            envelope.validate().unwrap_err(),
            ApprovalError::FieldTooLarge {
                field: "limits",
                ..
            }
        ));

        envelope.limits = Some(json!({"max_amount_minor": 125_000, "max_calls": 1}));
        envelope.validate().unwrap();
    }

    #[test]
    fn time_window_limits_are_enforced() {
        let mut envelope = valid_envelope();
        envelope.issued_at_unix = 1_800_000_000;
        envelope.expires_at_unix = 1_800_000_000 + MAX_ENVELOPE_TTL_SECS;
        envelope.validate().unwrap();

        envelope.expires_at_unix += 1;
        assert!(matches!(
            envelope.validate().unwrap_err(),
            ApprovalError::EnvelopeTtlTooLong {
                actual_secs: 86_401,
                limit_secs: 86_400
            }
        ));

        envelope.expires_at_unix = 1_800_000_000;
        assert!(matches!(
            envelope.validate().unwrap_err(),
            ApprovalError::InvalidEnvelopeWindow { .. }
        ));

        envelope.expires_at_unix = 1_799_999_999;
        assert!(matches!(
            envelope.validate().unwrap_err(),
            ApprovalError::InvalidEnvelopeWindow { .. }
        ));

        envelope.issued_at_unix = -1;
        envelope.expires_at_unix = 10;
        assert!(matches!(
            envelope.validate().unwrap_err(),
            ApprovalError::MalformedField {
                field: "issued_at_unix",
                ..
            }
        ));

        // Huge timestamps must not overflow the lifetime computation.
        envelope.issued_at_unix = 0;
        envelope.expires_at_unix = i64::MAX;
        assert!(matches!(
            envelope.validate().unwrap_err(),
            ApprovalError::EnvelopeTtlTooLong {
                actual_secs: i64::MAX,
                ..
            }
        ));
    }

    #[test]
    fn schema_mismatch_is_rejected_with_truncated_echo() {
        let mut envelope = valid_envelope();
        envelope.schema = "qat-approval.action-envelope/2".to_string();
        let error = envelope.validate().unwrap_err();
        match error {
            ApprovalError::UnsupportedSchema {
                artifact, found, ..
            } => {
                assert_eq!(artifact, "action-envelope");
                assert_eq!(found, "qat-approval.action-envelope/2");
            }
            other => panic!("unexpected error: {other:?}"),
        }

        envelope.schema = "x".repeat(1000);
        let error = envelope.validate().unwrap_err();
        assert!(
            matches!(error, ApprovalError::UnsupportedSchema { ref found, .. } if found.chars().count() <= 97),
            "schema echo must be truncated: {error:?}"
        );
    }
}
