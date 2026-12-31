//! Signed single-use [`ApprovalTicket`]s.
//!
//! A ticket is an approver's Ed25519 signature over one exact
//! [`ActionEnvelope`] digest plus the approval-instance nonce and validity
//! window. The signature covers the domain-separated canonical encoding of
//! the ticket body (everything except `signature`):
//!
//! ```text
//! body   := canonical_object({
//!             "schema", "single_use_id", "approval_digest", "nonce",
//!             "issued_at_unix", "expires_at_unix"
//!           })
//! bytes  := ASCII("qat-approval.ticket-signature/1") || 0x0A || body
//! sig    := Ed25519(signing_key, bytes), encoded as 128 lowercase hex characters
//! ```
//!
//! Verification uses `verify_strict` (rejecting non-canonical or malleable
//! signatures). The ticket does not carry the approver's public key; the
//! verifier must pin the expected [`VerifyingKey`] out of band.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::canonical::{domain_message, CValue};
use crate::digest::Digest;
use crate::envelope::ActionEnvelope;
use crate::error::ApprovalError;
use crate::limits::{ED25519_SIGNATURE_BYTES, ED25519_SIGNATURE_HEX_LEN, MAX_TICKET_JSON_BYTES};
use crate::validate::{truncate_for_error, validate_nonce, validate_single_use_id};
use crate::{APPROVAL_TICKET_SCHEMA, TICKET_SIGNATURE_DOMAIN};

/// An approver's signature binding one envelope digest, nonce, and expiry.
///
/// All fields except `signature` are covered by the Ed25519 signature. A
/// ticket alone is bearer evidence; single use is enforced only when it is
/// redeemed through [`crate::verify_and_consume`] with a
/// [`SingleUseRegistry`](crate::SingleUseRegistry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalTicket {
    /// Ticket schema version; must be [`APPROVAL_TICKET_SCHEMA`].
    pub schema: String,
    /// Single-use id copied from the approved envelope.
    pub single_use_id: String,
    /// Digest of the exact approved envelope.
    pub approval_digest: Digest,
    /// Caller-generated approval-instance nonce (16..=128 ASCII bytes from `[A-Za-z0-9_-]`).
    pub nonce: String,
    /// Ticket issue time in Unix seconds (non-negative).
    pub issued_at_unix: i64,
    /// Ticket expiry in Unix seconds (exclusive); must not exceed the envelope expiry.
    pub expires_at_unix: i64,
    /// Lowercase hex Ed25519 signature over [`ApprovalTicket::signing_bytes`].
    pub signature: String,
}

impl ApprovalTicket {
    /// Parse a ticket from its JSON transport form and validate it.
    ///
    /// The raw JSON text is scanned strictly first: duplicate object keys at
    /// any depth are rejected with [`ApprovalError::DuplicateJsonKey`],
    /// non-NFC strings or keys with [`ApprovalError::NonCanonicalUnicode`],
    /// and trailing data or syntax errors with
    /// [`ApprovalError::MalformedJson`]. Input larger than
    /// [`MAX_TICKET_JSON_BYTES`], unknown or missing fields, malformed
    /// digests, and any field that fails [`ApprovalTicket::validate`] are
    /// also rejected.
    pub fn from_json(json: &str) -> Result<Self, ApprovalError> {
        if json.len() > MAX_TICKET_JSON_BYTES {
            return Err(ApprovalError::FieldTooLarge {
                field: "ticket_json",
                actual: json.len(),
                limit: MAX_TICKET_JSON_BYTES,
            });
        }
        crate::strict::scan_strict_json("approval-ticket", json)?;
        let ticket: Self =
            serde_json::from_str(json).map_err(|error| ApprovalError::MalformedJson {
                artifact: "approval-ticket",
                reason: error.to_string(),
            })?;
        ticket.validate()?;
        Ok(ticket)
    }

    /// Sign a fresh ticket for `envelope`.
    ///
    /// `nonce` should be generated with [`generate_nonce`] and bound to the
    /// approval request the approver is answering. `issued_at_unix` and
    /// `expires_at_unix` define the half-open validity window
    /// `[issued_at_unix, expires_at_unix)`; the expiry must not exceed the
    /// envelope's expiry and both timestamps must be non-negative.
    ///
    /// # Errors
    ///
    /// Returns an error if the envelope is invalid, the nonce is malformed,
    /// the window is inverted, or the ticket would outlive the envelope.
    pub fn sign(
        signing_key: &SigningKey,
        envelope: &ActionEnvelope,
        nonce: &str,
        issued_at_unix: i64,
        expires_at_unix: i64,
    ) -> Result<Self, ApprovalError> {
        envelope.validate()?;
        validate_nonce("nonce", nonce)?;
        if issued_at_unix < 0 {
            return Err(ApprovalError::MalformedField {
                field: "issued_at_unix",
                reason: "must not be negative".to_string(),
            });
        }
        if expires_at_unix <= issued_at_unix {
            return Err(ApprovalError::InvalidTicketWindow {
                issued_at_unix,
                expires_at_unix,
            });
        }
        if expires_at_unix > envelope.expires_at_unix {
            return Err(ApprovalError::TicketOutlivesEnvelope {
                ticket_expires_at_unix: expires_at_unix,
                envelope_expires_at_unix: envelope.expires_at_unix,
            });
        }
        let approval_digest = envelope.approval_digest()?;
        let mut ticket = Self {
            schema: APPROVAL_TICKET_SCHEMA.to_string(),
            single_use_id: envelope.single_use_id.clone(),
            approval_digest,
            nonce: nonce.to_string(),
            issued_at_unix,
            expires_at_unix,
            signature: String::new(),
        };
        let signing_bytes = ticket.signing_bytes()?;
        let signature = signing_key.sign(&signing_bytes);
        ticket.signature = hex::encode(signature.to_bytes());
        Ok(ticket)
    }

    /// Validate schema, field formats, the time window, and the signature's
    /// textual form. Cryptographic verification is
    /// [`ApprovalTicket::verify_signature`].
    pub fn validate(&self) -> Result<(), ApprovalError> {
        self.validate_structure()?;
        self.validate_signature_format()
    }

    /// Validate schema, single-use id, nonce, and the ticket time window.
    pub(crate) fn validate_structure(&self) -> Result<(), ApprovalError> {
        if self.schema != APPROVAL_TICKET_SCHEMA {
            return Err(ApprovalError::UnsupportedSchema {
                artifact: "approval-ticket",
                expected: APPROVAL_TICKET_SCHEMA,
                found: truncate_for_error(&self.schema),
            });
        }
        validate_single_use_id("single_use_id", &self.single_use_id)?;
        validate_nonce("nonce", &self.nonce)?;
        if self.issued_at_unix < 0 {
            return Err(ApprovalError::MalformedField {
                field: "issued_at_unix",
                reason: "must not be negative".to_string(),
            });
        }
        if self.expires_at_unix <= self.issued_at_unix {
            return Err(ApprovalError::InvalidTicketWindow {
                issued_at_unix: self.issued_at_unix,
                expires_at_unix: self.expires_at_unix,
            });
        }
        Ok(())
    }

    /// Check that `signature` is exactly 128 lowercase hex characters.
    pub(crate) fn validate_signature_format(&self) -> Result<(), ApprovalError> {
        if self.signature.len() > ED25519_SIGNATURE_HEX_LEN {
            return Err(ApprovalError::FieldTooLarge {
                field: "signature",
                actual: self.signature.len(),
                limit: ED25519_SIGNATURE_HEX_LEN,
            });
        }
        if self.signature.len() != ED25519_SIGNATURE_HEX_LEN {
            return Err(ApprovalError::MalformedField {
                field: "signature",
                reason: format!(
                    "must be exactly {ED25519_SIGNATURE_HEX_LEN} lowercase hex characters \
                     ({ED25519_SIGNATURE_BYTES}-byte Ed25519 signature)"
                ),
            });
        }
        if !self
            .signature
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ApprovalError::MalformedField {
                field: "signature",
                reason: "must be lowercase hex (characters 0-9 and a-f only)".to_string(),
            });
        }
        Ok(())
    }

    /// The canonical ticket body (without domain label, without `signature`).
    pub fn signing_payload(&self) -> Result<Vec<u8>, ApprovalError> {
        self.validate_structure()?;
        let mut body = BTreeMap::new();
        body.insert("schema".to_string(), CValue::text(&self.schema));
        body.insert(
            "single_use_id".to_string(),
            CValue::text(&self.single_use_id),
        );
        body.insert(
            "approval_digest".to_string(),
            CValue::text(self.approval_digest.as_str()),
        );
        body.insert("nonce".to_string(), CValue::text(&self.nonce));
        body.insert(
            "issued_at_unix".to_string(),
            CValue::Int(self.issued_at_unix),
        );
        body.insert(
            "expires_at_unix".to_string(),
            CValue::Int(self.expires_at_unix),
        );
        Ok(CValue::Object(body).encode())
    }

    /// The exact bytes the Ed25519 signature covers:
    /// `ASCII("qat-approval.ticket-signature/1") || 0x0A || signing_payload()`.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ApprovalError> {
        let payload = self.signing_payload()?;
        Ok(domain_message(TICKET_SIGNATURE_DOMAIN, &payload))
    }

    /// Verify the Ed25519 signature over [`ApprovalTicket::signing_bytes`]
    /// with the pinned approver key, using strict verification.
    ///
    /// This checks authenticity and integrity of the ticket's own fields; it
    /// does not compare the ticket against an envelope, check expiry, or
    /// consume the single-use id. Use [`crate::verify_ticket`] or
    /// [`crate::verify_and_consume`] for full verification.
    pub fn verify_signature(&self, verifying_key: &VerifyingKey) -> Result<(), ApprovalError> {
        let signing_bytes = self.signing_bytes()?;
        self.validate_signature_format()?;
        let signature_bytes =
            hex::decode(&self.signature).map_err(|_| ApprovalError::InvalidSignature)?;
        let signature =
            Signature::from_slice(&signature_bytes).map_err(|_| ApprovalError::InvalidSignature)?;
        verifying_key
            .verify_strict(&signing_bytes, &signature)
            .map_err(|_| ApprovalError::InvalidSignature)
    }
}

/// Generate a fresh approval nonce: 32 lowercase hex characters (128 bits
/// from the operating system CSPRNG).
pub fn generate_nonce() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Lowercase hex encoding of an Ed25519 verifying key (64 hex characters).
pub fn verifying_key_hex(verifying_key: &VerifyingKey) -> String {
    hex::encode(verifying_key.to_bytes())
}

/// Parse an Ed25519 verifying key from 64 hex characters (case-insensitive).
///
/// # Errors
///
/// Returns [`ApprovalError::InvalidPublicKey`] if the text is not 32 bytes of
/// hex or not a valid Ed25519 point.
pub fn parse_verifying_key_hex(text: &str) -> Result<VerifyingKey, ApprovalError> {
    let bytes = hex::decode(text).map_err(|_| ApprovalError::InvalidPublicKey)?;
    let array: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| ApprovalError::InvalidPublicKey)?;
    VerifyingKey::from_bytes(&array).map_err(|_| ApprovalError::InvalidPublicKey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::SideEffectClass;
    use crate::ACTION_ENVELOPE_SCHEMA;
    use serde_json::json;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn digest(byte: &str) -> Digest {
        Digest::parse(&format!("sha256:{}", byte.repeat(32))).unwrap()
    }

    fn envelope() -> ActionEnvelope {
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

    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn signed_ticket_verifies_and_binds_the_envelope_digest() {
        let signing_key = key(1);
        let envelope = envelope();
        let ticket =
            ApprovalTicket::sign(&signing_key, &envelope, NONCE, 1_800_000_010, 1_800_000_310)
                .unwrap();

        assert_eq!(ticket.schema, APPROVAL_TICKET_SCHEMA);
        assert_eq!(ticket.single_use_id, envelope.single_use_id);
        assert_eq!(ticket.approval_digest, envelope.approval_digest().unwrap());
        assert_eq!(ticket.nonce, NONCE);
        assert_eq!(ticket.signature.len(), 128);
        ticket.validate().unwrap();
        ticket
            .verify_signature(&signing_key.verifying_key())
            .unwrap();

        // A different pinned key must not verify.
        let error = ticket
            .verify_signature(&key(2).verifying_key())
            .unwrap_err();
        assert_eq!(error, ApprovalError::InvalidSignature);
    }

    #[test]
    fn signing_bytes_are_domain_separated() {
        let signing_key = key(1);
        let ticket = ApprovalTicket::sign(
            &signing_key,
            &envelope(),
            NONCE,
            1_800_000_010,
            1_800_000_310,
        )
        .unwrap();
        let payload = ticket.signing_payload().unwrap();
        let bytes = ticket.signing_bytes().unwrap();
        let mut expected = format!("{TICKET_SIGNATURE_DOMAIN}\n").into_bytes();
        expected.extend_from_slice(&payload);
        assert_eq!(bytes, expected);
        assert!(!bytes.starts_with(&payload));
    }

    #[test]
    fn every_ticket_field_except_signature_changes_the_payload() {
        let signing_key = key(1);
        let base = ApprovalTicket::sign(
            &signing_key,
            &envelope(),
            NONCE,
            1_800_000_010,
            1_800_000_310,
        )
        .unwrap();
        let base_payload = base.signing_payload().unwrap();

        let mut different_nonce = base.clone();
        different_nonce.nonce = "fedcba9876543210fedcba9876543210".to_string();
        assert_ne!(different_nonce.signing_payload().unwrap(), base_payload);

        let mut different_id = base.clone();
        different_id.single_use_id = "ec-ffffffffffffffffffffffffffffffff".to_string();
        assert_ne!(different_id.signing_payload().unwrap(), base_payload);

        let mut different_digest = base.clone();
        different_digest.approval_digest = digest("dd");
        assert_ne!(different_digest.signing_payload().unwrap(), base_payload);

        let mut different_issued = base.clone();
        different_issued.issued_at_unix += 1;
        assert_ne!(different_issued.signing_payload().unwrap(), base_payload);

        let mut different_expires = base.clone();
        different_expires.expires_at_unix -= 1;
        assert_ne!(different_expires.signing_payload().unwrap(), base_payload);
    }

    #[test]
    fn tampering_with_signed_fields_fails_verification() {
        let signing_key = key(1);
        let base = ApprovalTicket::sign(
            &signing_key,
            &envelope(),
            NONCE,
            1_800_000_010,
            1_800_000_310,
        )
        .unwrap();
        let verifying_key = signing_key.verifying_key();

        let mut nonce = base.clone();
        nonce.nonce = "fedcba9876543210fedcba9876543210".to_string();
        assert_eq!(
            nonce.verify_signature(&verifying_key).unwrap_err(),
            ApprovalError::InvalidSignature
        );

        let mut id = base.clone();
        id.single_use_id = "ec-ffffffffffffffffffffffffffffffff".to_string();
        assert_eq!(
            id.verify_signature(&verifying_key).unwrap_err(),
            ApprovalError::InvalidSignature
        );

        let mut digest_field = base.clone();
        digest_field.approval_digest = digest("dd");
        assert_eq!(
            digest_field.verify_signature(&verifying_key).unwrap_err(),
            ApprovalError::InvalidSignature
        );

        let mut issued = base.clone();
        issued.issued_at_unix += 1;
        assert_eq!(
            issued.verify_signature(&verifying_key).unwrap_err(),
            ApprovalError::InvalidSignature
        );

        let mut expires = base.clone();
        expires.expires_at_unix -= 1;
        assert_eq!(
            expires.verify_signature(&verifying_key).unwrap_err(),
            ApprovalError::InvalidSignature
        );

        let mut schema = base.clone();
        schema.schema = "qat-approval.ticket/2".to_string();
        assert!(matches!(
            schema.verify_signature(&verifying_key).unwrap_err(),
            ApprovalError::UnsupportedSchema {
                artifact: "approval-ticket",
                ..
            }
        ));

        let mut signature = base.clone();
        let mut bytes = signature.signature.into_bytes();
        bytes[0] = if bytes[0] == b'0' { b'1' } else { b'0' };
        signature.signature = String::from_utf8(bytes).unwrap();
        assert_eq!(
            signature.verify_signature(&verifying_key).unwrap_err(),
            ApprovalError::InvalidSignature
        );
    }

    #[test]
    fn signature_format_is_validated_before_crypto() {
        let signing_key = key(1);
        let base = ApprovalTicket::sign(
            &signing_key,
            &envelope(),
            NONCE,
            1_800_000_010,
            1_800_000_310,
        )
        .unwrap();

        let mut short = base.clone();
        short.signature = "ab".repeat(63);
        assert!(matches!(
            short.validate().unwrap_err(),
            ApprovalError::MalformedField {
                field: "signature",
                ..
            }
        ));

        let mut long = base.clone();
        long.signature = "ab".repeat(65);
        assert!(matches!(
            long.validate().unwrap_err(),
            ApprovalError::FieldTooLarge {
                field: "signature",
                actual: 130,
                limit: 128
            }
        ));

        let mut uppercase = base.clone();
        uppercase.signature = "AB".repeat(64);
        assert!(matches!(
            uppercase.validate().unwrap_err(),
            ApprovalError::MalformedField {
                field: "signature",
                ..
            }
        ));

        let mut non_hex = base.clone();
        non_hex.signature = format!("{}zz", "ab".repeat(63));
        assert!(matches!(
            non_hex.validate().unwrap_err(),
            ApprovalError::MalformedField {
                field: "signature",
                ..
            }
        ));
    }

    #[test]
    fn sign_rejects_bad_windows_and_malformed_nonce() {
        let signing_key = key(1);
        let envelope = envelope();

        assert!(matches!(
            ApprovalTicket::sign(
                &signing_key,
                &envelope,
                "short",
                1_800_000_010,
                1_800_000_020
            )
            .unwrap_err(),
            ApprovalError::MalformedField { field: "nonce", .. }
        ));
        assert!(matches!(
            ApprovalTicket::sign(&signing_key, &envelope, NONCE, 1_800_000_010, 1_800_000_010)
                .unwrap_err(),
            ApprovalError::InvalidTicketWindow { .. }
        ));
        assert!(matches!(
            ApprovalTicket::sign(&signing_key, &envelope, NONCE, 1_800_000_010, 1_800_000_601)
                .unwrap_err(),
            ApprovalError::TicketOutlivesEnvelope {
                ticket_expires_at_unix: 1_800_000_601,
                envelope_expires_at_unix: 1_800_000_600
            }
        ));
        assert!(matches!(
            ApprovalTicket::sign(&signing_key, &envelope, NONCE, -1, 1_800_000_020).unwrap_err(),
            ApprovalError::MalformedField {
                field: "issued_at_unix",
                ..
            }
        ));

        // Expiring exactly with the envelope is allowed.
        let ticket =
            ApprovalTicket::sign(&signing_key, &envelope, NONCE, 1_800_000_010, 1_800_000_600)
                .unwrap();
        assert_eq!(ticket.expires_at_unix, envelope.expires_at_unix);
    }

    #[test]
    fn generated_ids_and_nonces_are_well_formed_and_distinct() {
        let first = crate::generate_single_use_id();
        let second = crate::generate_single_use_id();
        assert!(first.starts_with("ec-"));
        assert_eq!(first.len(), 35);
        assert_ne!(first, second);
        validate_single_use_id("single_use_id", &first).unwrap();

        let nonce_a = generate_nonce();
        let nonce_b = generate_nonce();
        assert_eq!(nonce_a.len(), 32);
        assert_ne!(nonce_a, nonce_b);
        validate_nonce("nonce", &nonce_a).unwrap();
    }

    #[test]
    fn verifying_key_hex_round_trips_and_rejects_garbage() {
        let signing_key = key(9);
        let hex_key = verifying_key_hex(&signing_key.verifying_key());
        assert_eq!(hex_key.len(), 64);
        assert_eq!(
            parse_verifying_key_hex(&hex_key).unwrap(),
            signing_key.verifying_key()
        );
        assert!(parse_verifying_key_hex(&"00".repeat(31)).is_err());
        assert!(parse_verifying_key_hex("not-hex").is_err());
        assert!(parse_verifying_key_hex(&"zz".repeat(32)).is_err());
    }
}
