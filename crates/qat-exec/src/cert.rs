//! Ed25519 decision certificates and the canonical capability request hash.
//!
//! A decision certificate is a small JSON document. Its Ed25519 signature
//! covers a domain-separated, deterministic JSON body containing every field
//! except `signature`:
//!
//! ```text
//! b"qat-exec.decision.v1\0" ||
//!     {"version":"qat-exec.decision.v1","cert_id":...,"request_hash":...,
//!      "allowed_actions":[...],"not_before_us":...,"expires_at_us":...,
//!      "issuer_public_key":"<64 lowercase hex>"}
//! ```
//!
//! `request_hash` is the lowercase hex BLAKE3 digest of
//!
//! ```text
//! b"qat-exec.capability-request.v1\0" ||
//!     {"action":"<action>","arg":<i64>,"module_sha256":"<64 lowercase hex>"}
//! ```
//!
//! The object has exactly those three fields in that order. The request hash
//! therefore binds an approval to the exact module (SHA-256 of the module
//! bytes), the capability action, and its integer argument. The same
//! certificate cannot be replayed for another module, another capability, or a
//! different argument.
//!
//! Timestamps are Unix microseconds. Validity is the half-open interval
//! `not_before_us <= now_us < expires_at_us`.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ExecError;

/// Version string carried by every decision certificate and its signing domain.
pub const CERT_VERSION: &str = "qat-exec.decision.v1";

const CERT_SIGNING_DOMAIN: &[u8] = b"qat-exec.decision.v1\0";
const REQUEST_HASH_DOMAIN: &[u8] = b"qat-exec.capability-request.v1\0";

/// A signed authorization decision for one module + capability request.
///
/// The certificate is *not* self-authenticating: a verifier must supply a
/// pinned issuer public key out of band. The `issuer_public_key` field names
/// the key that produced `signature`; it is only trusted when it equals the
/// pinned key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionCertificate {
    /// Certificate format version; must equal [`CERT_VERSION`].
    pub version: String,
    /// Caller-chosen identifier (echoed in the certificate, not an input to
    /// authorization).
    pub cert_id: String,
    /// Lowercase hex BLAKE3 of the canonical capability request (see
    /// [`capability_request_hash`]).
    pub request_hash: String,
    /// Capability actions this certificate's scope covers (exact names, no
    /// wildcards). The requested action must appear here.
    pub allowed_actions: Vec<String>,
    /// First instant (inclusive) at which the certificate is valid, Unix us.
    pub not_before_us: i64,
    /// Instant (exclusive) at which the certificate expires, Unix us.
    pub expires_at_us: i64,
    /// Lowercase hex Ed25519 public key of the issuer.
    pub issuer_public_key: String,
    /// Lowercase hex Ed25519 signature over [`DecisionCertificate::signing_payload`].
    pub signature: String,
}

#[derive(Serialize)]
struct DecisionSigningBody<'a> {
    version: &'a str,
    cert_id: &'a str,
    request_hash: &'a str,
    allowed_actions: &'a [String],
    not_before_us: i64,
    expires_at_us: i64,
    issuer_public_key: &'a str,
}

#[derive(Serialize)]
struct CapabilityRequestBody<'a> {
    action: &'a str,
    arg: i64,
    module_sha256: &'a str,
}

fn is_lower_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl DecisionCertificate {
    /// Deterministic, domain-separated byte preimage covered by `signature`.
    ///
    /// It is the domain label followed by the compact JSON serialization of
    /// the certificate fields **except** `signature`, in declaration order:
    /// `version`, `cert_id`, `request_hash`, `allowed_actions`,
    /// `not_before_us`, `expires_at_us`, `issuer_public_key`.
    pub fn signing_payload(&self) -> Result<Vec<u8>, ExecError> {
        let body = DecisionSigningBody {
            version: &self.version,
            cert_id: &self.cert_id,
            request_hash: &self.request_hash,
            allowed_actions: &self.allowed_actions,
            not_before_us: self.not_before_us,
            expires_at_us: self.expires_at_us,
            issuer_public_key: &self.issuer_public_key,
        };
        let json = serde_json::to_vec(&body)?;
        let mut payload = Vec::with_capacity(CERT_SIGNING_DOMAIN.len() + json.len());
        payload.extend_from_slice(CERT_SIGNING_DOMAIN);
        payload.extend_from_slice(&json);
        Ok(payload)
    }

    /// Reject structurally invalid certificates before any cryptographic work.
    ///
    /// This checks field shapes and the version tag; it does not verify the
    /// signature or the time window (see [`crate::CapabilityGate`]).
    pub fn validate_shape(&self) -> Result<(), String> {
        if self.version != CERT_VERSION {
            return Err(format!(
                "unsupported certificate version {:?}; expected {CERT_VERSION:?}",
                self.version
            ));
        }
        if self.cert_id.trim().is_empty() || self.cert_id.len() > 256 {
            return Err("cert_id must be 1..=256 bytes and not blank".to_string());
        }
        if !is_lower_hex(&self.request_hash, 64) {
            return Err("request_hash must be 64 lowercase hex characters".to_string());
        }
        if self.allowed_actions.is_empty() {
            return Err("allowed_actions is empty; the certificate authorizes nothing".to_string());
        }
        if self
            .allowed_actions
            .iter()
            .any(|action| action.trim().is_empty() || action.len() > 128)
        {
            return Err(
                "allowed_actions entries must be 1..=128 bytes and not blank (no wildcards)"
                    .to_string(),
            );
        }
        if self.expires_at_us <= self.not_before_us {
            return Err("expires_at_us must be greater than not_before_us".to_string());
        }
        if !is_lower_hex(&self.issuer_public_key, 64) {
            return Err("issuer_public_key must be 64 lowercase hex characters".to_string());
        }
        if !is_lower_hex(&self.signature, 128) {
            return Err("signature must be 128 lowercase hex characters".to_string());
        }
        Ok(())
    }

    /// Verify `signature` against a pinned issuer key.
    ///
    /// Fails when the certificate names a different issuer, when the signature
    /// does not verify strictly over [`Self::signing_payload`], or when any
    /// field is malformed. Does not check the time window or the action scope.
    pub fn verify_signature(&self, trusted_issuer: &VerifyingKey) -> Result<(), String> {
        let expected_issuer = hex::encode(trusted_issuer.to_bytes());
        if self.issuer_public_key != expected_issuer {
            return Err(
                "certificate issuer_public_key does not match the pinned issuer key".to_string(),
            );
        }
        self.validate_shape()?;
        let signature_bytes =
            hex::decode(&self.signature).map_err(|_| "signature is not hex".to_string())?;
        let signature = Signature::from_slice(&signature_bytes)
            .map_err(|_| "signature is not a 64-byte Ed25519 signature".to_string())?;
        let payload = self.signing_payload().map_err(|error| error.to_string())?;
        trusted_issuer
            .verify_strict(&payload, &signature)
            .map_err(|error| format!("Ed25519 signature does not verify: {error}"))
    }

    /// Sign a certificate with an issuer key.
    ///
    /// `request_hash` is the output of [`capability_request_hash`] for the
    /// module, action and argument being approved. `allowed_actions` is the
    /// exact action scope. The returned value has a populated `signature`.
    pub fn sign(
        signing_key: &SigningKey,
        cert_id: impl Into<String>,
        request_hash: impl Into<String>,
        allowed_actions: Vec<String>,
        not_before_us: i64,
        expires_at_us: i64,
    ) -> Result<Self, ExecError> {
        let mut certificate = Self {
            version: CERT_VERSION.to_string(),
            cert_id: cert_id.into(),
            request_hash: request_hash.into(),
            allowed_actions,
            not_before_us,
            expires_at_us,
            issuer_public_key: hex::encode(signing_key.verifying_key().to_bytes()),
            // Placeholder so `validate_shape` can run before signing; the
            // signing payload excludes `signature` and it is replaced below.
            signature: "0".repeat(128),
        };
        certificate
            .validate_shape()
            .map_err(ExecError::InvalidArgument)?;
        let payload = certificate.signing_payload()?;
        let signature: Signature = signing_key.sign(&payload);
        certificate.signature = hex::encode(signature.to_bytes());
        Ok(certificate)
    }
}

/// SHA-256 of the Wasm module bytes, as 64 lowercase hex characters.
pub fn module_sha256_hex(wasm: &[u8]) -> String {
    hex::encode(Sha256::digest(wasm))
}

/// Canonical capability request hash bound by a certificate's `request_hash`.
///
/// Preimage: `b"qat-exec.capability-request.v1\0"` followed by the compact
/// JSON object `{"action":...,"arg":<i64>,"module_sha256":"<64 lowercase hex>"}`
/// with exactly those fields in that order. Returns lowercase hex BLAKE3.
pub fn capability_request_hash(
    module_sha256: &str,
    action: &str,
    arg: i64,
) -> Result<String, ExecError> {
    if !is_lower_hex(module_sha256, 64) {
        return Err(ExecError::InvalidArgument(
            "module_sha256 must be 64 lowercase hex characters".to_string(),
        ));
    }
    let body = serde_json::to_vec(&CapabilityRequestBody {
        action,
        arg,
        module_sha256,
    })?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(REQUEST_HASH_DOMAIN);
    hasher.update(&body);
    Ok(hasher.finalize().to_hex().to_string())
}

/// Parse a 32-byte Ed25519 seed from 64 hex characters (whitespace ignored).
pub fn parse_signing_key_hex(text: &str) -> Result<SigningKey, ExecError> {
    let bytes = hex::decode(text.trim())
        .map_err(|_| ExecError::InvalidArgument("Ed25519 seed is not hex".to_string()))?;
    let seed: [u8; 32] = bytes.try_into().map_err(|_| {
        ExecError::InvalidArgument("Ed25519 seed must be 32 bytes (64 hex characters)".to_string())
    })?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Parse a 32-byte Ed25519 public key from 64 hex characters (whitespace ignored).
pub fn parse_verifying_key_hex(text: &str) -> Result<VerifyingKey, ExecError> {
    let bytes = hex::decode(text.trim())
        .map_err(|_| ExecError::InvalidArgument("Ed25519 public key is not hex".to_string()))?;
    let key: [u8; 32] = bytes.try_into().map_err(|_| {
        ExecError::InvalidArgument(
            "Ed25519 public key must be 32 bytes (64 hex characters)".to_string(),
        )
    })?;
    VerifyingKey::from_bytes(&key)
        .map_err(|error| ExecError::InvalidArgument(format!("invalid Ed25519 public key: {error}")))
}
