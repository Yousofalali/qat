//! The capability gate: decides whether one gated host call is authorized by
//! the pinned issuer key and the supplied decision certificate.
//!
//! The gate is **default deny**. Without a certificate, without a pinned
//! issuer key, with a bad signature, outside the validity window, outside the
//! `allowed_actions` scope, or with a `request_hash` that does not match the
//! exact module/action/arg, the decision is a negative [`DenyCode`].

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::cert::{capability_request_hash, DecisionCertificate};

/// Why a gated capability call was denied.
///
/// The numeric value is returned to the guest as a negative `i32`/`i64`, so
/// the guest can tell "denied" from a legitimate positive capability value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(i32)]
pub enum DenyCode {
    /// No `--cert` was supplied to the run.
    MissingCert = -1,
    /// The certificate file was not valid JSON, had unknown/missing fields, or
    /// failed structural validation.
    InvalidCert = -2,
    /// No issuer key was pinned, or the certificate names a different issuer.
    UntrustedIssuer = -3,
    /// The Ed25519 signature did not verify over the canonical payload.
    BadSignature = -4,
    /// `now_us >= expires_at_us`.
    Expired = -5,
    /// `now_us < not_before_us`.
    NotYetValid = -6,
    /// The requested action is not in the certificate's `allowed_actions`.
    ActionNotAllowed = -7,
    /// The certificate's `request_hash` does not match this module + action + arg.
    RequestHashMismatch = -8,
}

impl DenyCode {
    /// The negative integer returned to the guest.
    pub fn as_i32(self) -> i32 {
        self as i32
    }

    /// Stable snake_case label used in reports.
    pub fn label(self) -> &'static str {
        match self {
            DenyCode::MissingCert => "missing_cert",
            DenyCode::InvalidCert => "invalid_cert",
            DenyCode::UntrustedIssuer => "untrusted_issuer",
            DenyCode::BadSignature => "bad_signature",
            DenyCode::Expired => "expired",
            DenyCode::NotYetValid => "not_yet_valid",
            DenyCode::ActionNotAllowed => "action_not_allowed",
            DenyCode::RequestHashMismatch => "request_hash_mismatch",
        }
    }
}

enum CertState {
    Missing,
    Invalid(DenyCode),
    Valid(DecisionCertificate),
}

/// Verifies certificates against one pinned issuer key and one module hash.
///
/// `now_us` is fixed when the gate is constructed (run start). Expiry is
/// therefore evaluated against the run-start clock, not per host call.
pub struct CapabilityGate {
    trusted_issuer: Option<VerifyingKey>,
    cert: CertState,
    module_sha256: String,
    now_us: i64,
}

impl CapabilityGate {
    /// Build a gate.
    ///
    /// * `trusted_issuer` is the pinned Ed25519 issuer key, or `None` when no
    ///   trust anchor was supplied (every call is then denied).
    /// * `cert_json` is the raw certificate file content, or `None` when no
    ///   certificate was supplied.
    /// * `module_sha256` is the lowercase hex SHA-256 of the module bytes.
    /// * `now_us` is the run-start Unix time in microseconds.
    ///
    /// Certificate parsing errors are captured as [`DenyCode::InvalidCert`] so
    /// the guest still runs and receives the denial code when it calls a gated
    /// capability.
    pub fn new(
        trusted_issuer: Option<VerifyingKey>,
        cert_json: Option<&[u8]>,
        module_sha256: impl Into<String>,
        now_us: i64,
    ) -> Self {
        let cert = match cert_json {
            None => CertState::Missing,
            Some(bytes) => match serde_json::from_slice::<DecisionCertificate>(bytes) {
                Ok(certificate) => match certificate.validate_shape() {
                    Ok(()) => CertState::Valid(certificate),
                    Err(_) => CertState::Invalid(DenyCode::InvalidCert),
                },
                Err(_) => CertState::Invalid(DenyCode::InvalidCert),
            },
        };
        Self {
            trusted_issuer,
            cert,
            module_sha256: module_sha256.into(),
            now_us,
        }
    }

    /// Gate-level certificate state, ignoring the action scope and request
    /// hash: `"valid"`, `"missing_cert"`, `"invalid_cert"`,
    /// `"untrusted_issuer"`, `"bad_signature"`, `"not_yet_valid"` or
    /// `"expired"`.
    pub fn certificate_state(&self) -> &'static str {
        match self.precheck() {
            Ok(_) => "valid",
            Err(code) => code.label(),
        }
    }

    /// Authorize one capability request for this gate's module.
    ///
    /// Checks, in order: certificate presence/shape, pinned issuer match,
    /// Ed25519 signature, validity window, action scope, request hash. The
    /// first failed check decides the returned code.
    pub fn authorize(&self, action: &str, arg: i64) -> Result<(), DenyCode> {
        let certificate = self.precheck()?;
        if !certificate
            .allowed_actions
            .iter()
            .any(|allowed| allowed == action)
        {
            return Err(DenyCode::ActionNotAllowed);
        }
        let expected = capability_request_hash(&self.module_sha256, action, arg)
            .map_err(|_| DenyCode::RequestHashMismatch)?;
        if certificate.request_hash != expected {
            return Err(DenyCode::RequestHashMismatch);
        }
        Ok(())
    }

    fn precheck(&self) -> Result<&DecisionCertificate, DenyCode> {
        let certificate = match &self.cert {
            CertState::Missing => return Err(DenyCode::MissingCert),
            CertState::Invalid(code) => return Err(*code),
            CertState::Valid(certificate) => certificate,
        };
        let Some(trusted_issuer) = &self.trusted_issuer else {
            return Err(DenyCode::UntrustedIssuer);
        };
        if certificate.issuer_public_key != hex::encode(trusted_issuer.to_bytes()) {
            return Err(DenyCode::UntrustedIssuer);
        }
        if certificate.verify_signature(trusted_issuer).is_err() {
            return Err(DenyCode::BadSignature);
        }
        if self.now_us < certificate.not_before_us {
            return Err(DenyCode::NotYetValid);
        }
        if self.now_us >= certificate.expires_at_us {
            return Err(DenyCode::Expired);
        }
        Ok(certificate)
    }
}
