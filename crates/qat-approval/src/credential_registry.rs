//! Experimental approver credential registry and role/policy binding.
//!
//! Pins WebAuthn credentials to an approver identity, role, allowed audiences,
//! RP IDs, origins, operations and side-effect classes, plus a validity window
//! and last accepted signature counter. This is a local prototype registry,
//! not an enterprise IdP, hardware attestation, or proof of user intent.
//!
//! The registry JSON is **not signed** and has no built-in integrity or
//! provenance protection: anyone who can write it can add or modify policy.
//! Callers that need tamper detection must pin it out of band (the CLI offers
//! an optional exact-bytes `--registry-digest` check) and must serialize any
//! read-modify-write through a cooperative lock plus atomic replace. Audience
//! allowlisting here is policy metadata; the caller must bind the audience to
//! the signed approval context (the CLI requires it to equal the signed
//! envelope's `server` field).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::envelope::SideEffectClass;
use crate::webauthn::WebAuthnAlgorithm;

/// Registry JSON schema identifier.
pub const CREDENTIAL_REGISTRY_SCHEMA: &str = "qat-approval.credential-registry/1";
/// Maximum accepted raw registry JSON size.
pub const MAX_REGISTRY_JSON_BYTES: usize = 1_000_000;

/// Lifecycle status of a registered credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialStatus {
    /// Credential may authorize matching actions while inside its validity window.
    Active,
    /// Credential is temporarily blocked.
    Suspended,
    /// Credential is permanently revoked.
    Revoked,
}

impl fmt::Display for CredentialStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active => f.write_str("active"),
            Self::Suspended => f.write_str("suspended"),
            Self::Revoked => f.write_str("revoked"),
        }
    }
}

/// One pinned approver credential with role and scope restrictions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialEntry {
    /// WebAuthn credential id, base64url without padding.
    pub credential_id_b64url: String,
    /// Stable approver identity (for example `ops:payments-approver-3`).
    pub approver_id: String,
    /// Role granted for matching operations.
    pub approver_role: String,
    /// Signature algorithm pinned for this credential.
    pub algorithm: WebAuthnAlgorithm,
    /// Pinned public key as lowercase hex: 65-byte SEC1 ES256 point or 32-byte Ed25519 key.
    pub public_key_hex: String,
    /// Exact allowed audiences (for example `gate.example`).
    pub allowed_audiences: Vec<String>,
    /// Exact allowed WebAuthn RP IDs.
    pub allowed_rp_ids: Vec<String>,
    /// Exact allowed WebAuthn origins.
    pub allowed_origins: Vec<String>,
    /// Allowed operations: exact match, `*`, or prefix pattern ending in `*` (for example `payments.*`).
    pub allowed_operations: Vec<String>,
    /// Allowed envelope side-effect classes.
    pub allowed_side_effect_classes: Vec<SideEffectClass>,
    /// Start of validity window (inclusive), Unix seconds.
    pub not_before_unix: i64,
    /// End of validity window (exclusive), Unix seconds.
    pub not_after_unix: i64,
    /// Current lifecycle status.
    pub status: CredentialStatus,
    /// Last accepted WebAuthn signature counter (0 when unsupported/unknown).
    pub last_sign_count: u32,
}

/// Pinned registry document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRegistry {
    /// Must equal [`CREDENTIAL_REGISTRY_SCHEMA`].
    pub schema: String,
    /// Registered credentials.
    pub credentials: Vec<CredentialEntry>,
}

/// Context the gate wants to authorize.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalContext<'a> {
    /// Audience the approval is for (gate identifier). Callers must bind this
    /// to the signed approval context rather than accepting it as free input;
    /// `qat approve registry-verify` requires it to equal `envelope.server`.
    pub audience: &'a str,
    /// WebAuthn relying-party ID.
    pub rp_id: &'a str,
    /// WebAuthn origin.
    pub origin: &'a str,
    /// Exact envelope operation (for example `payments.transfer`).
    pub operation: &'a str,
    /// Envelope side-effect class.
    pub side_effect_class: SideEffectClass,
    /// Current Unix time in seconds.
    pub now_unix: i64,
}

/// Registry validation or policy denial. All failures are fail-closed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// Registry JSON was malformed or violated an invariant.
    #[error("malformed credential registry: {0}")]
    MalformedRegistry(String),
    /// Duplicate credential id.
    #[error("duplicate credential id")]
    DuplicateCredential,
    /// No entry for the credential id.
    #[error("unknown credential")]
    UnknownCredential,
    /// Status is suspended or revoked.
    #[error("credential is {status}")]
    NotActive {
        /// Current status.
        status: CredentialStatus,
    },
    /// Current time precedes not_before.
    #[error("credential not yet valid")]
    NotYetValid,
    /// Current time is at or after not_after.
    #[error("credential expired")]
    Expired,
    /// Audience not in allowlist.
    #[error("approver not authorized for audience")]
    AudienceNotAllowed,
    /// RP ID not in allowlist.
    #[error("approver not authorized for RP ID")]
    RpIdNotAllowed,
    /// Origin not in allowlist.
    #[error("approver not authorized for origin")]
    OriginNotAllowed,
    /// Operation not in role allowlist.
    #[error("approver role not authorized for operation")]
    OperationNotAllowed,
    /// Side-effect class not in role allowlist.
    #[error("approver role not authorized for side-effect class")]
    SideEffectNotAllowed,
    /// Counter did not advance.
    #[error("signature counter regression")]
    CounterRegression,
}

fn require_nonempty(field: &str, value: &str) -> Result<(), PolicyError> {
    if value.is_empty() || value.len() > 512 {
        return Err(PolicyError::MalformedRegistry(format!(
            "{field} must be 1..=512 bytes"
        )));
    }
    Ok(())
}

impl CredentialEntry {
    fn validate(&self) -> Result<(), PolicyError> {
        require_nonempty("credential_id_b64url", &self.credential_id_b64url)?;
        require_nonempty("approver_id", &self.approver_id)?;
        require_nonempty("approver_role", &self.approver_role)?;
        let key = hex::decode(&self.public_key_hex)
            .map_err(|_| PolicyError::MalformedRegistry("public_key_hex is not hex".into()))?;
        let valid_len = match self.algorithm {
            WebAuthnAlgorithm::Es256 => key.len() == 65 && key.first() == Some(&0x04),
            WebAuthnAlgorithm::EdDsa => key.len() == 32,
        };
        if !valid_len {
            return Err(PolicyError::MalformedRegistry(
                "public key length/prefix does not match algorithm".into(),
            ));
        }
        if self.allowed_audiences.is_empty()
            || self.allowed_rp_ids.is_empty()
            || self.allowed_origins.is_empty()
            || self.allowed_operations.is_empty()
            || self.allowed_side_effect_classes.is_empty()
        {
            return Err(PolicyError::MalformedRegistry(
                "role allowlists must be non-empty".into(),
            ));
        }
        for list in [
            &self.allowed_audiences,
            &self.allowed_rp_ids,
            &self.allowed_origins,
            &self.allowed_operations,
        ] {
            if list.iter().any(|v| v.is_empty() || v.len() > 512) {
                return Err(PolicyError::MalformedRegistry(
                    "allowlist entries must be 1..=512 bytes".into(),
                ));
            }
        }
        if self.not_before_unix < 0 || self.not_after_unix <= self.not_before_unix {
            return Err(PolicyError::MalformedRegistry(
                "invalid credential validity window".into(),
            ));
        }
        Ok(())
    }
}

fn pattern_allows(patterns: &[String], value: &str) -> bool {
    patterns.iter().any(|pattern| {
        pattern == "*"
            || pattern == value
            || pattern
                .strip_suffix('*')
                .is_some_and(|prefix| value.starts_with(prefix))
    })
}

impl CredentialRegistry {
    /// Parse and validate registry JSON (strict duplicate-key scan first).
    pub fn from_json(json: &str) -> Result<Self, PolicyError> {
        if json.len() > MAX_REGISTRY_JSON_BYTES {
            return Err(PolicyError::MalformedRegistry(
                "registry JSON too large".into(),
            ));
        }
        crate::strict::scan_strict_json("credential-registry", json)
            .map_err(|e| PolicyError::MalformedRegistry(e.to_string()))?;
        let registry: Self = serde_json::from_str(json)
            .map_err(|e| PolicyError::MalformedRegistry(e.to_string()))?;
        registry.validate()?;
        Ok(registry)
    }

    /// Validate schema, entries and uniqueness.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema != CREDENTIAL_REGISTRY_SCHEMA {
            return Err(PolicyError::MalformedRegistry(format!(
                "expected schema {CREDENTIAL_REGISTRY_SCHEMA}"
            )));
        }
        let mut seen = std::collections::BTreeSet::new();
        for entry in &self.credentials {
            entry.validate()?;
            if !seen.insert(entry.credential_id_b64url.as_str()) {
                return Err(PolicyError::DuplicateCredential);
            }
        }
        Ok(())
    }

    /// Find and authorize a credential for the supplied gate context.
    pub fn authorize<'a>(
        &'a self,
        credential_id_b64url: &str,
        ctx: &ApprovalContext<'_>,
    ) -> Result<&'a CredentialEntry, PolicyError> {
        let entry = self
            .credentials
            .iter()
            .find(|e| e.credential_id_b64url == credential_id_b64url)
            .ok_or(PolicyError::UnknownCredential)?;
        if entry.status != CredentialStatus::Active {
            return Err(PolicyError::NotActive {
                status: entry.status,
            });
        }
        if ctx.now_unix < entry.not_before_unix {
            return Err(PolicyError::NotYetValid);
        }
        if ctx.now_unix >= entry.not_after_unix {
            return Err(PolicyError::Expired);
        }
        if !entry.allowed_audiences.iter().any(|a| a == ctx.audience) {
            return Err(PolicyError::AudienceNotAllowed);
        }
        if !entry.allowed_rp_ids.iter().any(|r| r == ctx.rp_id) {
            return Err(PolicyError::RpIdNotAllowed);
        }
        if !entry.allowed_origins.iter().any(|o| o == ctx.origin) {
            return Err(PolicyError::OriginNotAllowed);
        }
        if !pattern_allows(&entry.allowed_operations, ctx.operation) {
            return Err(PolicyError::OperationNotAllowed);
        }
        if !entry
            .allowed_side_effect_classes
            .contains(&ctx.side_effect_class)
        {
            return Err(PolicyError::SideEffectNotAllowed);
        }
        Ok(entry)
    }

    /// Advance and persist the signature counter in memory after a successful assertion.
    pub fn record_sign_count(
        &mut self,
        credential_id_b64url: &str,
        new_count: u32,
    ) -> Result<(), PolicyError> {
        let entry = self
            .credentials
            .iter_mut()
            .find(|e| e.credential_id_b64url == credential_id_b64url)
            .ok_or(PolicyError::UnknownCredential)?;
        if new_count < entry.last_sign_count
            || (new_count == entry.last_sign_count && new_count > 0)
        {
            return Err(PolicyError::CounterRegression);
        }
        entry.last_sign_count = new_count;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, status: CredentialStatus) -> CredentialEntry {
        CredentialEntry {
            credential_id_b64url: id.into(),
            approver_id: "ops:payments-3".into(),
            approver_role: "payments-approver".into(),
            algorithm: WebAuthnAlgorithm::EdDsa,
            public_key_hex: "11".repeat(32),
            allowed_audiences: vec!["gate.example".into()],
            allowed_rp_ids: vec!["gate.example".into()],
            allowed_origins: vec!["https://gate.example".into()],
            allowed_operations: vec!["payments.*".into()],
            allowed_side_effect_classes: vec![SideEffectClass::Irreversible],
            not_before_unix: 100,
            not_after_unix: 200,
            status,
            last_sign_count: 0,
        }
    }

    fn ctx<'a>() -> ApprovalContext<'a> {
        ApprovalContext {
            audience: "gate.example",
            rp_id: "gate.example",
            origin: "https://gate.example",
            operation: "payments.transfer",
            side_effect_class: SideEffectClass::Irreversible,
            now_unix: 150,
        }
    }

    #[test]
    fn active_matching_role_is_authorized() {
        let r = CredentialRegistry {
            schema: CREDENTIAL_REGISTRY_SCHEMA.into(),
            credentials: vec![entry("credA", CredentialStatus::Active)],
        };
        r.validate().unwrap();
        assert_eq!(
            r.authorize("credA", &ctx()).unwrap().approver_id,
            "ops:payments-3"
        );
    }

    #[test]
    fn revoked_suspended_expired_and_not_yet_valid_reject() {
        for (status, want) in [
            (CredentialStatus::Revoked, "revoked"),
            (CredentialStatus::Suspended, "suspended"),
        ] {
            let r = CredentialRegistry {
                schema: CREDENTIAL_REGISTRY_SCHEMA.into(),
                credentials: vec![entry("credA", status)],
            };
            assert!(r
                .authorize("credA", &ctx())
                .unwrap_err()
                .to_string()
                .contains(want));
        }
        let r = CredentialRegistry {
            schema: CREDENTIAL_REGISTRY_SCHEMA.into(),
            credentials: vec![entry("credA", CredentialStatus::Active)],
        };
        let mut c = ctx();
        c.now_unix = 200;
        assert_eq!(r.authorize("credA", &c).unwrap_err(), PolicyError::Expired);
        c.now_unix = 99;
        assert_eq!(
            r.authorize("credA", &c).unwrap_err(),
            PolicyError::NotYetValid
        );
    }

    #[test]
    fn wrong_audience_origin_operation_or_side_effect_rejects() {
        let r = CredentialRegistry {
            schema: CREDENTIAL_REGISTRY_SCHEMA.into(),
            credentials: vec![entry("credA", CredentialStatus::Active)],
        };
        let mut c = ctx();
        c.audience = "other";
        assert_eq!(
            r.authorize("credA", &c).unwrap_err(),
            PolicyError::AudienceNotAllowed
        );
        let mut c = ctx();
        c.origin = "https://evil.example";
        assert_eq!(
            r.authorize("credA", &c).unwrap_err(),
            PolicyError::OriginNotAllowed
        );
        let mut c = ctx();
        c.operation = "admin.delete";
        assert_eq!(
            r.authorize("credA", &c).unwrap_err(),
            PolicyError::OperationNotAllowed
        );
        let mut c = ctx();
        c.side_effect_class = SideEffectClass::ReadOnly;
        assert_eq!(
            r.authorize("credA", &c).unwrap_err(),
            PolicyError::SideEffectNotAllowed
        );
        let mut c = ctx();
        c.rp_id = "other.example";
        assert_eq!(
            r.authorize("credA", &c).unwrap_err(),
            PolicyError::RpIdNotAllowed
        );
    }

    #[test]
    fn duplicates_bad_json_and_counter_regression_reject() {
        let dup = format!(
            r#"{{"schema":"{CREDENTIAL_REGISTRY_SCHEMA}","credentials":[{{"credential_id_b64url":"credA","credential_id_b64url":"credB"}}]}}"#
        );
        assert!(CredentialRegistry::from_json(&dup).is_err());
        let mut r = CredentialRegistry {
            schema: CREDENTIAL_REGISTRY_SCHEMA.into(),
            credentials: vec![entry("credA", CredentialStatus::Active)],
        };
        r.record_sign_count("credA", 7).unwrap();
        assert_eq!(
            r.record_sign_count("credA", 7).unwrap_err(),
            PolicyError::CounterRegression
        );
        assert_eq!(
            r.record_sign_count("credA", 6).unwrap_err(),
            PolicyError::CounterRegression
        );
        r.record_sign_count("credA", 8).unwrap();
        assert_eq!(r.credentials[0].last_sign_count, 8);
    }
}
