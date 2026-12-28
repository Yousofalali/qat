use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::appraise::{appraise, Appraisal, AppraisalPolicy, Verdict};
use crate::crypto::TrustKey;
use crate::error::{AttestError, Result};
use crate::hexbytes::HexBytes;
use crate::{sha256_hex, AttestationAlgorithm, APPRAISER_VERSION};

pub const BINDING_SCHEMA: &str = "qat-attestation-binding/1";
pub const BINDING_VERIFICATION_SCHEMA: &str = "qat-attestation-binding-verification/1";
pub const EVIDENCE_FORMAT_COSE_SIGN1_CWT: &str = "cose-sign1-cwt";

/// Flags copied from the approved appraisal into the binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppraisedFlags {
    pub signature_valid: bool,
    pub nonce_matches: bool,
    pub measurement_matches: bool,
    pub subject_digest_matches: bool,
    pub time_valid: bool,
    pub debug_disabled: bool,
}

impl AppraisedFlags {
    pub fn all_true(self) -> bool {
        self.signature_valid
            && self.nonce_matches
            && self.measurement_matches
            && self.subject_digest_matches
            && self.time_valid
            && self.debug_disabled
    }
}

impl From<&Appraisal> for AppraisedFlags {
    fn from(appraisal: &Appraisal) -> Self {
        Self {
            signature_valid: appraisal.signature_valid,
            nonce_matches: appraisal.nonce_matches,
            measurement_matches: appraisal.measurement_matches,
            subject_digest_matches: appraisal.subject_digest_matches,
            time_valid: appraisal.time_valid,
            debug_disabled: appraisal.debug_disabled,
        }
    }
}

/// Self-contained `qat-attestation-binding/1` record intended for embedding
/// in an Aegis effect receipt or another signed envelope.
///
/// It carries the raw EAT token (`evidence_base64`), the pinned public key
/// inside `appraisal.trusted_key`, the expected policy values, the full
/// appraisal object, and its digest. Only approved appraisals can be
/// exported. The binding is public-readable JSON: only embed a token whose
/// claims are non-secret attestation evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttestationBinding {
    pub schema: String,
    pub evidence_sha256: String,
    pub evidence_format: String,
    /// Standard padded base64 of the exact raw COSE_Sign1 token bytes.
    pub evidence_base64: String,
    pub alg: AttestationAlgorithm,
    pub key_fingerprint: String,
    /// Appraised claim values, lowercase hex.
    pub nonce: HexBytes,
    pub subject_digest: HexBytes,
    pub measurement: HexBytes,
    /// Policy inputs needed for a deterministic offline re-appraisal.
    pub expected_nonce: HexBytes,
    pub expected_measurement: HexBytes,
    pub expected_subject_digest: HexBytes,
    pub require_secure: bool,
    pub clock_skew_secs: i64,
    pub evaluated_at_unix_secs: i64,
    /// Full `qat-eat-appraisal/1` object as originally produced.
    pub appraisal: Appraisal,
    /// SHA-256 of compact JSON of `appraisal`.
    pub appraisal_digest: String,
    pub appraised: AppraisedFlags,
    pub appraiser_version: String,
}

impl AttestationBinding {
    /// Export a binding from an approved appraisal, the raw token bytes that
    /// produced it, and the exact policy used.
    pub fn from_appraisal(
        appraisal: &Appraisal,
        token_bytes: &[u8],
        policy: &AppraisalPolicy,
    ) -> Result<Self> {
        export_binding(appraisal, token_bytes, policy)
    }

    /// Verify this binding and return the deterministic re-appraisal at the
    /// embedded evaluation time.
    pub fn verify(&self) -> Result<Appraisal> {
        verify_binding(self)
    }

    /// Verify the embedded binding, then re-appraise the embedded raw token
    /// at `now_unix_secs` using the same expected values and policy flags.
    pub fn reappraise_at(&self, now_unix_secs: i64) -> Result<Appraisal> {
        reappraise_binding(self, now_unix_secs)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("binding serialization cannot fail")
    }
}

fn trust_key_from_appraisal(appraisal: &Appraisal) -> Result<TrustKey> {
    let key = TrustKey::from_hex(appraisal.algorithm, &appraisal.trusted_key)
        .map_err(|error| AttestError::new(format!("invalid embedded trusted_key: {error}")))?;
    if key.public_key_hex() != appraisal.trusted_key {
        return Err(AttestError::new(
            "embedded trusted_key is not the canonical lowercase public-key encoding",
        ));
    }
    if key.fingerprint() != appraisal.key_fingerprint {
        return Err(AttestError::new(
            "embedded key_fingerprint does not match embedded trusted_key",
        ));
    }
    Ok(key)
}

fn decode_token(binding: &AttestationBinding) -> Result<Vec<u8>> {
    STANDARD
        .decode(binding.evidence_base64.trim())
        .map_err(|error| AttestError::new(format!("evidence_base64 is not valid base64: {error}")))
}

fn policy_from_binding(binding: &AttestationBinding, now_unix_secs: i64) -> AppraisalPolicy {
    AppraisalPolicy {
        expected_nonce: binding.expected_nonce.0.clone(),
        expected_measurement: binding.expected_measurement.0.clone(),
        expected_subject_digest: binding.expected_subject_digest.0.clone(),
        require_secure: binding.require_secure,
        now_unix_secs,
        clock_skew_secs: binding.clock_skew_secs,
    }
}

fn require_field<T: PartialEq>(field: &str, actual: &T, expected: &T) -> Result<()> {
    if actual != expected {
        return Err(AttestError::new(format!(
            "attestation binding mismatch: field `{field}` was modified or does not match the embedded appraisal"
        )));
    }
    Ok(())
}

fn format_issues(appraisal: &Appraisal) -> String {
    if appraisal.issues.is_empty() {
        "no issues reported".to_string()
    } else {
        appraisal
            .issues
            .iter()
            .map(|issue| format!("{}: {}", issue.code, issue.detail))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// Export `qat-attestation-binding/1` from an approved appraisal.
///
/// The supplied policy must reproduce the supplied appraisal exactly, and the
/// supplied raw token bytes must hash to `appraisal.evidence_sha256`. This
/// prevents exporting a binding whose policy or evidence was not actually
/// appraised.
pub fn export_binding(
    appraisal: &Appraisal,
    token_bytes: &[u8],
    policy: &AppraisalPolicy,
) -> Result<AttestationBinding> {
    if appraisal.verdict != Verdict::Appraised {
        return Err(AttestError::new(
            "cannot export an attestation binding from a REJECTED appraisal",
        ));
    }
    let flags = AppraisedFlags::from(appraisal);
    if !flags.all_true() {
        return Err(AttestError::new(
            "cannot export an attestation binding: not all appraisal flags are true",
        ));
    }
    if appraisal.schema != crate::APPRAISAL_SCHEMA {
        return Err(AttestError::new(format!(
            "cannot export an attestation binding: unsupported appraisal schema {:?}",
            appraisal.schema
        )));
    }

    let key = trust_key_from_appraisal(appraisal)?;
    if sha256_hex(token_bytes) != appraisal.evidence_sha256 {
        return Err(AttestError::new(
            "cannot export an attestation binding: token bytes do not match appraisal.evidence_sha256",
        ));
    }
    let recomputed = appraise(token_bytes, &key, policy);
    if recomputed.verdict != Verdict::Appraised || recomputed != *appraisal {
        return Err(AttestError::new(
            "cannot export an attestation binding: the supplied policy and raw token do not reproduce the supplied appraisal",
        ));
    }

    let nonce = appraisal
        .claims
        .nonce
        .clone()
        .ok_or_else(|| AttestError::new("appraisal is missing nonce claim"))?;
    let measurement = appraisal
        .claims
        .measurement
        .clone()
        .ok_or_else(|| AttestError::new("appraisal is missing measurement claim"))?;
    let subject_digest = appraisal
        .claims
        .effective_subject_digest()
        .cloned()
        .ok_or_else(|| {
            AttestError::new("appraisal is missing subject_digest / report_data claim")
        })?;

    require_field(
        "policy.expected_nonce",
        &HexBytes(policy.expected_nonce.clone()),
        &nonce,
    )?;
    require_field(
        "policy.expected_measurement",
        &HexBytes(policy.expected_measurement.clone()),
        &measurement,
    )?;
    require_field(
        "policy.expected_subject_digest",
        &HexBytes(policy.expected_subject_digest.clone()),
        &subject_digest,
    )?;

    Ok(AttestationBinding {
        schema: BINDING_SCHEMA.to_string(),
        evidence_sha256: appraisal.evidence_sha256.clone(),
        evidence_format: EVIDENCE_FORMAT_COSE_SIGN1_CWT.to_string(),
        evidence_base64: STANDARD.encode(token_bytes),
        alg: appraisal.algorithm,
        key_fingerprint: appraisal.key_fingerprint.clone(),
        nonce,
        subject_digest,
        measurement,
        expected_nonce: HexBytes(policy.expected_nonce.clone()),
        expected_measurement: HexBytes(policy.expected_measurement.clone()),
        expected_subject_digest: HexBytes(policy.expected_subject_digest.clone()),
        require_secure: appraisal.require_secure,
        clock_skew_secs: appraisal.clock_skew_secs,
        evaluated_at_unix_secs: appraisal.evaluated_at_unix_secs,
        appraisal: appraisal.clone(),
        appraisal_digest: appraisal.appraisal_digest(),
        appraised: flags,
        appraiser_version: APPRAISER_VERSION.to_string(),
    })
}

/// Verify a self-contained binding without any external token, key or
/// appraisal file.
///
/// Steps:
/// 1. check schema, format and appraiser version;
/// 2. decode `evidence_base64` and verify both evidence SHA-256 fields;
/// 3. reconstruct the pinned public key from `appraisal.trusted_key` and
///    check its fingerprint against `key_fingerprint`;
/// 4. check policy fields, claim copies and appraised flags against the
///    embedded appraisal;
/// 5. re-run [`appraise`] on the embedded token with the embedded policy and
///    `evaluated_at_unix_secs`, and require exact equality with the embedded
///    appraisal plus an `APPRAISED` verdict.
///
/// Returns the deterministically recomputed appraisal.
pub fn verify_binding(binding: &AttestationBinding) -> Result<Appraisal> {
    require_field("schema", &binding.schema, &BINDING_SCHEMA.to_string())?;
    require_field(
        "evidence_format",
        &binding.evidence_format,
        &EVIDENCE_FORMAT_COSE_SIGN1_CWT.to_string(),
    )?;
    require_field(
        "appraiser_version",
        &binding.appraiser_version,
        &APPRAISER_VERSION.to_string(),
    )?;

    let appraisal = &binding.appraisal;
    if appraisal.schema != crate::APPRAISAL_SCHEMA {
        return Err(AttestError::new(format!(
            "attestation binding mismatch: embedded appraisal schema {:?}",
            appraisal.schema
        )));
    }
    if appraisal.verdict != Verdict::Appraised {
        return Err(AttestError::new(
            "attestation binding cannot verify a REJECTED embedded appraisal",
        ));
    }

    let token_bytes = decode_token(binding)?;
    require_field(
        "evidence_sha256",
        &binding.evidence_sha256,
        &sha256_hex(&token_bytes),
    )?;
    require_field(
        "appraisal.evidence_sha256",
        &appraisal.evidence_sha256,
        &binding.evidence_sha256,
    )?;
    require_field("alg", &binding.alg, &appraisal.algorithm)?;

    let key = trust_key_from_appraisal(appraisal)?;
    let expected_fingerprint = key.fingerprint().to_string();
    require_field(
        "key_fingerprint",
        &binding.key_fingerprint,
        &expected_fingerprint,
    )?;

    let nonce = appraisal
        .claims
        .nonce
        .clone()
        .ok_or_else(|| AttestError::new("embedded appraisal is missing nonce claim"))?;
    let measurement = appraisal
        .claims
        .measurement
        .clone()
        .ok_or_else(|| AttestError::new("embedded appraisal is missing measurement claim"))?;
    let subject_digest = appraisal
        .claims
        .effective_subject_digest()
        .cloned()
        .ok_or_else(|| AttestError::new("embedded appraisal is missing subject_digest claim"))?;

    require_field("nonce", &binding.nonce, &nonce)?;
    require_field("subject_digest", &binding.subject_digest, &subject_digest)?;
    require_field("measurement", &binding.measurement, &measurement)?;
    require_field("expected_nonce", &binding.expected_nonce, &nonce)?;
    require_field(
        "expected_measurement",
        &binding.expected_measurement,
        &measurement,
    )?;
    require_field(
        "expected_subject_digest",
        &binding.expected_subject_digest,
        &subject_digest,
    )?;

    require_field(
        "require_secure",
        &binding.require_secure,
        &appraisal.require_secure,
    )?;
    require_field(
        "clock_skew_secs",
        &binding.clock_skew_secs,
        &appraisal.clock_skew_secs,
    )?;
    require_field(
        "evaluated_at_unix_secs",
        &binding.evaluated_at_unix_secs,
        &appraisal.evaluated_at_unix_secs,
    )?;

    let flags = AppraisedFlags::from(appraisal);
    if !flags.all_true() {
        return Err(AttestError::new(
            "attestation binding mismatch: embedded appraisal flags are not all true",
        ));
    }
    require_field("appraised", &binding.appraised, &flags)?;
    require_field(
        "appraisal_digest",
        &binding.appraisal_digest,
        &appraisal.appraisal_digest(),
    )?;

    let policy = policy_from_binding(binding, binding.evaluated_at_unix_secs);
    let recomputed = appraise(&token_bytes, &key, &policy);
    if recomputed.verdict != Verdict::Appraised {
        return Err(AttestError::new(format!(
            "attestation binding offline re-appraisal rejected: {}",
            format_issues(&recomputed)
        )));
    }
    if recomputed != *appraisal {
        return Err(AttestError::new(
            "attestation binding mismatch: embedded appraisal differs from offline re-appraisal of embedded token",
        ));
    }
    require_field(
        "appraisal_digest",
        &binding.appraisal_digest,
        &recomputed.appraisal_digest(),
    )?;

    Ok(recomputed)
}

/// Verify the embedded binding, then re-appraise the embedded raw token at a
/// caller-supplied time using the embedded expected values and policy flags.
///
/// Returns an error if the binding is invalid or the token is no longer (or
/// not yet) valid at `now_unix_secs`.
pub fn reappraise_binding(binding: &AttestationBinding, now_unix_secs: i64) -> Result<Appraisal> {
    verify_binding(binding)?;
    let token_bytes = decode_token(binding)?;
    let key = trust_key_from_appraisal(&binding.appraisal)?;
    let policy = policy_from_binding(binding, now_unix_secs);
    let fresh = appraise(&token_bytes, &key, &policy);
    if fresh.verdict != Verdict::Appraised {
        return Err(AttestError::new(format!(
            "binding re-appraisal at {now_unix_secs} rejected: {}",
            format_issues(&fresh)
        )));
    }
    Ok(fresh)
}
