use serde::{Deserialize, Serialize};

use crate::claims::{parse_claims, Claims, DebugStatus};
use crate::crypto::TrustKey;
use crate::sha256_hex;
use crate::token::parse_cose_sign1;
use crate::AttestationAlgorithm;

pub const APPRAISAL_SCHEMA: &str = "qat-eat-appraisal/1";

/// Overall appraisal result. Any failed check yields `REJECTED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Verdict {
    #[serde(rename = "APPRAISED")]
    Appraised,
    #[serde(rename = "REJECTED")]
    Rejected,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Appraised => "APPRAISED",
            Self::Rejected => "REJECTED",
        }
    }
}

/// Stable, machine-readable rejection or security-policy issue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppraisalIssue {
    pub code: String,
    pub detail: String,
}

impl AppraisalIssue {
    pub fn new(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            detail: detail.into(),
        }
    }
}

/// Appraisal policy supplied by the relying party. The pinned trust key is
/// passed separately to [`appraise`]; there is deliberately no verify-any
/// mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppraisalPolicy {
    pub expected_nonce: Vec<u8>,
    pub expected_measurement: Vec<u8>,
    pub expected_subject_digest: Vec<u8>,
    /// When true, tighten the `dbgstat` allowlist from RFC 9711 codes
    /// `{1,2,3,4}` to `{2,3,4}` (disabled since boot or permanently).
    pub require_secure: bool,
    pub now_unix_secs: i64,
    /// Optional clock skew in seconds; zero by default.
    pub clock_skew_secs: i64,
}

impl AppraisalPolicy {
    pub fn new(
        expected_nonce: impl AsRef<[u8]>,
        expected_measurement: impl AsRef<[u8]>,
        expected_subject_digest: impl AsRef<[u8]>,
        now_unix_secs: i64,
    ) -> Self {
        Self {
            expected_nonce: expected_nonce.as_ref().to_vec(),
            expected_measurement: expected_measurement.as_ref().to_vec(),
            expected_subject_digest: expected_subject_digest.as_ref().to_vec(),
            require_secure: false,
            now_unix_secs,
            clock_skew_secs: 0,
        }
    }

    pub fn with_require_secure(mut self, require_secure: bool) -> Self {
        self.require_secure = require_secure;
        self
    }

    pub fn with_clock_skew(mut self, clock_skew_secs: i64) -> Self {
        self.clock_skew_secs = clock_skew_secs;
        self
    }
}

/// Typed `qat-eat-appraisal/1` result.
///
/// `trusted_key` is the canonical pinned public key in lowercase hex
/// (65-byte uncompressed SEC1 for ES256, 32-byte Ed25519 for EdDSA).
/// `key_fingerprint` is SHA-256 of those canonical public-key bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Appraisal {
    pub schema: String,
    pub algorithm: AttestationAlgorithm,
    pub trusted_key: String,
    pub key_fingerprint: String,
    pub signature_valid: bool,
    pub nonce_matches: bool,
    pub measurement_matches: bool,
    pub subject_digest_matches: bool,
    pub time_valid: bool,
    pub debug_disabled: bool,
    /// Evaluation time used for `time_valid`; also embedded in the digest.
    pub evaluated_at_unix_secs: i64,
    /// Effective non-negative clock skew used for the time checks.
    pub clock_skew_secs: i64,
    /// Whether the stricter `dbgstat` allowlist was applied.
    pub require_secure: bool,
    pub claims: Claims,
    pub verdict: Verdict,
    pub issues: Vec<AppraisalIssue>,
    pub evidence_sha256: String,
}

impl Appraisal {
    pub fn is_appraised(&self) -> bool {
        self.verdict == Verdict::Appraised
    }

    /// Compact deterministic JSON bytes used as the appraisal digest input
    /// and emitted by `qat-attest verify --json` (without the trailing
    /// newline).
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("appraisal serialization cannot fail")
    }

    /// SHA-256 of the compact JSON serialization of this appraisal.
    pub fn appraisal_digest(&self) -> String {
        sha256_hex(&serde_json::to_vec(self).expect("appraisal serialization cannot fail"))
    }
}

fn issue(code: &str, detail: impl Into<String>) -> AppraisalIssue {
    AppraisalIssue::new(code, detail)
}

fn base_appraisal(
    trust_key: &TrustKey,
    evidence_sha256: String,
    policy: &AppraisalPolicy,
) -> Appraisal {
    Appraisal {
        schema: APPRAISAL_SCHEMA.to_string(),
        algorithm: trust_key.algorithm(),
        trusted_key: trust_key.public_key_hex(),
        key_fingerprint: trust_key.fingerprint().to_string(),
        signature_valid: false,
        nonce_matches: false,
        measurement_matches: false,
        subject_digest_matches: false,
        time_valid: false,
        debug_disabled: false,
        evaluated_at_unix_secs: policy.now_unix_secs,
        clock_skew_secs: policy.clock_skew_secs.max(0),
        require_secure: policy.require_secure,
        claims: Claims::default(),
        verdict: Verdict::Rejected,
        issues: Vec::new(),
        evidence_sha256,
    }
}

fn describe_cose_alg(alg: &Option<coset::Algorithm>) -> String {
    match alg {
        None => "absent".to_string(),
        Some(coset::Algorithm::Assigned(assigned)) => format!("{assigned:?}"),
        Some(coset::Algorithm::PrivateUse(value)) => format!("private use ({value})"),
        Some(coset::Algorithm::Text(text)) => format!("text ({text:?})"),
    }
}

/// Appraise a COSE_Sign1 EAT/CWT token under a pinned trust key and relying
/// party policy.
///
/// Malformed tokens, malformed claims and failed checks all return a typed
/// [`Appraisal`] with verdict `REJECTED` rather than panicking. The function
/// never invents claims and never verifies a token without a pinned key.
pub fn appraise(token_bytes: &[u8], trust_key: &TrustKey, policy: &AppraisalPolicy) -> Appraisal {
    let evidence_sha256 = sha256_hex(token_bytes);
    let mut appraisal = base_appraisal(trust_key, evidence_sha256, policy);

    let parsed = match parse_cose_sign1(token_bytes) {
        Ok(parsed) => parsed,
        Err(error) => {
            appraisal
                .issues
                .push(issue("MALFORMED_TOKEN", error.to_string()));
            return appraisal;
        }
    };

    let Some(payload) = parsed.sign1.payload.clone() else {
        appraisal.issues.push(issue(
            "DETACHED_PAYLOAD_UNSUPPORTED",
            "COSE_Sign1 payload is detached (nil); this profile requires an attached CBOR claims map",
        ));
        return appraisal;
    };

    let protected_alg = parsed.sign1.protected.header.alg.clone();
    let mut can_verify = true;

    if !parsed.sign1.protected.header.crit.is_empty() {
        appraisal.issues.push(issue(
            "UNSUPPORTED_CRITICAL_HEADER",
            "protected crit header is present; this profile only understands the alg header",
        ));
        can_verify = false;
    }

    let expected_cose_alg = trust_key.algorithm().cose_algorithm();
    match &protected_alg {
        Some(coset::Algorithm::Assigned(actual)) if *actual == expected_cose_alg => {}
        other => {
            appraisal.issues.push(issue(
                "ALGORITHM_MISMATCH",
                format!(
                    "expected algorithm {} ({:?}) in the protected header, found {}",
                    trust_key.algorithm(),
                    expected_cose_alg,
                    describe_cose_alg(other)
                ),
            ));
            can_verify = false;
        }
    }

    if let Some(unprotected_alg) = &parsed.sign1.unprotected.alg {
        if Some(unprotected_alg) != protected_alg.as_ref() {
            appraisal.issues.push(issue(
                "CONFLICTING_ALGORITHM",
                "unprotected alg header conflicts with the protected alg header",
            ));
            can_verify = false;
        }
    }

    if can_verify {
        let tbs = parsed.sign1.tbs_data(b"");
        if trust_key.verify_cose_signature(&tbs, &parsed.sign1.signature) {
            appraisal.signature_valid = true;
        } else {
            appraisal.issues.push(issue(
                "SIGNATURE_INVALID",
                "COSE_Sign1 signature did not verify under the pinned trust key",
            ));
        }
    }

    let claims = match parse_claims(&payload) {
        Ok(claims) => claims,
        Err(error) => {
            appraisal
                .issues
                .push(issue("MALFORMED_CLAIMS", error.to_string()));
            return appraisal;
        }
    };
    appraisal.claims = claims;

    // Exact nonce check (single nonce; no wildcard or prefix matching).
    let nonce_matches = appraisal
        .claims
        .nonce
        .as_ref()
        .map(|nonce| nonce.0 == policy.expected_nonce)
        .unwrap_or(false);
    appraisal.nonce_matches = nonce_matches;
    match &appraisal.claims.nonce {
        None => appraisal.issues.push(issue(
            "NONCE_MISSING",
            "eat_nonce claim is absent from the EAT claims set",
        )),
        Some(nonce) if !nonce_matches => appraisal.issues.push(issue(
            "NONCE_MISMATCH",
            format!(
                "expected nonce {}, token nonce {}",
                hex::encode(&policy.expected_nonce),
                nonce
            ),
        )),
        Some(_) => {}
    }

    // Exact measurement check.
    let measurement_matches = appraisal
        .claims
        .measurement
        .as_ref()
        .map(|measurement| measurement.0 == policy.expected_measurement)
        .unwrap_or(false);
    appraisal.measurement_matches = measurement_matches;
    match &appraisal.claims.measurement {
        None => appraisal.issues.push(issue(
            "MEASUREMENT_MISSING",
            "measurement claim (label 1000 or text \"measurement\") is absent",
        )),
        Some(measurement) if !measurement_matches => appraisal.issues.push(issue(
            "MEASUREMENT_MISMATCH",
            format!(
                "expected measurement {}, token measurement {}",
                hex::encode(&policy.expected_measurement),
                measurement
            ),
        )),
        Some(_) => {}
    }

    // Exact subject_digest / report_data check.
    let effective_subject_digest = appraisal.claims.effective_subject_digest().cloned();
    let subject_digest_matches = effective_subject_digest
        .as_ref()
        .map(|digest| digest.0 == policy.expected_subject_digest)
        .unwrap_or(false);
    appraisal.subject_digest_matches = subject_digest_matches;
    match &effective_subject_digest {
        None => appraisal.issues.push(issue(
            "SUBJECT_DIGEST_MISSING",
            "subject_digest / report_data claim is absent from the EAT claims set",
        )),
        Some(digest) if !subject_digest_matches => appraisal.issues.push(issue(
            "SUBJECT_DIGEST_MISMATCH",
            format!(
                "expected subject_digest {}, token subject_digest {}",
                hex::encode(&policy.expected_subject_digest),
                digest
            ),
        )),
        Some(_) => {}
    }

    // Time checks. exp, nbf and iat are all required by this profile.
    let now = i128::from(policy.now_unix_secs);
    let skew = i128::from(appraisal.clock_skew_secs);
    let mut missing_time = Vec::new();
    if appraisal.claims.exp.is_none() {
        missing_time.push("exp");
    }
    if appraisal.claims.nbf.is_none() {
        missing_time.push("nbf");
    }
    if appraisal.claims.iat.is_none() {
        missing_time.push("iat");
    }

    let mut time_valid = missing_time.is_empty();
    if !missing_time.is_empty() {
        appraisal.issues.push(issue(
            "TIME_CLAIMS_MISSING",
            format!("required time claims missing: {}", missing_time.join(", ")),
        ));
    }

    if let Some(exp) = appraisal.claims.exp {
        // Valid only while exp + skew > now (RFC 7519: now must be before exp).
        if i128::from(exp) + skew <= now {
            time_valid = false;
            appraisal.issues.push(issue(
                "TOKEN_EXPIRED",
                format!("exp {exp} is not after now {now} with allowed skew {skew}s"),
            ));
        }
    }
    if let Some(nbf) = appraisal.claims.nbf {
        if i128::from(nbf) > now + skew {
            time_valid = false;
            appraisal.issues.push(issue(
                "TOKEN_NOT_YET_VALID",
                format!("nbf {nbf} is after now {now} with allowed skew {skew}s"),
            ));
        }
    }
    if let Some(iat) = appraisal.claims.iat {
        if i128::from(iat) > now + skew {
            time_valid = false;
            appraisal.issues.push(issue(
                "TOKEN_ISSUED_IN_FUTURE",
                format!("iat {iat} is after now {now} with allowed skew {skew}s"),
            ));
        }
    }
    appraisal.time_valid = time_valid;

    // Debug status allowlist (RFC 9711 section 4.2.9).
    let debug_status = appraisal.claims.dbgstat;
    let debug_disabled = debug_status
        .map(DebugStatus::debug_disabled)
        .unwrap_or(false);
    appraisal.debug_disabled = debug_disabled;
    match debug_status {
        None => appraisal.issues.push(issue(
            "DEBUG_STATUS_MISSING",
            "dbgstat claim (label 263) is absent; debug state cannot be appraised",
        )),
        Some(DebugStatus::Enabled) => appraisal.issues.push(issue(
            "DEBUG_ENABLED",
            "dbgstat=0 (enabled): RFC 9711 reports debug facilities enabled; 0 is not a disabled state",
        )),
        Some(status) => {
            if policy.require_secure && !status.secure_disabled() {
                appraisal.issues.push(issue(
                    "DEBUG_NOT_SECURE",
                    format!(
                        "dbgstat={} ({}) is disabled but not disabled-since-boot or permanent; --require-secure allows only RFC 9711 codes 2, 3, 4",
                        status.code(),
                        status.name()
                    ),
                ));
            }
        }
    }

    let secure_ok = !policy.require_secure
        || debug_status
            .map(DebugStatus::secure_disabled)
            .unwrap_or(false);
    let appraised = appraisal.signature_valid
        && appraisal.nonce_matches
        && appraisal.measurement_matches
        && appraisal.subject_digest_matches
        && appraisal.time_valid
        && appraisal.debug_disabled
        && secure_ok
        && appraisal.issues.is_empty();

    if appraised {
        appraisal.verdict = Verdict::Appraised;
    } else {
        appraisal.verdict = Verdict::Rejected;
        if appraisal.issues.is_empty() {
            appraisal.issues.push(issue(
                "APPRAISAL_FAILED",
                "one or more appraisal checks did not pass",
            ));
        }
    }

    appraisal
}
