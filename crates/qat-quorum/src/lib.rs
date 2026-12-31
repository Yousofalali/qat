//! `qat-quorum` — k-of-n Byzantine threshold authorization for high-risk
//! actions.
//!
//! A quorum certificate is a portable bundle of Ed25519 attestations over one
//! `(decision_hash, nonce)` pair. Each attestation is signed by a named
//! verifier key; verification succeeds only when the certificate contains at
//! least `k` **distinct, allowed** verifier keys, every attestation is an
//! `allow` over the same decision and nonce, every signature verifies, and
//! every attestation is inside its policy-bounded validity window.
//!
//! What this is: a local, offline-checkable *authorization artifact*. It does
//! not run consensus, does not manage keys, and does not make a bad decision
//! good. `k` of `n` signatures is only as independent as the `n` signers are.
//! See `docs/QUORUM.md` for the threat model and the PCTC `_meta.qat_cert`
//! embedding shape.
//!
//! ```
//! use qat_quorum::{demo_certificate, verify_quorum, demo_policy};
//!
//! let now = 1_800_000_000;
//! let demo = demo_certificate(now);
//! assert!(verify_quorum(&demo.certificate, &demo_policy(), now).valid);
//! ```

mod canonical;

pub use canonical::canonical_json;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Format marker stored in every quorum certificate.
pub const CERTIFICATE_FORMAT: &str = "qat-quorum-cert/1";

/// Domain separator prepended to the canonical attestation body before
/// signing. It keeps quorum signatures from being replayed as signatures of
/// any other QAT artifact (capsules, ledger nodes, ...).
pub const ATTESTATION_DOMAIN: &[u8] = b"qat-quorum-attestation/1\n";

/// Number of allowed verifiers in the built-in demo.
pub const DEMO_N: usize = 3;
/// Threshold in the built-in demo.
pub const DEMO_K: usize = 2;
/// Maximum attestation lifetime (seconds) in the built-in demo (one hour, so
/// a generated snapshot stays inspectable for a review session).
pub const DEMO_TTL_SECS: u64 = 3600;

/// A verifier's verdict on one decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// The verifier authorizes the action.
    Allow,
    /// The verifier refuses the action.
    Deny,
}

impl Verdict {
    /// Lowercase wire label (`allow` / `deny`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// One verifier's signed statement about a decision.
///
/// `sig` is the hex-encoded 64-byte Ed25519 signature over
/// `ATTESTATION_DOMAIN || canonical_json(attestation_body)` where the body is
/// exactly the other six fields (`verifier_id`, `decision_hash`, `verdict`,
/// `nonce`, `issued_at`, `expires_at`). Times are Unix seconds (UTC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    /// Identifier of the signer; must be a key in `policy.allowed_verifiers`.
    pub verifier_id: String,
    /// BLAKE3 hex digest of the canonical decision being authorized.
    pub decision_hash: String,
    /// `allow` or `deny`.
    pub verdict: Verdict,
    /// Caller-chosen uniqueness value binding the attestation to one attempt.
    pub nonce: String,
    /// Unix seconds at which the attestation was issued.
    pub issued_at: i64,
    /// Unix seconds at which the attestation stops being valid (exclusive).
    pub expires_at: i64,
    /// Hex-encoded Ed25519 signature over the domain-separated canonical body.
    pub sig: String,
}

/// Why an attestation signature could not be accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureProblem {
    /// The supplied public key is not a valid 32-byte Ed25519 key.
    InvalidPublicKey,
    /// `sig` is not 64 bytes of hex.
    MalformedSignature,
    /// The Ed25519 signature does not verify over the canonical body.
    InvalidSignature,
}

impl fmt::Display for SignatureProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKey => f.write_str("public key is not a valid Ed25519 key"),
            Self::MalformedSignature => f.write_str("signature is not 64 bytes of hex"),
            Self::InvalidSignature => f.write_str("Ed25519 signature does not verify"),
        }
    }
}

impl std::error::Error for SignatureProblem {}

/// The exact JSON body covered by an attestation signature (everything except
/// `sig`).
pub fn attestation_payload(att: &Attestation) -> Value {
    json!({
        "verifier_id": att.verifier_id,
        "decision_hash": att.decision_hash,
        "verdict": att.verdict.as_str(),
        "nonce": att.nonce,
        "issued_at": att.issued_at,
        "expires_at": att.expires_at,
    })
}

/// The exact bytes an attestation signature covers:
/// `ATTESTATION_DOMAIN || canonical_json(attestation_payload(att))`.
pub fn attestation_signing_bytes(att: &Attestation) -> Vec<u8> {
    let canonical = canonical_json(&attestation_payload(att));
    let mut bytes = Vec::with_capacity(ATTESTATION_DOMAIN.len() + canonical.len());
    bytes.extend_from_slice(ATTESTATION_DOMAIN);
    bytes.extend_from_slice(canonical.as_bytes());
    bytes
}

/// Lowercase hex encoding of a signing key's Ed25519 public key.
pub fn public_key_hex(signing_key: &SigningKey) -> String {
    hex::encode(signing_key.verifying_key().to_bytes())
}

/// Verify one attestation's Ed25519 signature against a hex public key.
pub fn verify_attestation_signature(
    att: &Attestation,
    public_key_hex: &str,
) -> Result<(), SignatureProblem> {
    let key_bytes = hex::decode(public_key_hex).map_err(|_| SignatureProblem::InvalidPublicKey)?;
    let key_array: [u8; 32] = key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| SignatureProblem::InvalidPublicKey)?;
    let verifying_key =
        VerifyingKey::from_bytes(&key_array).map_err(|_| SignatureProblem::InvalidPublicKey)?;
    let sig_bytes = hex::decode(&att.sig).map_err(|_| SignatureProblem::MalformedSignature)?;
    let signature =
        Signature::from_slice(&sig_bytes).map_err(|_| SignatureProblem::MalformedSignature)?;
    verifying_key
        .verify_strict(&attestation_signing_bytes(att), &signature)
        .map_err(|_| SignatureProblem::InvalidSignature)
}

impl Attestation {
    /// Sign a fresh attestation with `signing_key`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        signing_key: &SigningKey,
        verifier_id: impl Into<String>,
        decision_hash: impl Into<String>,
        verdict: Verdict,
        nonce: impl Into<String>,
        issued_at: i64,
        expires_at: i64,
    ) -> Self {
        let mut attestation = Self {
            verifier_id: verifier_id.into(),
            decision_hash: decision_hash.into(),
            verdict,
            nonce: nonce.into(),
            issued_at,
            expires_at,
            sig: String::new(),
        };
        let signature = signing_key.sign(&attestation_signing_bytes(&attestation));
        attestation.sig = hex::encode(signature.to_bytes());
        attestation
    }

    /// Verify this attestation's signature against a hex Ed25519 public key.
    pub fn verify_signature(&self, public_key_hex: &str) -> Result<(), SignatureProblem> {
        verify_attestation_signature(self, public_key_hex)
    }
}

/// The quorum rule a verifier pins out of band.
///
/// * `k` — minimum number of distinct valid `allow` attestations.
/// * `n` — expected number of allowed verifiers; must equal
///   `allowed_verifiers.len()`.
/// * `allowed_verifiers` — `verifier_id -> Ed25519 public key (hex)`; every
///   key must be valid and distinct.
/// * `ttl` — maximum lifetime of an attestation in seconds
///   (`0 < expires_at - issued_at <= ttl`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumPolicy {
    pub k: usize,
    pub n: usize,
    pub allowed_verifiers: BTreeMap<String, String>,
    pub ttl: u64,
}

impl QuorumPolicy {
    /// Check structural soundness. Fails closed on zero thresholds, `k > n`,
    /// `n != allowed_verifiers.len()`, zero TTL, empty ids, malformed keys and
    /// duplicate public keys (one signing key must never count twice).
    pub fn validate(&self) -> Result<(), String> {
        if self.k == 0 {
            return Err("k must be at least 1".to_string());
        }
        if self.n == 0 {
            return Err("n must be at least 1".to_string());
        }
        if self.k > self.n {
            return Err(format!("k ({}) must not exceed n ({})", self.k, self.n));
        }
        if self.allowed_verifiers.len() != self.n {
            return Err(format!(
                "n ({}) must equal the number of allowed_verifiers ({})",
                self.n,
                self.allowed_verifiers.len()
            ));
        }
        if self.ttl == 0 {
            return Err("ttl must be greater than 0 seconds".to_string());
        }
        let mut seen_keys: BTreeMap<[u8; 32], &str> = BTreeMap::new();
        for (verifier_id, key_hex) in &self.allowed_verifiers {
            if verifier_id.trim().is_empty() {
                return Err("allowed_verifiers must not contain an empty verifier id".to_string());
            }
            let key_bytes = hex::decode(key_hex).map_err(|_| {
                format!("allowed verifier `{verifier_id}` public key is not valid hex")
            })?;
            let key_array: [u8; 32] = key_bytes.as_slice().try_into().map_err(|_| {
                format!(
                    "allowed verifier `{verifier_id}` public key must be 32 bytes (64 hex chars)"
                )
            })?;
            if VerifyingKey::from_bytes(&key_array).is_err() {
                return Err(format!(
                    "allowed verifier `{verifier_id}` public key is not a valid Ed25519 point"
                ));
            }
            if let Some(previous) = seen_keys.insert(key_array, verifier_id.as_str()) {
                return Err(format!(
                    "allowed verifiers `{previous}` and `{verifier_id}` share the same public key; keys must be distinct"
                ));
            }
        }
        Ok(())
    }

    /// BLAKE3 hex digest of the canonical policy JSON.
    pub fn policy_hash(&self) -> String {
        let value = json!({
            "k": self.k,
            "n": self.n,
            "allowed_verifiers": self.allowed_verifiers,
            "ttl": self.ttl,
        });
        blake3::hash(canonical_json(&value).as_bytes())
            .to_hex()
            .to_string()
    }
}

fn default_certificate_format() -> String {
    CERTIFICATE_FORMAT.to_string()
}

/// A quorum certificate: `k`-of-`n` signed attestations over one decision and
/// one nonce.
///
/// The embedded `policy` travels with the certificate so the artifact is
/// self-describing, but it is **not** a trust anchor: callers must pass the
/// policy they pinned out of band to [`verify_quorum`], which rejects any
/// mismatch. `format` is defaulted on deserialization so a minimal JSON
/// document still parses; verification requires [`CERTIFICATE_FORMAT`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumCertificate {
    #[serde(default = "default_certificate_format")]
    pub format: String,
    /// BLAKE3 hex digest every attestation must be over.
    pub decision_hash: String,
    /// Nonce every attestation must be over.
    pub nonce: String,
    /// The policy the certificate was issued under (transport copy).
    pub policy: QuorumPolicy,
    /// The collected attestations.
    pub attestations: Vec<Attestation>,
}

impl QuorumCertificate {
    /// Build a certificate with the canonical format marker.
    pub fn new(
        decision_hash: impl Into<String>,
        nonce: impl Into<String>,
        policy: QuorumPolicy,
        attestations: Vec<Attestation>,
    ) -> Self {
        Self {
            format: CERTIFICATE_FORMAT.to_string(),
            decision_hash: decision_hash.into(),
            nonce: nonce.into(),
            policy,
            attestations,
        }
    }
}

/// Enumerated reasons a quorum certificate is rejected.
///
/// Every variant serializes with a stable `code` field
/// (`{"code":"unknown_verifier","verifier_id":"..."}`), so reports can be
/// consumed without string matching on prose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum Violation {
    /// `format` is not `qat-quorum-cert/1`.
    UnsupportedFormat { format: String },
    /// The trusted policy itself is structurally invalid.
    InvalidPolicy { reason: String },
    /// The certificate's embedded policy differs from the pinned policy.
    PolicyMismatch,
    /// The certificate's `decision_hash` is empty.
    EmptyDecisionHash,
    /// The certificate's `nonce` is empty.
    EmptyNonce,
    /// A second attestation from an already-counted verifier id.
    DuplicateVerifier { verifier_id: String },
    /// A verifier id that is not in `allowed_verifiers`.
    UnknownVerifier { verifier_id: String },
    /// Allowed verifier key could not be parsed (unreachable after policy validation).
    InvalidVerifierKey { verifier_id: String },
    /// `sig` is not 64 bytes of hex.
    MalformedSignature { verifier_id: String },
    /// The Ed25519 signature does not verify over the canonical body.
    InvalidSignature { verifier_id: String },
    /// The attestation was signed over a different `decision_hash`.
    DecisionHashMismatch { verifier_id: String },
    /// The attestation was signed over a different `nonce`.
    NonceMismatch { verifier_id: String },
    /// The verifier signed `deny`; all attestations in a valid certificate must allow.
    VerdictNotAllow { verifier_id: String },
    /// `now >= expires_at`.
    AttestationExpired { verifier_id: String },
    /// `issued_at > now`.
    AttestationNotYetValid { verifier_id: String },
    /// `expires_at <= issued_at`.
    InvalidValidityWindow { verifier_id: String },
    /// `expires_at - issued_at` exceeds the policy TTL.
    TtlExceeded { verifier_id: String, ttl: u64 },
    /// Fewer than `k` distinct valid `allow` attestations were counted.
    InsufficientQuorum { allow: usize, k: usize },
}

impl Violation {
    /// Stable machine-readable code (matches the serialized `code` field).
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedFormat { .. } => "unsupported_format",
            Self::InvalidPolicy { .. } => "invalid_policy",
            Self::PolicyMismatch => "policy_mismatch",
            Self::EmptyDecisionHash => "empty_decision_hash",
            Self::EmptyNonce => "empty_nonce",
            Self::DuplicateVerifier { .. } => "duplicate_verifier",
            Self::UnknownVerifier { .. } => "unknown_verifier",
            Self::InvalidVerifierKey { .. } => "invalid_verifier_key",
            Self::MalformedSignature { .. } => "malformed_signature",
            Self::InvalidSignature { .. } => "invalid_signature",
            Self::DecisionHashMismatch { .. } => "decision_hash_mismatch",
            Self::NonceMismatch { .. } => "nonce_mismatch",
            Self::VerdictNotAllow { .. } => "verdict_not_allow",
            Self::AttestationExpired { .. } => "attestation_expired",
            Self::AttestationNotYetValid { .. } => "attestation_not_yet_valid",
            Self::InvalidValidityWindow { .. } => "invalid_validity_window",
            Self::TtlExceeded { .. } => "ttl_exceeded",
            Self::InsufficientQuorum { .. } => "insufficient_quorum",
        }
    }
}

/// Result of verifying one certificate against a pinned policy at one instant.
///
/// Counts partition the submitted attestations: each attestation lands in
/// exactly one of `allow_count` (fully valid allow), `deny_count` (otherwise
/// valid deny) or `invalid_count` (unknown, duplicate, bad signature, wrong
/// binding, bad window). `valid` is true only when there are no violations and
/// `allow_count >= k`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    /// Overall verdict.
    pub valid: bool,
    /// Decision hash the certificate claims.
    pub decision_hash: String,
    /// Nonce the certificate claims.
    pub nonce: String,
    /// BLAKE3 digest of the pinned trusted policy.
    pub policy_hash: String,
    /// Threshold from the pinned policy.
    pub k: usize,
    /// Allowed-verifier count from the pinned policy.
    pub n: usize,
    /// Distinct, allowed, fully valid `allow` attestations.
    pub allow_count: usize,
    /// Otherwise-valid `deny` attestations.
    pub deny_count: usize,
    /// Attestations rejected for a reason other than a valid deny.
    pub invalid_count: usize,
    /// Every failure found, in evaluation order.
    pub violations: Vec<Violation>,
}

impl VerificationReport {
    /// Stable codes for the reported violations, in evaluation order.
    pub fn violation_codes(&self) -> Vec<&'static str> {
        self.violations.iter().map(Violation::code).collect()
    }

    /// True when any violation carries `code`.
    pub fn has_code(&self, code: &str) -> bool {
        self.violations
            .iter()
            .any(|violation| violation.code() == code)
    }
}

/// Verify a quorum certificate against a **pinned** policy at `now_unix`.
///
/// The check is intentionally strict and fail-closed:
///
/// * The certificate's embedded policy must equal `trusted_policy`, and the
///   trusted policy must pass [`QuorumPolicy::validate`].
/// * Every submitted attestation must be from a distinct allowed verifier,
///   carry a valid Ed25519 signature, match the certificate's
///   `decision_hash` and `nonce`, lie inside `(issued_at, expires_at]` with
///   `expires_at - issued_at <= ttl`, and have verdict `allow`.
/// * At least `k` attestations must be counted as valid allows.
///
/// Any deny, unknown signer, duplicate, or malformed attestation invalidates
/// the certificate even when `k` valid allows are also present. This prevents
/// padding a certificate with junk or conflicting votes; an issuer simply
/// omits attestations that should not be part of the artifact.
pub fn verify_quorum(
    cert: &QuorumCertificate,
    trusted_policy: &QuorumPolicy,
    now_unix: i64,
) -> VerificationReport {
    let k = trusted_policy.k;
    let n = trusted_policy.n;
    let policy_hash = trusted_policy.policy_hash();
    let mut violations = Vec::new();

    if cert.format != CERTIFICATE_FORMAT {
        violations.push(Violation::UnsupportedFormat {
            format: cert.format.clone(),
        });
    }
    if let Err(reason) = trusted_policy.validate() {
        violations.push(Violation::InvalidPolicy { reason });
        return VerificationReport {
            valid: false,
            decision_hash: cert.decision_hash.clone(),
            nonce: cert.nonce.clone(),
            policy_hash,
            k,
            n,
            allow_count: 0,
            deny_count: 0,
            invalid_count: cert.attestations.len(),
            violations,
        };
    }
    if cert.policy != *trusted_policy {
        violations.push(Violation::PolicyMismatch);
    }
    if cert.decision_hash.trim().is_empty() {
        violations.push(Violation::EmptyDecisionHash);
    }
    if cert.nonce.trim().is_empty() {
        violations.push(Violation::EmptyNonce);
    }

    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut allow_count = 0usize;
    let mut deny_count = 0usize;
    let mut invalid_count = 0usize;

    for att in &cert.attestations {
        let Some(key_hex) = trusted_policy.allowed_verifiers.get(&att.verifier_id) else {
            violations.push(Violation::UnknownVerifier {
                verifier_id: att.verifier_id.clone(),
            });
            invalid_count += 1;
            continue;
        };
        if !seen.insert(att.verifier_id.as_str()) {
            violations.push(Violation::DuplicateVerifier {
                verifier_id: att.verifier_id.clone(),
            });
            invalid_count += 1;
            continue;
        }
        match verify_attestation_signature(att, key_hex) {
            Ok(()) => {}
            Err(SignatureProblem::InvalidPublicKey) => {
                violations.push(Violation::InvalidVerifierKey {
                    verifier_id: att.verifier_id.clone(),
                });
                invalid_count += 1;
                continue;
            }
            Err(SignatureProblem::MalformedSignature) => {
                violations.push(Violation::MalformedSignature {
                    verifier_id: att.verifier_id.clone(),
                });
                invalid_count += 1;
                continue;
            }
            Err(SignatureProblem::InvalidSignature) => {
                violations.push(Violation::InvalidSignature {
                    verifier_id: att.verifier_id.clone(),
                });
                invalid_count += 1;
                continue;
            }
        }

        let mut local: Vec<Violation> = Vec::new();
        if att.decision_hash != cert.decision_hash {
            local.push(Violation::DecisionHashMismatch {
                verifier_id: att.verifier_id.clone(),
            });
        }
        if att.nonce != cert.nonce {
            local.push(Violation::NonceMismatch {
                verifier_id: att.verifier_id.clone(),
            });
        }
        let mut window_ok = false;
        match att.expires_at.checked_sub(att.issued_at) {
            Some(delta) if delta > 0 => {
                window_ok = true;
                if delta as u64 > trusted_policy.ttl {
                    window_ok = false;
                    local.push(Violation::TtlExceeded {
                        verifier_id: att.verifier_id.clone(),
                        ttl: trusted_policy.ttl,
                    });
                }
            }
            _ => local.push(Violation::InvalidValidityWindow {
                verifier_id: att.verifier_id.clone(),
            }),
        }
        if window_ok {
            if att.issued_at > now_unix {
                local.push(Violation::AttestationNotYetValid {
                    verifier_id: att.verifier_id.clone(),
                });
            }
            if now_unix >= att.expires_at {
                local.push(Violation::AttestationExpired {
                    verifier_id: att.verifier_id.clone(),
                });
            }
        }
        if !local.is_empty() {
            violations.extend(local);
            invalid_count += 1;
            continue;
        }
        match att.verdict {
            Verdict::Allow => allow_count += 1,
            Verdict::Deny => {
                deny_count += 1;
                violations.push(Violation::VerdictNotAllow {
                    verifier_id: att.verifier_id.clone(),
                });
            }
        }
    }

    if allow_count < trusted_policy.k {
        violations.push(Violation::InsufficientQuorum {
            allow: allow_count,
            k: trusted_policy.k,
        });
    }

    let valid = violations.is_empty() && allow_count >= trusted_policy.k;
    VerificationReport {
        valid,
        decision_hash: cert.decision_hash.clone(),
        nonce: cert.nonce.clone(),
        policy_hash,
        k,
        n,
        allow_count,
        deny_count,
        invalid_count,
        violations,
    }
}

/// The three verifier ids provisioned by the built-in demo.
///
/// These are **stand-ins**, not real independent parties: one symbolic T0
/// gate, one local classifier and one critic, all simulated in-process from
/// public, hard-coded seeds. They demonstrate the certificate mechanics only;
/// never use the demo keys or policy for real authorization.
pub const DEMO_VERIFIER_IDS: [&str; DEMO_N] = ["T0", "classifier", "critic"];

const DEMO_SEEDS: [u8; DEMO_N] = [0x11, 0x22, 0x33];

/// The demo's hard-coded Ed25519 signing keys (public knowledge — demo only).
pub fn demo_signing_keys() -> Vec<(&'static str, SigningKey)> {
    DEMO_VERIFIER_IDS
        .iter()
        .zip(DEMO_SEEDS.iter())
        .map(|(id, seed)| (*id, SigningKey::from_bytes(&[*seed; 32])))
        .collect()
}

/// The 2-of-3 policy over the three demo stand-ins.
pub fn demo_policy() -> QuorumPolicy {
    let allowed_verifiers = demo_signing_keys()
        .into_iter()
        .map(|(id, key)| (id.to_string(), public_key_hex(&key)))
        .collect();
    QuorumPolicy {
        k: DEMO_K,
        n: DEMO_N,
        allowed_verifiers,
        ttl: DEMO_TTL_SECS,
    }
}

/// The high-risk action the demo asks the quorum to authorize.
pub fn demo_decision() -> Value {
    json!({
        "action": "release-high-risk-payload",
        "tool": "qat-quorum-demo",
        "target": "production://demo/high-risk-action",
        "requested_by": "operator",
        "risk": "high",
    })
}

/// BLAKE3 hex digest of the canonical demo decision JSON.
pub fn demo_decision_hash() -> String {
    let canonical = canonical_json(&demo_decision());
    blake3::hash(canonical.as_bytes()).to_hex().to_string()
}

/// Everything produced by one demo run.
#[derive(Debug, Clone)]
pub struct DemoOutcome {
    /// The decision that was authorized.
    pub decision: Value,
    /// The 2-of-3 certificate with all three stand-ins' `allow` attestations.
    pub certificate: QuorumCertificate,
    /// Verification at the issuance instant (must be valid).
    pub report: VerificationReport,
    /// Verifier ids that signed.
    pub signers: Vec<String>,
    /// Verifier ids that did not sign (empty in the default demo).
    pub withheld: Vec<String>,
}

/// Build and self-verify the built-in 2-of-3 demo certificate.
///
/// All three stand-ins sign `allow`; the policy needs only two. The nonce is
/// derived deterministically from the decision hash and `now_unix` so repeated
/// runs are reproducible. Signatures are real Ed25519 signatures made with the
/// public demo seeds.
pub fn demo_certificate(now_unix: i64) -> DemoOutcome {
    let policy = demo_policy();
    let decision = demo_decision();
    let decision_hash = demo_decision_hash();
    let nonce_input = format!("qat-quorum-demo-nonce:{decision_hash}:{now_unix}");
    let nonce = blake3::hash(nonce_input.as_bytes()).to_hex().to_string();
    let expires_at = now_unix.saturating_add(DEMO_TTL_SECS as i64);

    let mut attestations = Vec::new();
    let mut signers = Vec::new();
    for (id, key) in demo_signing_keys() {
        attestations.push(Attestation::sign(
            &key,
            id,
            &decision_hash,
            Verdict::Allow,
            &nonce,
            now_unix,
            expires_at,
        ));
        signers.push(id.to_string());
    }

    let certificate = QuorumCertificate::new(decision_hash, nonce, policy.clone(), attestations);
    let report = verify_quorum(&certificate, &policy, now_unix);
    debug_assert!(report.valid, "built-in demo certificate must self-verify");

    DemoOutcome {
        decision,
        certificate,
        report,
        signers,
        withheld: Vec::new(),
    }
}
