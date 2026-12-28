//! Signed proof-of-effect receipt data model and deterministic policy verdict.

use serde::{Deserialize, Serialize};

use crate::crypto::{canonical_json, sha256_prefixed};
use crate::policy::AegisPolicy;
use crate::snapshot::{FileDigest, TreeManifest};
use crate::AegisError;

/// Receipt schema.
pub const RECEIPT_SCHEMA: &str = "qat-aegis.receipt/1";
/// Bundle schema.
pub const BUNDLE_SCHEMA: &str = "qat-aegis.bundle/1";
/// Verify report schema.
pub const VERIFY_REPORT_SCHEMA: &str = "qat-aegis-verify-report/1";
/// Transaction ledger node schema.
pub const TRANSACTION_NODE_SCHEMA: &str = "qat-aegis.transaction/1";
/// Decision ledger node schema.
pub const DECISION_NODE_SCHEMA: &str = "qat-aegis.decision/1";
/// Effect ledger node schema.
pub const EFFECT_NODE_SCHEMA: &str = "qat-aegis.effect/1";
/// Schema for the optional post-execution authorization binding in a receipt.
pub const AUTHORIZATION_BINDING_SCHEMA: &str = "qat-aegis.authorization-binding/1";
/// Schema of the measured OS confinement report embedded in a receipt.
pub const CONFINEMENT_REPORT_SCHEMA: &str = "qat.sandbox.report/1";

/// Evidence/authorization artifact kinds accepted by [`AuthorizationBinding`].
const AUTHORIZATION_KINDS: [&str; 4] = [
    "wag-token",
    "agent-passport",
    "approval-evidence",
    "remote-effect-evidence",
];
/// Digest algorithm recorded by [`AuthorizationBinding`].
const AUTHORIZATION_DIGEST_ALGORITHM: &str = "sha-256";
/// Maximum length (in characters) of the optional `action_id` / `issuer` text.
const MAX_AUTHORIZATION_TEXT_CHARS: usize = 256;

/// Optional cryptographic binding from a receipt to the authorization artifact
/// that was used for the action.
///
/// The binding commits to the **SHA-256 digest** of a WAG token, Agent
/// Passport, locally produced QAT approval-evidence record, or canonical
/// remote-effect adapter evidence and never stores the raw artifact. It is signed as part of
/// the receipt (content id, transaction node and ledger proof). It is a hash
/// binding only: Aegis does not validate token or passport signatures, expiry,
/// issuer, audience or proof-of-possession, and it does not prove that the
/// authorization was sufficient for the action. See `docs/AUTH_BINDING.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationBinding {
    /// Must be [`AUTHORIZATION_BINDING_SCHEMA`].
    pub schema: String,
    /// `wag-token`, `agent-passport`, `approval-evidence`, or `remote-effect-evidence` (exact lowercase).
    pub kind: String,
    /// Must be `sha-256`.
    pub algorithm: String,
    /// 64 lowercase hex characters: SHA-256 of the token/passport artifact.
    pub digest: String,
    /// Optional action identifier the authorization was issued for (metadata).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
    /// Optional issuer label for the authorization artifact (metadata).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
}

impl AuthorizationBinding {
    /// Construct a normalized binding from the kind, artifact digest and
    /// optional metadata. Kind and digest are trimmed and lowercased; optional
    /// text is trimmed. Invalid values are rejected with [`AegisError::Invalid`].
    pub fn new(
        kind: &str,
        digest: &str,
        action_id: Option<&str>,
        issuer: Option<&str>,
    ) -> Result<Self, AegisError> {
        let binding = Self {
            schema: AUTHORIZATION_BINDING_SCHEMA.to_string(),
            kind: kind.trim().to_ascii_lowercase(),
            algorithm: AUTHORIZATION_DIGEST_ALGORITHM.to_string(),
            digest: digest.trim().to_ascii_lowercase(),
            action_id: normalize_optional_text("action_id", action_id)?,
            issuer: normalize_optional_text("issuer", issuer)?,
        };
        binding.validate()?;
        Ok(binding)
    }

    /// Validate the schema, kind, algorithm, digest format and metadata bounds.
    /// Values are checked as stored: an uppercase or padded digest is rejected
    /// here even though [`AuthorizationBinding::new`] normalizes input.
    pub fn validate(&self) -> Result<(), AegisError> {
        if self.schema != AUTHORIZATION_BINDING_SCHEMA {
            return Err(AegisError::Invalid(format!(
                "authorization binding schema {:?} is not {AUTHORIZATION_BINDING_SCHEMA:?}",
                self.schema
            )));
        }
        if !AUTHORIZATION_KINDS.contains(&self.kind.as_str()) {
            return Err(AegisError::Invalid(format!(
                "authorization binding kind {:?} is not one of: {}",
                self.kind,
                AUTHORIZATION_KINDS.join(", ")
            )));
        }
        if self.algorithm != AUTHORIZATION_DIGEST_ALGORITHM {
            return Err(AegisError::Invalid(format!(
                "authorization binding algorithm {:?} is not {AUTHORIZATION_DIGEST_ALGORITHM:?}",
                self.algorithm
            )));
        }
        validate_digest("authorization binding digest", &self.digest)?;
        validate_optional_text("action_id", self.action_id.as_deref())?;
        validate_optional_text("issuer", self.issuer.as_deref())?;
        Ok(())
    }
}

/// Verifier expectations for an authorization binding.
///
/// Any supplied expectation (a required binding, an expected kind or an
/// expected digest) makes verification require a binding. A matching
/// expectation proves the receipt names the expected artifact kind/digest; it
/// does not prove the authorization artifact itself is valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationExpectation {
    /// Fail verification when the receipt carries no authorization binding.
    pub require_binding: bool,
    /// Expected normalized binding kind, if any.
    pub expected_kind: Option<String>,
    /// Expected normalized 64-hex SHA-256 digest, if any.
    pub expected_digest: Option<String>,
}

impl AuthorizationExpectation {
    /// Construct expectations, validating and normalizing supplied values.
    /// Supplying a kind or digest implies `require_binding`.
    pub fn new(
        require_binding: bool,
        expected_kind: Option<&str>,
        expected_digest: Option<&str>,
    ) -> Result<Self, AegisError> {
        let expected_kind = match expected_kind {
            Some(kind) => {
                let normalized = kind.trim().to_ascii_lowercase();
                if !AUTHORIZATION_KINDS.contains(&normalized.as_str()) {
                    return Err(AegisError::Invalid(format!(
                        "expected authorization kind {:?} is not one of: {}",
                        kind,
                        AUTHORIZATION_KINDS.join(", ")
                    )));
                }
                Some(normalized)
            }
            None => None,
        };
        let expected_digest = match expected_digest {
            Some(digest) => {
                let normalized = digest.trim().to_ascii_lowercase();
                validate_digest("expected authorization digest", &normalized)?;
                Some(normalized)
            }
            None => None,
        };
        Ok(Self {
            require_binding: require_binding
                || expected_kind.is_some()
                || expected_digest.is_some(),
            expected_kind,
            expected_digest,
        })
    }

    /// Whether verification must add an `authorization-binding` check.
    pub fn requires_check(&self) -> bool {
        self.require_binding || self.expected_kind.is_some() || self.expected_digest.is_some()
    }
}

fn validate_digest(label: &str, digest: &str) -> Result<(), AegisError> {
    let valid = digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !valid {
        return Err(AegisError::Invalid(format!(
            "{label} must be 64 lowercase hex characters (SHA-256), got {} character(s)",
            digest.chars().count()
        )));
    }
    Ok(())
}

fn validate_optional_text(field: &str, value: Option<&str>) -> Result<(), AegisError> {
    if let Some(value) = value {
        if value.trim().is_empty() {
            return Err(AegisError::Invalid(format!(
                "authorization binding {field} must not be empty when present"
            )));
        }
        if value.chars().count() > MAX_AUTHORIZATION_TEXT_CHARS {
            return Err(AegisError::Invalid(format!(
                "authorization binding {field} must be at most {MAX_AUTHORIZATION_TEXT_CHARS} characters"
            )));
        }
    }
    Ok(())
}

fn normalize_optional_text(field: &str, value: Option<&str>) -> Result<Option<String>, AegisError> {
    match value {
        None => Ok(None),
        Some(raw) => {
            let trimmed = raw.trim();
            validate_optional_text(field, Some(trimmed))?;
            Ok(Some(trimmed.to_string()))
        }
    }
}

/// One file effect, including its policy verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Effect {
    /// Created, modified or deleted.
    pub kind: crate::snapshot::EffectKind,
    /// Workspace-relative path with `/` separators.
    pub path: String,
    /// Digest before the transaction (`None` for created files).
    pub before: Option<FileDigest>,
    /// Digest after the transaction (`None` for deleted files).
    pub after: Option<FileDigest>,
    /// Bytes newly written (created/modified); zero for deletion.
    pub bytes_changed: u64,
    /// Signed display hint for the old content. Not derivable from tree hashes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_before: Option<String>,
    /// Signed display hint for the new content. Not derivable from tree hashes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_after: Option<String>,
    /// Whether this effect passed the policy.
    pub allowed: bool,
    /// Stable machine-readable reason codes for a refusal.
    pub reasons: Vec<String>,
}

/// Outcome of the effect policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionOutcome {
    Allow,
    Block,
}

/// Deterministic policy verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub outcome: DecisionOutcome,
    pub reasons: Vec<String>,
}

/// Whether a commit was requested and what happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitStatus {
    DryRun,
    Committed,
    RolledBack,
    Blocked,
    Failed,
}

/// What the commit stage did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRecord {
    pub requested: bool,
    pub status: CommitStatus,
    pub files_written: usize,
    pub files_deleted: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_matches_after: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Captured execution facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Execution {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_preview: Option<String>,
    #[serde(default)]
    pub sandbox_denials: Vec<String>,
}

impl Execution {
    /// Command succeeded: exited zero and did not time out.
    pub fn succeeded(&self) -> bool {
        !self.timed_out && self.exit_code == Some(0)
    }
}

/// Command identity without retaining raw arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operation {
    pub program: String,
    pub argv_sha256: String,
    pub argv_count: usize,
}

/// Non-sensitive workspace identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRef {
    pub label: String,
    pub path_sha256: String,
}

/// OS confinement actually applied to the trial child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfinementSummary {
    pub backend: String,
    pub enforced: bool,
    pub policy_id: String,
    pub denial_reporting: bool,
    pub notes: Vec<String>,
    /// `qat.sandbox.report/1` when the fields below were copied from the
    /// confinement backend's live report for this child. Legacy receipts omit
    /// this marker and serialize byte-identically to the original schema.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_schema: Option<String>,
    /// Landlock ABI negotiated for the child (Linux only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landlock_abi: Option<i32>,
    /// Whether seccomp was measured active on the child (Linux only).
    #[serde(default, skip_serializing_if = "is_false")]
    pub seccomp: bool,
    /// Whether cgroup-scoped BPF-LSM programs were attached (Linux only).
    #[serde(default, skip_serializing_if = "is_false")]
    pub bpf_lsm: bool,
    /// Session cgroup path used by the privileged Linux backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    /// AppContainer SID granted to the Windows child, when one was created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appcontainer_sid: Option<String>,
}

const fn is_false(value: &bool) -> bool {
    !*value
}

impl ConfinementSummary {
    /// Build the signed summary from the backend's report for this child.
    pub fn from_report(report: &qat_sandbox::ConfinementReport) -> Self {
        Self {
            backend: report.backend.as_str().to_string(),
            enforced: report.enforced,
            policy_id: report.policy_id.clone(),
            denial_reporting: report.denial_reporting,
            notes: report.notes.clone(),
            report_schema: Some(report.schema.clone()),
            landlock_abi: report.landlock_abi,
            seccomp: report.seccomp,
            bpf_lsm: report.bpf_lsm,
            cgroup: report.cgroup.clone(),
            appcontainer_sid: report.appcontainer_sid.clone(),
        }
    }

    /// Whether this summary carries measured kernel/sandbox evidence rather
    /// than the legacy five-field summary. Any measured field without the
    /// report-schema marker is treated as evidence and must validate.
    pub fn carries_measured_evidence(&self) -> bool {
        self.report_schema.is_some()
            || self.landlock_abi.is_some()
            || self.seccomp
            || self.bpf_lsm
            || self.cgroup.is_some()
            || self.appcontainer_sid.is_some()
    }

    /// Validate that the signed measured fields agree with the named backend.
    /// Legacy summaries return `Ok(None)` so old receipts keep the original
    /// 14/15 checks and content ids.
    pub fn validate_measured_evidence(&self) -> Result<Option<&'static str>, String> {
        if !self.carries_measured_evidence() {
            return Ok(None);
        }
        if self.report_schema.as_deref() != Some(CONFINEMENT_REPORT_SCHEMA) {
            return Err(format!(
                "measured confinement fields require report_schema {CONFINEMENT_REPORT_SCHEMA:?}"
            ));
        }
        match self.backend.as_str() {
            "unconfined" => {
                if self.enforced {
                    return Err("unconfined backend cannot report enforced=true".into());
                }
                if self.bpf_lsm || self.cgroup.is_some() || self.appcontainer_sid.is_some() {
                    return Err("unconfined backend carries privileged or Windows evidence".into());
                }
                if self.denial_reporting {
                    return Err("unconfined backend cannot report denial_reporting=true".into());
                }
                Ok(Some("measured confinement evidence: unconfined"))
            }
            "windows-appcontainer-job" => {
                if !self.enforced {
                    return Err("Windows AppContainer backend must report enforced=true".into());
                }
                match self.appcontainer_sid.as_deref() {
                    Some(sid) if sid.starts_with("S-1-15-2-") && sid.len() > 9 => {}
                    _ => {
                        return Err(
                            "Windows AppContainer backend requires a measured S-1-15-2-* SID"
                                .into(),
                        )
                    }
                }
                if self.landlock_abi.is_some()
                    || self.seccomp
                    || self.bpf_lsm
                    || self.cgroup.is_some()
                {
                    return Err("Windows AppContainer evidence contains Linux-only fields".into());
                }
                if self.denial_reporting {
                    return Err(
                        "Windows per-operation denial reporting is not implemented; it must be false"
                            .into(),
                    );
                }
                Ok(Some(
                    "measured confinement evidence: Windows AppContainer SID + Job Object",
                ))
            }
            "linux-landlock-seccomp" => {
                if self.appcontainer_sid.is_some() || self.bpf_lsm || self.cgroup.is_some() {
                    return Err(
                        "unprivileged Linux backend carries BPF, cgroup or AppContainer evidence"
                            .into(),
                    );
                }
                let abi = self
                    .landlock_abi
                    .ok_or_else(|| "Linux backend requires a measured landlock_abi".to_string())?;
                if abi < 1 {
                    return Err(format!("Landlock ABI must be >= 1, got {abi}"));
                }
                if self.enforced && !self.seccomp {
                    return Err("enforced Linux backend requires seccomp=true".into());
                }
                Ok(Some(
                    "measured confinement evidence: Landlock ABI + seccomp",
                ))
            }
            "linux-landlock-seccomp-bpf-lsm" => {
                if self.appcontainer_sid.is_some() {
                    return Err("Linux backend carries a Windows AppContainer SID".into());
                }
                let abi = self.landlock_abi.ok_or_else(|| {
                    "BPF-LSM backend requires a measured landlock_abi".to_string()
                })?;
                if abi < 1 {
                    return Err(format!("Landlock ABI must be >= 1, got {abi}"));
                }
                if !self.seccomp || !self.bpf_lsm {
                    return Err("BPF-LSM backend requires seccomp=true and bpf_lsm=true".into());
                }
                if !self.enforced {
                    return Err("BPF-LSM backend must report enforced=true".into());
                }
                match self.cgroup.as_deref() {
                    Some(path) if !path.trim().is_empty() => {}
                    _ => return Err("BPF-LSM backend requires a measured cgroup path".into()),
                }
                Ok(Some(
                    "measured confinement evidence: Landlock ABI + seccomp + cgroup-scoped BPF-LSM",
                ))
            }
            other => Err(format!(
                "unknown confinement backend {other:?} with measured evidence"
            )),
        }
    }
}

/// The complete proof-of-effect receipt. `id` is omitted while hashing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffectReceipt {
    /// Set only after the rest of the receipt is fixed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub schema: String,
    pub created_at_us: i64,
    pub actor: String,
    pub operation: Operation,
    pub workspace: WorkspaceRef,
    pub policy: AegisPolicy,
    pub policy_hash: String,
    pub confinement: ConfinementSummary,
    pub before_root: String,
    pub after_root: String,
    pub effects: Vec<Effect>,
    pub effect_root: String,
    pub execution: Execution,
    pub decision: Decision,
    pub commit: CommitRecord,
    /// Optional post-execution authorization binding. Covered by `compute_id`,
    /// the signed transaction node and the ledger proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<AuthorizationBinding>,
    /// Optional self-contained EAT/CWT attestation appraisal binding. Covered
    /// by `compute_id`, the signed transaction node and the ledger proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<qat_attest::AttestationBinding>,
}

impl EffectReceipt {
    /// Deterministic content id over the receipt with `id` omitted.
    pub fn compute_id(&self) -> Result<String, AegisError> {
        let mut copy = self.clone();
        copy.id = None;
        Ok(sha256_prefixed(
            "qat-aegis/receipt/v1",
            &canonical_json(&copy)?,
        ))
    }

    /// Assign the content id.
    pub fn seal_id(&mut self) -> Result<String, AegisError> {
        let id = self.compute_id()?;
        self.id = Some(id.clone());
        Ok(id)
    }

    /// Assigned id or an error.
    pub fn id(&self) -> Result<&str, AegisError> {
        self.id
            .as_deref()
            .ok_or_else(|| AegisError::Verify("receipt has no id".into()))
    }
}

/// Ledger anchors for the receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerRef {
    pub public_key: String,
    pub transaction_node_id: String,
    pub decision_node_id: String,
    pub effect_node_ids: Vec<String>,
    pub proof_head: String,
}

/// Self-contained evidence bundle: receipt, tree manifests, signed proof.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffectBundle {
    pub schema: String,
    pub receipt: EffectReceipt,
    pub tree_before: TreeManifest,
    pub tree_after: TreeManifest,
    pub proof: qat_ledger::SijillBundle,
    pub ledger: LedgerRef,
}

/// One check in a verification report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyCheck {
    pub id: String,
    pub ok: bool,
    pub detail: String,
}

/// Result of verifying a bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AegisVerifyReport {
    pub schema: String,
    pub valid: bool,
    pub receipt_id: Option<String>,
    pub proof_head: Option<String>,
    pub key_pinned: bool,
    pub verification_mode: String,
    pub checks: Vec<VerifyCheck>,
    pub issues: Vec<String>,
}

/// Compute the effect root from the effects array (including verdicts/previews).
pub fn effect_root(effects: &[Effect]) -> Result<String, AegisError> {
    Ok(sha256_prefixed(
        "qat-aegis/effects/v1",
        &canonical_json(&effects)?,
    ))
}

/// Evaluate policy over observed effects and execution facts.
///
/// This function is intentionally pure and deterministic: the same policy,
/// effects and execution facts always produce the same verdict and reason list.
pub fn evaluate_effects(
    policy: &AegisPolicy,
    effects: &mut [Effect],
    execution: &Execution,
) -> Decision {
    evaluate_effects_with_case(policy, effects, execution, cfg!(windows))
}

/// Evaluate a policy with explicit case semantics. The engine and verifier
/// pass the producer's recorded confinement backend; pure unit tests keep the
/// host default through [`evaluate_effects`].
pub fn evaluate_effects_with_case(
    policy: &AegisPolicy,
    effects: &mut [Effect],
    execution: &Execution,
    case_insensitive: bool,
) -> Decision {
    for effect in effects.iter_mut() {
        let mut reasons = Vec::new();
        if policy.write_denied_with(&effect.path, case_insensitive) {
            reasons.push("denied_path".to_string());
        } else {
            if !policy.write_allowed_with(&effect.path, case_insensitive) {
                reasons.push("write_not_allowed".to_string());
            }
            if effect.kind == crate::snapshot::EffectKind::Deleted && !policy.allow_delete {
                reasons.push("delete_not_allowed".to_string());
            }
        }
        effect.allowed = reasons.is_empty();
        effect.reasons = reasons;
    }
    let total_files = effects.len();
    let total_bytes: u64 = effects.iter().map(|effect| effect.bytes_changed).sum();
    let mut global = Vec::new();
    if total_files > policy.max_files_changed {
        global.push("max_files_changed_exceeded".to_string());
    }
    if total_bytes > policy.max_bytes_changed {
        global.push("max_bytes_changed_exceeded".to_string());
    }
    if execution.timed_out {
        global.push("execution_timed_out".to_string());
    } else if policy.commit_only_on_success && !execution.succeeded() {
        if execution.exit_code.is_some() {
            global.push("command_exited_nonzero".to_string());
        } else {
            global.push("command_not_successful".to_string());
        }
    }
    let mut reasons = Vec::new();
    for effect in effects.iter() {
        for reason in &effect.reasons {
            push_unique(&mut reasons, reason);
        }
    }
    for reason in &global {
        push_unique(&mut reasons, reason);
    }
    let outcome = if effects.iter().all(|effect| effect.allowed) && global.is_empty() {
        DecisionOutcome::Allow
    } else {
        DecisionOutcome::Block
    };
    Decision { outcome, reasons }
}

fn push_unique(list: &mut Vec<String>, value: &str) {
    if !list.iter().any(|item| item == value) {
        list.push(value.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::AegisPolicy;
    use crate::snapshot::EffectKind;

    fn effect(kind: EffectKind, path: &str, bytes: u64) -> Effect {
        Effect {
            kind,
            path: path.to_string(),
            before: None,
            after: None,
            bytes_changed: bytes,
            preview_before: None,
            preview_after: None,
            allowed: false,
            reasons: Vec::new(),
        }
    }

    fn execution(code: Option<i32>, timed_out: bool) -> Execution {
        Execution {
            exit_code: code,
            timed_out,
            duration_ms: 1,
            stdout_sha256: String::new(),
            stderr_sha256: String::new(),
            stdout_bytes: 0,
            stderr_bytes: 0,
            stdout_preview: None,
            stderr_preview: None,
            sandbox_denials: Vec::new(),
        }
    }

    #[test]
    fn allowed_effect_passes() {
        let policy = AegisPolicy::default();
        let mut effects = vec![effect(EffectKind::Modified, "src/lib.rs", 10)];
        let decision = evaluate_effects(&policy, &mut effects, &execution(Some(0), false));
        assert_eq!(decision.outcome, DecisionOutcome::Allow);
        assert!(effects[0].allowed);
        assert!(decision.reasons.is_empty());
    }

    #[test]
    fn outside_allowlist_is_blocked_with_stable_reason() {
        let policy = AegisPolicy::default();
        let mut effects = vec![effect(EffectKind::Modified, "Cargo.toml", 10)];
        let decision = evaluate_effects(&policy, &mut effects, &execution(Some(0), false));
        assert_eq!(decision.outcome, DecisionOutcome::Block);
        assert_eq!(effects[0].reasons, vec!["write_not_allowed"]);
        assert_eq!(decision.reasons, vec!["write_not_allowed"]);
    }

    #[test]
    fn secret_path_is_denied_even_if_pattern_broad() {
        let mut policy = AegisPolicy::default();
        policy.allow_write.push("**".into());
        let mut effects = vec![effect(EffectKind::Created, "src/.env", 10)];
        let decision = evaluate_effects(&policy, &mut effects, &execution(Some(0), false));
        assert_eq!(decision.outcome, DecisionOutcome::Block);
        assert_eq!(effects[0].reasons, vec!["denied_path"]);
    }

    #[test]
    fn delete_requires_both_allow_delete_and_path_grant() {
        let policy = AegisPolicy::default();
        let mut effects = vec![effect(EffectKind::Deleted, "src/old.rs", 0)];
        let decision = evaluate_effects(&policy, &mut effects, &execution(Some(0), false));
        assert_eq!(effects[0].reasons, vec!["delete_not_allowed"]);
        assert_eq!(decision.outcome, DecisionOutcome::Block);
    }

    #[test]
    fn global_limits_and_execution_failure_are_blocking() {
        let mut policy = AegisPolicy::default();
        policy.max_files_changed = 1;
        policy.max_bytes_changed = 5;
        let mut effects = vec![
            effect(EffectKind::Modified, "src/a.rs", 4),
            effect(EffectKind::Modified, "src/b.rs", 4),
        ];
        let decision = evaluate_effects(&policy, &mut effects, &execution(Some(1), false));
        assert_eq!(
            decision.reasons,
            vec![
                "max_files_changed_exceeded",
                "max_bytes_changed_exceeded",
                "command_exited_nonzero"
            ]
        );
    }

    #[test]
    fn receipt_id_changes_when_decision_changes() {
        let policy = AegisPolicy::default();
        let mut effects = vec![effect(EffectKind::Modified, "src/lib.rs", 10)];
        let decision = evaluate_effects(&policy, &mut effects, &execution(Some(0), false));
        let receipt = EffectReceipt {
            id: None,
            schema: RECEIPT_SCHEMA.into(),
            created_at_us: 1,
            actor: "t".into(),
            operation: Operation {
                program: "p".into(),
                argv_sha256: "a".into(),
                argv_count: 1,
            },
            workspace: WorkspaceRef {
                label: "w".into(),
                path_sha256: "p".into(),
            },
            policy: policy.clone(),
            policy_hash: policy.hash().unwrap(),
            confinement: ConfinementSummary {
                backend: "unconfined".into(),
                enforced: false,
                policy_id: String::new(),
                denial_reporting: false,
                notes: vec![],
                report_schema: None,
                landlock_abi: None,
                seccomp: false,
                bpf_lsm: false,
                cgroup: None,
                appcontainer_sid: None,
            },
            before_root: "b".into(),
            after_root: "a".into(),
            effects,
            effect_root: "e".into(),
            execution: execution(Some(0), false),
            decision: decision.clone(),
            commit: CommitRecord {
                requested: false,
                status: CommitStatus::DryRun,
                files_written: 0,
                files_deleted: 0,
                post_root: None,
                post_matches_after: None,
                error: None,
            },
            authorization: None,
            attestation: None,
        };
        let first = receipt.compute_id().unwrap();
        let mut altered = receipt.clone();
        altered.decision = Decision {
            outcome: DecisionOutcome::Block,
            reasons: vec!["forced".into()],
        };
        assert_ne!(first, altered.compute_id().unwrap());
    }

    #[test]
    fn authorization_binding_normalizes_and_expectations_require_a_match() {
        let digest = "AB".repeat(32);
        let binding = AuthorizationBinding::new(
            " WAG-Token ",
            &format!("  {digest}\n"),
            Some(" action-1 "),
            Some(" issuer "),
        )
        .expect("valid binding");
        assert_eq!(binding.schema, AUTHORIZATION_BINDING_SCHEMA);
        assert_eq!(binding.kind, "wag-token");
        assert_eq!(binding.algorithm, "sha-256");
        assert_eq!(binding.digest, "ab".repeat(32));
        assert_eq!(binding.action_id.as_deref(), Some("action-1"));
        assert_eq!(binding.issuer.as_deref(), Some("issuer"));
        assert!(binding.validate().is_ok());

        let passport = AuthorizationBinding::new("agent-passport", &digest, None, None).unwrap();
        assert_eq!(passport.kind, "agent-passport");
        assert!(passport.validate().is_ok());
        let bare = serde_json::to_value(&passport).unwrap();
        assert!(bare.get("action_id").is_none());
        assert!(bare.get("issuer").is_none());
        let roundtrip: AuthorizationBinding = serde_json::from_value(bare).unwrap();
        assert_eq!(roundtrip, passport);

        // Invalid binding inputs are rejected.
        let valid_digest = "ab".repeat(32);
        let remote_effect = AuthorizationBinding::new(
            "remote-effect-evidence",
            &valid_digest,
            Some("remote-action-1"),
            Some("remote-effect-evidence:adapter"),
        )
        .expect("remote-effect kind must be accepted");
        assert_eq!(remote_effect.kind, "remote-effect-evidence");
        assert!(remote_effect.validate().is_ok());

        for (kind, digest) in [
            ("oauth-token", valid_digest.clone()),
            ("wag_token", valid_digest.clone()),
            ("wag-token", "ab".repeat(31)),
            ("wag-token", "ab".repeat(33)),
            ("wag-token", "zz".repeat(32)),
            ("wag-token", String::new()),
        ] {
            assert!(
                AuthorizationBinding::new(kind, &digest, None, None).is_err(),
                "kind {kind:?} digest {digest:?} must be rejected"
            );
        }
        assert!(
            AuthorizationBinding::new("wag-token", &valid_digest, Some("   "), None).is_err(),
            "whitespace-only action_id must be rejected"
        );
        assert!(
            AuthorizationBinding::new("wag-token", &valid_digest, None, Some("")).is_err(),
            "empty issuer must be rejected"
        );
        assert!(
            AuthorizationBinding::new("wag-token", &valid_digest, Some(&"a".repeat(257)), None)
                .is_err(),
            "action_id longer than 256 characters must be rejected"
        );
        assert!(
            AuthorizationBinding::new("wag-token", &valid_digest, Some(&"a".repeat(256)), None)
                .is_ok(),
            "action_id of exactly 256 characters is allowed"
        );

        // Structural validation catches non-normalized or malformed stored values.
        let mut bad = binding.clone();
        bad.kind = "WAG-TOKEN".into();
        assert!(bad.validate().is_err());
        let mut bad = binding.clone();
        bad.schema = "qat-aegis.authorization-binding/2".into();
        assert!(bad.validate().is_err());
        let mut bad = binding.clone();
        bad.algorithm = "sha-512".into();
        assert!(bad.validate().is_err());
        let mut bad = binding.clone();
        bad.digest = binding.digest.to_uppercase();
        assert!(bad.validate().is_err());
        let mut bad = binding.clone();
        bad.action_id = Some(String::new());
        assert!(bad.validate().is_err());
        let mut bad = binding.clone();
        bad.issuer = Some(" ".into());
        assert!(bad.validate().is_err());
        let mut bad = binding.clone();
        bad.issuer = Some("i".repeat(257));
        assert!(bad.validate().is_err());

        // The expectation constructor normalizes and implies requirement.
        let expectation = AuthorizationExpectation::new(
            false,
            Some(" Agent-Passport "),
            Some(&format!(" {digest} ")),
        )
        .unwrap();
        assert!(expectation.require_binding);
        assert!(expectation.requires_check());
        let normalized_digest = "ab".repeat(32);
        assert_eq!(expectation.expected_kind.as_deref(), Some("agent-passport"));
        assert_eq!(
            expectation.expected_digest.as_deref(),
            Some(normalized_digest.as_str())
        );
        let empty = AuthorizationExpectation::new(false, None, None).unwrap();
        assert!(!empty.require_binding);
        assert!(!empty.requires_check());
        let required = AuthorizationExpectation::new(true, None, None).unwrap();
        assert!(required.require_binding);
        assert!(required.requires_check());
        assert!(AuthorizationExpectation::new(false, Some("oauth-token"), None).is_err());
        assert!(AuthorizationExpectation::new(false, None, Some("not-a-digest")).is_err());
        assert!(AuthorizationExpectation::new(false, None, Some(&"ab".repeat(31))).is_err());
    }

    fn measured_summary(backend: &str) -> ConfinementSummary {
        ConfinementSummary {
            backend: backend.into(),
            enforced: true,
            policy_id: "policy".into(),
            denial_reporting: false,
            notes: vec![],
            report_schema: Some(CONFINEMENT_REPORT_SCHEMA.into()),
            landlock_abi: None,
            seccomp: false,
            bpf_lsm: false,
            cgroup: None,
            appcontainer_sid: None,
        }
    }

    #[test]
    fn legacy_confinement_summary_serializes_without_measured_fields() {
        let legacy = ConfinementSummary {
            backend: "unconfined".into(),
            enforced: false,
            policy_id: String::new(),
            denial_reporting: false,
            notes: vec![],
            report_schema: None,
            landlock_abi: None,
            seccomp: false,
            bpf_lsm: false,
            cgroup: None,
            appcontainer_sid: None,
        };
        let value = serde_json::to_value(&legacy).unwrap();
        let object = value.as_object().unwrap();
        assert_eq!(object.len(), 5);
        assert!(!legacy.carries_measured_evidence());
        assert_eq!(legacy.validate_measured_evidence().unwrap(), None);
    }

    #[test]
    fn measured_windows_evidence_requires_sid_and_rejects_denial_claim() {
        let mut windows = measured_summary("windows-appcontainer-job");
        assert!(windows.validate_measured_evidence().is_err());
        windows.appcontainer_sid = Some("S-1-15-2-100-200-300".into());
        assert_eq!(
            windows.validate_measured_evidence().unwrap(),
            Some("measured confinement evidence: Windows AppContainer SID + Job Object")
        );
        let value = serde_json::to_value(&windows).unwrap();
        assert_eq!(value["report_schema"], CONFINEMENT_REPORT_SCHEMA);
        assert_eq!(value["appcontainer_sid"], "S-1-15-2-100-200-300");
        assert!(value.get("landlock_abi").is_none());
        assert!(value.get("seccomp").is_none());
        windows.denial_reporting = true;
        assert!(windows.validate_measured_evidence().is_err());
    }

    #[test]
    fn measured_linux_evidence_matches_backend() {
        let mut landlock = measured_summary("linux-landlock-seccomp");
        landlock.landlock_abi = Some(5);
        landlock.seccomp = true;
        assert!(landlock.validate_measured_evidence().is_ok());
        landlock.bpf_lsm = true;
        assert!(landlock.validate_measured_evidence().is_err());

        let mut bpf = measured_summary("linux-landlock-seccomp-bpf-lsm");
        bpf.landlock_abi = Some(6);
        bpf.seccomp = true;
        bpf.bpf_lsm = true;
        bpf.cgroup = Some("/sys/fs/cgroup/qat/session".into());
        bpf.denial_reporting = true;
        assert_eq!(
            bpf.validate_measured_evidence().unwrap(),
            Some("measured confinement evidence: Landlock ABI + seccomp + cgroup-scoped BPF-LSM")
        );
        bpf.cgroup = None;
        assert!(bpf.validate_measured_evidence().is_err());
    }

    #[test]
    fn measured_fields_without_marker_are_rejected() {
        let mut summary = measured_summary("windows-appcontainer-job");
        summary.appcontainer_sid = Some("S-1-15-2-1".into());
        summary.report_schema = None;
        assert!(summary.carries_measured_evidence());
        assert!(summary.validate_measured_evidence().is_err());
        summary.report_schema = Some("qat.sandbox.report/2".into());
        assert!(summary.validate_measured_evidence().is_err());
    }

    #[test]
    fn changing_measured_kernel_evidence_changes_receipt_id() {
        let policy = AegisPolicy::default();
        let mut effects = vec![effect(EffectKind::Modified, "src/lib.rs", 10)];
        let decision = evaluate_effects(&policy, &mut effects, &execution(Some(0), false));
        let mut confinement = measured_summary("windows-appcontainer-job");
        confinement.appcontainer_sid = Some("S-1-15-2-111".into());
        let receipt = EffectReceipt {
            id: None,
            schema: RECEIPT_SCHEMA.into(),
            created_at_us: 1,
            actor: "t".into(),
            operation: Operation {
                program: "p".into(),
                argv_sha256: "a".into(),
                argv_count: 1,
            },
            workspace: WorkspaceRef {
                label: "w".into(),
                path_sha256: "p".into(),
            },
            policy: policy.clone(),
            policy_hash: policy.hash().unwrap(),
            confinement: confinement.clone(),
            before_root: "b".into(),
            after_root: "a".into(),
            effects,
            effect_root: "e".into(),
            execution: execution(Some(0), false),
            decision,
            commit: CommitRecord {
                requested: false,
                status: CommitStatus::DryRun,
                files_written: 0,
                files_deleted: 0,
                post_root: None,
                post_matches_after: None,
                error: None,
            },
            authorization: None,
            attestation: None,
        };
        let first = receipt.compute_id().unwrap();
        let mut altered = receipt.clone();
        altered.confinement.appcontainer_sid = Some("S-1-15-2-222".into());
        assert_ne!(first, altered.compute_id().unwrap());
    }
}
