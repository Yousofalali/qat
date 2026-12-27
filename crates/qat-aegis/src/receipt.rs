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
}

/// The complete proof-of-effect receipt. `id` is omitted while hashing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
        };
        let first = receipt.compute_id().unwrap();
        let mut altered = receipt.clone();
        altered.decision = Decision {
            outcome: DecisionOutcome::Block,
            reasons: vec!["forced".into()],
        };
        assert_ne!(first, altered.compute_id().unwrap());
    }
}
