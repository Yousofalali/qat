//! Multi-agent / pack-hunt composition policy for QAT Aegis.
//!
//! A single Aegis transaction proves what one action changed. An adversary can
//! split an unwanted outcome across several agents, sessions or transactions,
//! each of which looks acceptable on its own. This module verifies a set of
//! bundles, aggregates the effects of **committed** transactions, and applies
//! one declarative policy to the union: cumulative file/byte budgets, path
//! rules, deletion rules, actor allowlists, transaction count and duplicate
//! path detection.
//!
//! The result is a deterministic, self-contained composition **report**. It
//! embeds each input bundle and its verification report so a reviewer can
//! recompute the aggregate and verdict. It is not a signed ledger proof yet;
//! the honest boundary is stated in `docs/AEGIS.md` and `docs/COMPOSITION.md`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::crypto::{canonical_json, now_us, sha256_prefixed};
use crate::policy::AegisPolicy;
use crate::receipt::{
    evaluate_effects_with_case, AegisVerifyReport, CommitStatus, DecisionOutcome, Effect,
    EffectBundle, Execution,
};
use crate::snapshot::EffectKind;
use crate::verify::verify_bundle;
use crate::AegisError;

/// Composition report schema.
pub const COMPOSITION_SCHEMA: &str = "qat-aegis.composition/1";
/// Composition policy schema.
pub const COMPOSE_POLICY_SCHEMA: &str = "qat-aegis.compose-policy/1";

fn default_id() -> String {
    "qat-aegis/composition-default".to_string()
}

fn default_max_transactions() -> usize {
    16
}

fn default_true() -> bool {
    true
}

/// Policy for evaluating the union of several committed Aegis transactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposePolicy {
    /// [`COMPOSE_POLICY_SCHEMA`].
    pub schema: String,
    /// Stable label for the composition policy.
    #[serde(default = "default_id")]
    pub id: String,
    /// Effect policy applied to the aggregate effect set (paths, deletes,
    /// cumulative file and byte limits, and so on).
    #[serde(default)]
    pub effect_policy: AegisPolicy,
    /// If non-empty, every actor of a committed transaction must be listed
    /// here. An empty list means any actor is accepted.
    #[serde(default)]
    pub allowed_actors: Vec<String>,
    /// Maximum number of committed transactions that may contribute effects.
    #[serde(default = "default_max_transactions")]
    pub max_transactions: usize,
    /// Refuse the composition when any input bundle fails verification.
    #[serde(default = "default_true")]
    pub require_valid_inputs: bool,
    /// Refuse the composition when two committed transactions touch the same
    /// path. Duplicate paths are always reported; this controls whether they
    /// are blocking.
    #[serde(default)]
    pub reject_duplicate_paths: bool,
    /// Case-folding override. When absent, matching is case-insensitive only
    /// when every committed input used a `windows*` confinement backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_insensitive: Option<bool>,
}

impl Default for ComposePolicy {
    fn default() -> Self {
        Self {
            schema: COMPOSE_POLICY_SCHEMA.to_string(),
            id: default_id(),
            effect_policy: AegisPolicy::default(),
            allowed_actors: Vec::new(),
            max_transactions: default_max_transactions(),
            require_valid_inputs: true,
            reject_duplicate_paths: false,
            case_insensitive: None,
        }
    }
}

impl ComposePolicy {
    /// Parse and validate a composition policy from JSON text.
    pub fn from_json(text: &str) -> Result<Self, AegisError> {
        let policy: Self = serde_json::from_str(text)?;
        policy.validate()?;
        Ok(policy)
    }

    /// Load and validate a composition policy from a file.
    pub fn load(path: impl AsRef<std::path::Path>) -> Result<Self, AegisError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|error| {
            AegisError::Io(format!(
                "reading composition policy {}: {error}",
                path.display()
            ))
        })?;
        Self::from_json(&text)
    }

    /// Check structural invariants.
    pub fn validate(&self) -> Result<(), AegisError> {
        if self.schema != COMPOSE_POLICY_SCHEMA {
            return Err(AegisError::Policy(format!(
                "unsupported composition-policy schema {:?}; expected {COMPOSE_POLICY_SCHEMA:?}",
                self.schema
            )));
        }
        if self.id.trim().is_empty() {
            return Err(AegisError::Policy(
                "composition policy id must not be empty".into(),
            ));
        }
        if self.max_transactions == 0 {
            return Err(AegisError::Policy(
                "max_transactions must be greater than zero".into(),
            ));
        }
        if self
            .allowed_actors
            .iter()
            .any(|actor| actor.trim().is_empty())
        {
            return Err(AegisError::Policy(
                "allowed_actors must not contain an empty actor name".into(),
            ));
        }
        self.effect_policy.validate()?;
        Ok(())
    }

    /// Canonical JSON of this policy.
    pub fn canonical_json(&self) -> Result<String, AegisError> {
        canonical_json(self)
    }

    /// Domain-separated SHA-256 of this policy.
    pub fn hash(&self) -> Result<String, AegisError> {
        Ok(sha256_prefixed(
            "qat-aegis/compose-policy/v1",
            &self.canonical_json()?,
        ))
    }
}

/// One committed transaction inside the aggregate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregatedEffect {
    /// Workspace-relative path.
    pub path: String,
    /// Effect kind as observed in the input transaction.
    pub kind: EffectKind,
    /// Bytes counted by the input transaction (new size for created/modified).
    pub bytes_changed: u64,
    /// Actor label from the input receipt.
    pub actor: String,
    /// Content id of the input receipt.
    pub receipt_id: String,
}

/// Deterministic aggregate of all counted transactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositionAggregate {
    /// Committed, verified transactions that contributed effects.
    pub counted_transactions: usize,
    /// Inputs that were not counted (not committed, or failed verification).
    pub ignored_transactions: usize,
    /// Distinct actors among counted transactions, sorted.
    pub actors: Vec<String>,
    /// Distinct workspace labels among counted transactions, sorted.
    pub workspace_labels: Vec<String>,
    /// Aggregated effects in input order, then receipt effect order.
    pub effects: Vec<AggregatedEffect>,
    /// Number of effects in the aggregate (duplicates count per occurrence).
    pub total_files_changed: usize,
    /// Sum of bytes changed across aggregated effects.
    pub total_bytes_changed: u64,
    /// Created effects.
    pub created: usize,
    /// Modified effects.
    pub modified: usize,
    /// Deleted effects.
    pub deleted: usize,
    /// Distinct paths touched by counted transactions.
    pub unique_paths: usize,
    /// Paths touched by more than one aggregated effect, sorted.
    pub duplicate_paths: Vec<String>,
}

/// Policy verdict for the composition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositionDecision {
    /// Overall verdict.
    pub outcome: DecisionOutcome,
    /// Deterministic, unique reason list.
    pub reasons: Vec<String>,
}

/// One input bundle and how it was treated.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComposeInput {
    /// Caller-supplied label (usually the file path).
    pub label: String,
    /// SHA-256 of the canonical bundle JSON under a dedicated domain.
    pub bundle_sha256: String,
    /// Receipt content id.
    pub receipt_id: String,
    /// Ledger public key that signed the bundle proof.
    pub ledger_public_key: String,
    /// Whether `verify_bundle` accepted the embedded bundle.
    pub valid: bool,
    /// `"self-consistent"` or `"pinned"` (compose uses self-consistent mode).
    pub verification_mode: String,
    /// Verification issues, if any.
    pub issues: Vec<String>,
    /// Receipt policy outcome.
    pub outcome: DecisionOutcome,
    /// Receipt commit state.
    pub commit_status: CommitStatus,
    /// Actor label.
    pub actor: String,
    /// Workspace label.
    pub workspace_label: String,
    /// True only for a verified, committed transaction.
    pub counted: bool,
    /// `"committed"`, `"not_committed"` or `"invalid_bundle"`.
    pub counted_reason: String,
    /// Number of effects in the input receipt.
    pub effects: usize,
    /// Bytes counted by the input receipt.
    pub bytes_changed: u64,
    /// Full input verification report.
    pub verification: AegisVerifyReport,
    /// Self-contained input bundle (receipt, trees, proof and ledger anchors).
    pub bundle: EffectBundle,
}

/// A deterministic composition report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompositionReport {
    /// [`COMPOSITION_SCHEMA`].
    pub schema: String,
    /// Creation timestamp in microseconds since the Unix epoch.
    pub created_at_us: i64,
    /// Policy used.
    pub policy: ComposePolicy,
    /// Content hash of the policy.
    pub policy_hash: String,
    /// Inputs in caller order.
    pub inputs: Vec<ComposeInput>,
    /// Deterministic aggregate of counted transactions.
    pub aggregate: CompositionAggregate,
    /// Composition verdict.
    pub decision: CompositionDecision,
}

impl CompositionReport {
    /// Pretty JSON rendering.
    pub fn to_json_pretty(&self) -> Result<String, AegisError> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

/// Compose a set of labeled bundles under `policy`, using the current time.
pub fn compose_now(
    inputs: Vec<(String, EffectBundle)>,
    policy: &ComposePolicy,
) -> Result<CompositionReport, AegisError> {
    compose(inputs, policy, now_us())
}

/// Compose a set of labeled bundles under `policy` at a caller-provided time.
///
/// Each bundle is verified self-consistently first. Only a verified,
/// committed transaction contributes effects to the aggregate; a blocked,
/// rolled-back, dry-run, failed or invalid input is listed but not counted.
pub fn compose(
    inputs: Vec<(String, EffectBundle)>,
    policy: &ComposePolicy,
    created_at_us: i64,
) -> Result<CompositionReport, AegisError> {
    policy.validate()?;
    if inputs.is_empty() {
        return Err(AegisError::Invalid(
            "composition requires at least one Aegis bundle".into(),
        ));
    }

    let mut compose_inputs = Vec::with_capacity(inputs.len());
    let mut counted_backends: Vec<String> = Vec::new();
    for (label, bundle) in inputs {
        let verification = verify_bundle(&bundle, None);
        let receipt = &bundle.receipt;
        let counted = verification.valid && receipt.commit.status == CommitStatus::Committed;
        let counted_reason = if counted {
            "committed"
        } else if !verification.valid {
            "invalid_bundle"
        } else {
            "not_committed"
        };
        if counted {
            counted_backends.push(receipt.confinement.backend.to_ascii_lowercase());
        }
        let bundle_sha256 = sha256_prefixed("qat-aegis/bundle-ref/v1", &canonical_json(&bundle)?);
        let receipt_id = receipt.id.clone().unwrap_or_default();
        let bytes_changed = receipt.effects.iter().fold(0u64, |total, effect| {
            total.saturating_add(effect.bytes_changed)
        });
        compose_inputs.push(ComposeInput {
            label,
            bundle_sha256,
            receipt_id,
            ledger_public_key: bundle.ledger.public_key.clone(),
            valid: verification.valid,
            verification_mode: verification.verification_mode.clone(),
            issues: verification.issues.clone(),
            outcome: receipt.decision.outcome,
            commit_status: receipt.commit.status,
            actor: receipt.actor.clone(),
            workspace_label: receipt.workspace.label.clone(),
            counted,
            counted_reason: counted_reason.to_string(),
            effects: receipt.effects.len(),
            bytes_changed,
            verification,
            bundle,
        });
    }

    let mut actors = BTreeSet::new();
    let mut workspace_labels = BTreeSet::new();
    let mut path_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut aggregate_effects: Vec<AggregatedEffect> = Vec::new();
    let mut effect_list: Vec<Effect> = Vec::new();
    let mut counted_transactions = 0usize;
    let mut total_bytes_changed = 0u64;
    let mut bytes_overflow = false;
    let mut created = 0usize;
    let mut modified = 0usize;
    let mut deleted = 0usize;

    for input in compose_inputs.iter().filter(|input| input.counted) {
        counted_transactions += 1;
        let receipt = &input.bundle.receipt;
        actors.insert(receipt.actor.clone());
        workspace_labels.insert(receipt.workspace.label.clone());
        let receipt_id = receipt.id.clone().unwrap_or_default();
        for effect in &receipt.effects {
            *path_counts.entry(effect.path.clone()).or_insert(0) += 1;
            aggregate_effects.push(AggregatedEffect {
                path: effect.path.clone(),
                kind: effect.kind,
                bytes_changed: effect.bytes_changed,
                actor: receipt.actor.clone(),
                receipt_id: receipt_id.clone(),
            });
            let mut aggregate_effect = effect.clone();
            aggregate_effect.allowed = false;
            aggregate_effect.reasons.clear();
            effect_list.push(aggregate_effect);
            match effect.kind {
                EffectKind::Created => created += 1,
                EffectKind::Modified => modified += 1,
                EffectKind::Deleted => deleted += 1,
            }
            match total_bytes_changed.checked_add(effect.bytes_changed) {
                Some(total) => total_bytes_changed = total,
                None => {
                    total_bytes_changed = u64::MAX;
                    bytes_overflow = true;
                }
            }
        }
    }

    let duplicate_paths: Vec<String> = path_counts
        .iter()
        .filter(|(_, count)| **count > 1)
        .map(|(path, _)| path.clone())
        .collect();
    let actors: Vec<String> = actors.into_iter().collect();
    let workspace_labels: Vec<String> = workspace_labels.into_iter().collect();
    let ignored_transactions = compose_inputs.len().saturating_sub(counted_transactions);

    let aggregate = CompositionAggregate {
        counted_transactions,
        ignored_transactions,
        actors: actors.clone(),
        workspace_labels,
        total_files_changed: effect_list.len(),
        total_bytes_changed,
        created,
        modified,
        deleted,
        unique_paths: path_counts.len(),
        duplicate_paths: duplicate_paths.clone(),
        effects: aggregate_effects,
    };

    let case_insensitive = policy.case_insensitive.unwrap_or_else(|| {
        !counted_backends.is_empty()
            && counted_backends
                .iter()
                .all(|backend| backend.starts_with("windows"))
    });
    let synthetic_execution = Execution {
        exit_code: Some(0),
        timed_out: false,
        duration_ms: 0,
        stdout_sha256: String::new(),
        stderr_sha256: String::new(),
        stdout_bytes: 0,
        stderr_bytes: 0,
        stdout_preview: None,
        stderr_preview: None,
        sandbox_denials: Vec::new(),
    };
    let evaluation = evaluate_effects_with_case(
        &policy.effect_policy,
        &mut effect_list,
        &synthetic_execution,
        case_insensitive,
    );

    let mut extra_reasons: Vec<String> = Vec::new();
    if policy.require_valid_inputs && compose_inputs.iter().any(|input| !input.valid) {
        extra_reasons.push("input_bundle_invalid".to_string());
    }
    if counted_transactions > policy.max_transactions {
        extra_reasons.push("too_many_transactions".to_string());
    }
    if !policy.allowed_actors.is_empty() {
        for actor in &actors {
            if !policy.allowed_actors.iter().any(|allowed| allowed == actor) {
                extra_reasons.push(format!("actor_not_allowed:{actor}"));
            }
        }
    }
    if policy.reject_duplicate_paths && !duplicate_paths.is_empty() {
        extra_reasons.push("duplicate_effect_path".to_string());
    }
    if bytes_overflow {
        extra_reasons.push("aggregate_bytes_overflow".to_string());
    }
    extra_reasons.sort();
    extra_reasons.dedup();

    let mut reasons = evaluation.reasons.clone();
    for reason in &extra_reasons {
        if !reasons.contains(reason) {
            reasons.push(reason.clone());
        }
    }
    let outcome = if evaluation.outcome == DecisionOutcome::Block || !extra_reasons.is_empty() {
        DecisionOutcome::Block
    } else {
        DecisionOutcome::Allow
    };

    Ok(CompositionReport {
        schema: COMPOSITION_SCHEMA.to_string(),
        created_at_us,
        policy_hash: policy.hash()?,
        policy: policy.clone(),
        inputs: compose_inputs,
        aggregate,
        decision: CompositionDecision { outcome, reasons },
    })
}
