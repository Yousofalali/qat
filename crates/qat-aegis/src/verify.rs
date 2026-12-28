//! Offline verification of Aegis effect bundles.
//!
//! Verification is deliberately layered:
//! 1. the Sijill ledger proof (Ed25519 + BLAKE3 + SHA-256 + hash chain);
//! 2. the signed transaction node binds the receipt;
//! 3. SHA-256 effect and tree roots are recomputed from the receipt and
//!    manifests;
//! 4. the tree diff is recomputed and compared with the receipt;
//! 5. the effect policy verdict is recomputed from the receipt's policy;
//! 6. commit-state consistency is checked.
//!
//! Preview strings and command output are signed display hints: they are
//! covered by the receipt id and the ledger signature, but they cannot be
//! re-derived from tree hashes alone.

use qat_ledger::NodeKind;
use serde_json::Value;

use crate::crypto::canonical_json;
use crate::engine::attestation_subject_digest;
use crate::receipt::{
    effect_root, evaluate_effects_with_case, AegisVerifyReport, AuthorizationExpectation,
    CommitStatus, DecisionOutcome, EffectBundle, VerifyCheck, BUNDLE_SCHEMA, DECISION_NODE_SCHEMA,
    EFFECT_NODE_SCHEMA, RECEIPT_SCHEMA, TRANSACTION_NODE_SCHEMA, VERIFY_REPORT_SCHEMA,
};
use crate::snapshot::{diff, EffectKind};

/// Verifier requirements for an optional EAT/CWT attestation binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestationExpectation {
    /// Fail if the receipt carries no attestation binding.
    pub require: bool,
    /// Re-appraise the embedded token at this Unix time in addition to the
    /// deterministic historical appraisal. `None` uses the embedded evaluation
    /// time (the same semantics as `qat-attest verify-binding`).
    pub recheck_at_unix: Option<i64>,
}

impl AttestationExpectation {
    pub fn new(require: bool, recheck_at_unix: Option<i64>) -> Self {
        Self {
            require,
            recheck_at_unix,
        }
    }
}

/// Verify a self-contained effect bundle.
///
/// When `expected_public_key` is supplied, the ledger key is pinned. Without a
/// pin, the report explicitly says `self-consistent`: the proof is internally
/// valid and the embedded key signed it, but the key's identity is unproven.
pub fn verify_bundle(
    bundle: &EffectBundle,
    expected_public_key: Option<&str>,
) -> AegisVerifyReport {
    verify_bundle_with_bindings(bundle, expected_public_key, None, None)
}

/// Verify a self-contained effect bundle with optional authorization-binding
/// expectations.
///
/// This is [`verify_bundle`] plus a strict mode. Without expectations it
/// behaves exactly like `verify_bundle`: unbound bundles keep the 14 ordinary
/// checks, and a bundle whose receipt carries a binding gains one
/// `authorization-binding` check. When `auth` supplies a requirement, an
/// expected kind or an expected digest, the receipt must carry a valid binding
/// whose normalized kind and digest match; a missing or mismatched binding
/// fails verification.
///
/// The binding check compares a signed SHA-256 digest commitment. It does not
/// validate the WAG token or Agent Passport artifact itself, and a matching
/// expectation only proves that the receipt names that digest.
pub fn verify_bundle_with_auth(
    bundle: &EffectBundle,
    expected_public_key: Option<&str>,
    auth: Option<&AuthorizationExpectation>,
) -> AegisVerifyReport {
    verify_bundle_with_bindings(bundle, expected_public_key, auth, None)
}

/// Verify a bundle with optional authorization-binding and EAT/CWT
/// attestation-binding expectations. Adding an attestation binding to a
/// receipt adds one `attestation-binding` check; requiring one fails a bundle
/// that carries none.
pub fn verify_bundle_with_bindings(
    bundle: &EffectBundle,
    expected_public_key: Option<&str>,
    auth: Option<&AuthorizationExpectation>,
    attestation: Option<AttestationExpectation>,
) -> AegisVerifyReport {
    let mut checks: Vec<VerifyCheck> = Vec::new();
    let mut issues: Vec<String> = Vec::new();
    let pinned = expected_public_key.is_some();
    let verification_mode = if pinned { "pinned" } else { "self-consistent" };

    let proof_result = match expected_public_key {
        Some(key) => bundle.proof.verify_with_public_key(key.trim()),
        None => bundle.proof.verify(),
    };
    let proof_ok = proof_result.is_ok();
    let proof_detail = match &proof_result {
        Ok(()) => format!(
            "Sijill verifies: {} record(s), head {}, key {}",
            bundle.proof.snapshot.records.len(),
            bundle.proof.snapshot.head,
            bundle.proof.ledger_public_key
        ),
        Err(error) => format!("Sijill verification failed: {error}"),
    };
    push(&mut checks, &mut issues, "proof", proof_ok, proof_detail);
    let key_matches = bundle.ledger.public_key == bundle.proof.ledger_public_key;
    push(
        &mut checks,
        &mut issues,
        "ledger-public-key",
        key_matches,
        if key_matches {
            "bundle ledger public key matches the signed proof".to_string()
        } else {
            "bundle ledger public key does not match the signed proof".to_string()
        },
    );

    let mut schema_ok = bundle.schema == BUNDLE_SCHEMA && bundle.receipt.schema == RECEIPT_SCHEMA;
    let binding_detail = match &bundle.receipt.authorization {
        None => "authorization binding absent".to_string(),
        Some(binding) => match binding.validate() {
            Ok(()) => format!(
                "authorization binding present (kind {}, algorithm {})",
                binding.kind, binding.algorithm
            ),
            Err(error) => {
                schema_ok = false;
                format!("authorization binding present but invalid: {error}")
            }
        },
    };
    let confinement_detail = match bundle.receipt.confinement.validate_measured_evidence() {
        Ok(Some(detail)) => format!("; {detail}"),
        Ok(None) => "; legacy confinement summary (no measured evidence)".to_string(),
        Err(error) => {
            schema_ok = false;
            format!("; confinement evidence invalid: {error}")
        }
    };
    push(
        &mut checks,
        &mut issues,
        "schemas",
        schema_ok,
        format!(
            "bundle schema {:?}, receipt schema {:?}; {binding_detail}{confinement_detail}",
            bundle.schema, bundle.receipt.schema,
        ),
    );

    let receipt_id = bundle.receipt.id.clone();
    let mut receipt_id_ok = false;
    let mut receipt_id_detail = "receipt has no id".to_string();
    if receipt_id.is_some() {
        match bundle.receipt.compute_id() {
            Ok(computed) => {
                receipt_id_ok = receipt_id.as_deref() == Some(computed.as_str());
                receipt_id_detail = if receipt_id_ok {
                    format!("receipt id recomputes: {computed}")
                } else {
                    format!(
                        "receipt id mismatch: recorded {:?}, recomputed {computed}",
                        receipt_id
                    )
                };
            }
            Err(error) => receipt_id_detail = format!("receipt id could not be computed: {error}"),
        }
    }
    push(
        &mut checks,
        &mut issues,
        "receipt-id",
        receipt_id_ok,
        receipt_id_detail,
    );

    let before_root = bundle.tree_before.root_hash();
    let after_root = bundle.tree_after.root_hash();
    let tree_ok = match (&before_root, &after_root) {
        (Ok(before), Ok(after)) => {
            *before == bundle.receipt.before_root && *after == bundle.receipt.after_root
        }
        _ => false,
    };
    let tree_detail = match (&before_root, &after_root) {
        (Ok(before), Ok(after)) => format!(
            "before {} ({} files), after {} ({} files)",
            if *before == bundle.receipt.before_root {
                "matches"
            } else {
                "MISMATCH"
            },
            bundle.tree_before.file_count,
            if *after == bundle.receipt.after_root {
                "matches"
            } else {
                "MISMATCH"
            },
            bundle.tree_after.file_count
        ),
        (Err(error), _) | (_, Err(error)) => format!("tree root error: {error}"),
    };
    push(&mut checks, &mut issues, "tree-roots", tree_ok, tree_detail);

    let tree_diff = diff(&bundle.tree_before, &bundle.tree_after);
    let mut diff_ok = tree_diff.len() == bundle.receipt.effects.len();
    if diff_ok {
        for (observed, signed) in tree_diff.iter().zip(bundle.receipt.effects.iter()) {
            if observed.kind != signed.kind
                || observed.path != signed.path
                || observed.before != signed.before
                || observed.after != signed.after
                || observed.bytes_changed != signed.bytes_changed
            {
                diff_ok = false;
                break;
            }
        }
    }
    push(
        &mut checks,
        &mut issues,
        "effect-diff",
        diff_ok,
        if diff_ok {
            format!(
                "{} effect(s) recomputed from the trees and match the signed receipt",
                tree_diff.len()
            )
        } else {
            format!(
                "tree diff ({} effect(s)) does not match receipt effects ({})",
                tree_diff.len(),
                bundle.receipt.effects.len()
            )
        },
    );

    let policy_hash = bundle.receipt.policy.hash();
    let policy_hash_ok = match &policy_hash {
        Ok(hash) => *hash == bundle.receipt.policy_hash,
        Err(_) => false,
    };
    push(
        &mut checks,
        &mut issues,
        "policy-hash",
        policy_hash_ok,
        match &policy_hash {
            Ok(hash) if *hash == bundle.receipt.policy_hash => {
                format!("policy hash recomputes: {hash}")
            }
            Ok(hash) => format!(
                "policy hash mismatch: receipt {}, recomputed {hash}",
                bundle.receipt.policy_hash
            ),
            Err(error) => format!("policy hash error: {error}"),
        },
    );

    let mut reevaluated = bundle.receipt.effects.clone();
    for effect in reevaluated.iter_mut() {
        effect.allowed = false;
        effect.reasons.clear();
    }
    let case_insensitive = bundle
        .receipt
        .confinement
        .backend
        .to_ascii_lowercase()
        .starts_with("windows");
    let recomputed_decision = evaluate_effects_with_case(
        &bundle.receipt.policy,
        &mut reevaluated,
        &bundle.receipt.execution,
        case_insensitive,
    );
    let verdict_ok = recomputed_decision == bundle.receipt.decision
        && reevaluated.len() == bundle.receipt.effects.len()
        && reevaluated
            .iter()
            .zip(bundle.receipt.effects.iter())
            .all(|(recomputed, signed)| {
                recomputed.allowed == signed.allowed && recomputed.reasons == signed.reasons
            });
    push(
        &mut checks,
        &mut issues,
        "policy-verdict",
        verdict_ok,
        if verdict_ok {
            format!(
                "policy verdict recomputes: {:?} {:?}",
                recomputed_decision.outcome, recomputed_decision.reasons
            )
        } else {
            format!(
                "policy verdict mismatch: receipt {:?} {:?}, recomputed {:?} {:?}",
                bundle.receipt.decision.outcome,
                bundle.receipt.decision.reasons,
                recomputed_decision.outcome,
                recomputed_decision.reasons
            )
        },
    );

    let effect_root_result = effect_root(&bundle.receipt.effects);
    let effect_root_ok = match &effect_root_result {
        Ok(root) => *root == bundle.receipt.effect_root,
        Err(_) => false,
    };
    push(
        &mut checks,
        &mut issues,
        "effect-root",
        effect_root_ok,
        match &effect_root_result {
            Ok(root) if *root == bundle.receipt.effect_root => {
                format!("effect root recomputes: {root}")
            }
            Ok(root) => format!(
                "effect root mismatch: receipt {}, recomputed {root}",
                bundle.receipt.effect_root
            ),
            Err(error) => format!("effect root error: {error}"),
        },
    );

    let nodes = &bundle.proof.snapshot.nodes;
    let effect_nodes_ok = verify_effect_nodes(bundle, nodes);
    push(
        &mut checks,
        &mut issues,
        "effect-nodes",
        effect_nodes_ok,
        if effect_nodes_ok {
            format!(
                "{} effect node(s) are signed and bind the receipt",
                bundle.ledger.effect_node_ids.len()
            )
        } else {
            "one or more effect nodes are missing or do not match the receipt".to_string()
        },
    );
    let transaction_ok = verify_transaction_node(bundle, nodes);
    push(
        &mut checks,
        &mut issues,
        "transaction-node",
        transaction_ok,
        if transaction_ok {
            "signed transaction node embeds the exact receipt and effect parents".to_string()
        } else {
            "transaction node is missing or does not bind the exact receipt".to_string()
        },
    );
    let decision_ok = verify_decision_node(bundle, nodes);
    push(
        &mut checks,
        &mut issues,
        "decision-node",
        decision_ok,
        if decision_ok {
            "signed decision node matches the receipt verdict and policy hash".to_string()
        } else {
            "decision node is missing or does not match the receipt verdict".to_string()
        },
    );

    let anchors_ok = bundle.ledger.proof_head == bundle.proof.snapshot.head
        && bundle.ledger.proof_head == bundle.ledger.decision_node_id
        && nodes.contains_key(&bundle.ledger.decision_node_id)
        && nodes.contains_key(&bundle.ledger.transaction_node_id);
    push(
        &mut checks,
        &mut issues,
        "ledger-anchors",
        anchors_ok,
        if anchors_ok {
            "signed proof head is the decision node and contains the transaction".to_string()
        } else {
            "proof head, decision node id and transaction anchors disagree".to_string()
        },
    );

    let (commit_ok, commit_detail) = verify_commit_record(bundle);
    push(
        &mut checks,
        &mut issues,
        "commit-consistency",
        commit_ok,
        commit_detail,
    );

    // Authorization binding: checked only when the receipt carries one or the
    // verifier was given a requirement. Ordinary unbound bundles keep the
    // original 14 checks; bound bundles and strict verification add this one.
    let binding_required = auth
        .map(AuthorizationExpectation::requires_check)
        .unwrap_or(false);
    if bundle.receipt.authorization.is_some() || binding_required {
        let (binding_ok, binding_detail) = verify_authorization_binding(bundle, auth);
        push(
            &mut checks,
            &mut issues,
            "authorization-binding",
            binding_ok,
            binding_detail,
        );
    }

    let attestation_required = attestation
        .map(|expectation| expectation.require)
        .unwrap_or(false);
    if bundle.receipt.attestation.is_some() || attestation_required {
        let (attestation_ok, attestation_detail) = verify_attestation_binding(bundle, attestation);
        push(
            &mut checks,
            &mut issues,
            "attestation-binding",
            attestation_ok,
            attestation_detail,
        );
    }

    let valid = checks.iter().all(|check| check.ok);
    AegisVerifyReport {
        schema: VERIFY_REPORT_SCHEMA.to_string(),
        valid,
        receipt_id,
        proof_head: Some(bundle.proof.snapshot.head.clone()),
        key_pinned: pinned,
        verification_mode: verification_mode.to_string(),
        checks,
        issues,
    }
}

fn push(
    checks: &mut Vec<VerifyCheck>,
    issues: &mut Vec<String>,
    id: &str,
    ok: bool,
    detail: String,
) {
    if !ok {
        issues.push(format!("{id}: {detail}"));
    }
    checks.push(VerifyCheck {
        id: id.to_string(),
        ok,
        detail,
    });
}

/// Check the authorization binding's structure and, when supplied, compare the
/// normalized kind and digest with the verifier's expectations.
fn verify_authorization_binding(
    bundle: &EffectBundle,
    auth: Option<&AuthorizationExpectation>,
) -> (bool, String) {
    let expected_kind = auth
        .and_then(|expectation| expectation.expected_kind.as_deref())
        .map(|kind| kind.trim().to_ascii_lowercase());
    let expected_digest = auth
        .and_then(|expectation| expectation.expected_digest.as_deref())
        .map(|digest| digest.trim().to_ascii_lowercase());
    let requirement = match (&expected_kind, &expected_digest) {
        (None, None) => "an authorization binding is required".to_string(),
        (Some(kind), None) => format!("an authorization binding of kind {kind:?} is required"),
        (None, Some(digest)) => {
            format!("an authorization binding with digest {digest} is required")
        }
        (Some(kind), Some(digest)) => {
            format!("an authorization binding of kind {kind:?} with digest {digest} is required")
        }
    };
    let Some(binding) = bundle.receipt.authorization.as_ref() else {
        return (false, format!("{requirement} but the receipt carries none"));
    };
    if let Err(error) = binding.validate() {
        return (
            false,
            format!("receipt authorization binding is structurally invalid: {error}"),
        );
    }
    let mut mismatches: Vec<String> = Vec::new();
    if let Some(expected_kind) = &expected_kind {
        if binding.kind != *expected_kind {
            mismatches.push(format!(
                "kind is {:?} but {:?} was expected",
                binding.kind, expected_kind
            ));
        }
    }
    if let Some(expected_digest) = &expected_digest {
        if binding.digest != *expected_digest {
            mismatches.push(format!(
                "digest is {} but {expected_digest} was expected",
                binding.digest
            ));
        }
    }
    if !mismatches.is_empty() {
        return (
            false,
            format!("authorization binding mismatch: {}", mismatches.join("; ")),
        );
    }
    let match_note = if expected_kind.is_some() || expected_digest.is_some() {
        "; matches the expected kind/digest"
    } else {
        "; no expected kind/digest supplied, so only the binding structure is checked"
    };
    let mut detail = format!(
        "receipt binds authorization kind={} algorithm={} digest={}{match_note} (hash binding only; the token or passport itself is not validated)",
        binding.kind, binding.algorithm, binding.digest
    );
    if let Some(action_id) = &binding.action_id {
        detail.push_str(&format!(" action_id={action_id:?}"));
    }
    if let Some(issuer) = &binding.issuer {
        detail.push_str(&format!(" issuer={issuer:?}"));
    }
    (true, detail)
}

/// Re-appraise an embedded EAT/CWT attestation binding offline, optionally at
/// a fresh time, and verify that its `subject_digest` binds this receipt's
/// pre-execution context.
fn verify_attestation_binding(
    bundle: &EffectBundle,
    expectation: Option<AttestationExpectation>,
) -> (bool, String) {
    let Some(binding) = bundle.receipt.attestation.as_ref() else {
        return (
            false,
            "an attestation binding is required but the receipt carries none".to_string(),
        );
    };
    let appraisal = match expectation.and_then(|value| value.recheck_at_unix) {
        Some(now) => binding.reappraise_at(now),
        None => binding.verify(),
    };
    let appraisal = match appraisal {
        Ok(appraisal) => appraisal,
        Err(error) => {
            return (
                false,
                format!("embedded EAT/CWT attestation binding rejected: {error}"),
            )
        }
    };
    let expected_subject = match attestation_subject_digest(
        &bundle.receipt.before_root,
        &bundle.receipt.policy_hash,
        &bundle.receipt.operation,
        &bundle.receipt.workspace,
    ) {
        Ok(value) => value,
        Err(error) => {
            return (
                false,
                format!("could not recompute attestation subject digest: {error}"),
            )
        }
    };
    let subject_matches = hex::encode(binding.subject_digest.as_bytes()) == expected_subject;
    let flags_ok = binding.appraised.all_true() && appraisal.is_appraised();
    if !flags_ok {
        return (
            false,
            format!(
                "embedded EAT/CWT appraisal is not an approved appraisal (verdict={}, issues={})",
                appraisal.verdict.as_str(),
                appraisal.issues.len()
            ),
        );
    }
    if !subject_matches {
        return (
            false,
            format!(
                "attestation subject_digest {} does not bind this receipt context {}",
                hex::encode(binding.subject_digest.as_bytes()),
                expected_subject
            ),
        );
    }
    let time_note = match expectation.and_then(|value| value.recheck_at_unix) {
        Some(now) => format!("re-appraised at unix {now}"),
        None => format!(
            "verified at embedded evaluation time {}",
            appraisal.evaluated_at_unix_secs
        ),
    };
    (
        true,
        format!(
            "embedded {} EAT/CWT appraised ({time_note}); signature_valid=true, nonce/measurement/subject-digest/time/debug checks passed; subject_digest binds receipt context {}",
            binding.alg.as_str(),
            expected_subject
        ),
    )
}

fn verify_effect_nodes(
    bundle: &EffectBundle,
    nodes: &std::collections::BTreeMap<String, qat_ledger::LedgerNode>,
) -> bool {
    if bundle.ledger.effect_node_ids.len() != bundle.receipt.effects.len() {
        return false;
    }
    let receipt_id = bundle.receipt.id.as_deref().unwrap_or("");
    for (index, (node_id, effect)) in bundle
        .ledger
        .effect_node_ids
        .iter()
        .zip(bundle.receipt.effects.iter())
        .enumerate()
    {
        let Some(node) = nodes.get(node_id) else {
            return false;
        };
        if node.kind != NodeKind::Patch
            || !node.parents.is_empty()
            || attr_str(node, "schema") != Some(EFFECT_NODE_SCHEMA)
            || attr_str(node, "tx_id") != Some(receipt_id)
            || node.attributes.get("index") != Some(&serde_json::json!(index))
            || node.attributes.get("effect")
                != Some(&serde_json::to_value(effect).unwrap_or(Value::Null))
        {
            return false;
        }
    }
    true
}

fn verify_transaction_node(
    bundle: &EffectBundle,
    nodes: &std::collections::BTreeMap<String, qat_ledger::LedgerNode>,
) -> bool {
    let Some(node) = nodes.get(&bundle.ledger.transaction_node_id) else {
        return false;
    };
    if node.kind != NodeKind::SkillArtifact {
        return false;
    }
    if attr_str(node, "schema") != Some(TRANSACTION_NODE_SCHEMA) {
        return false;
    }
    let receipt_id = bundle.receipt.id.as_deref().unwrap_or("");
    if attr_str(node, "receipt_id") != Some(receipt_id) {
        return false;
    }
    if node.attributes.get("receipt")
        != Some(&serde_json::to_value(&bundle.receipt).unwrap_or(Value::Null))
    {
        return false;
    }
    let effect_ids = match node.attributes.get("effect_node_ids") {
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(|s| s.to_string()))
            .collect::<Option<Vec<_>>>(),
        _ => None,
    };
    if effect_ids.as_deref() != Some(bundle.ledger.effect_node_ids.as_slice()) {
        return false;
    }
    node.parents == bundle.ledger.effect_node_ids
}

fn verify_decision_node(
    bundle: &EffectBundle,
    nodes: &std::collections::BTreeMap<String, qat_ledger::LedgerNode>,
) -> bool {
    let Some(node) = nodes.get(&bundle.ledger.decision_node_id) else {
        return false;
    };
    if node.kind != NodeKind::SkillArtifact {
        return false;
    }
    if attr_str(node, "schema") != Some(DECISION_NODE_SCHEMA) {
        return false;
    }
    let receipt_id = bundle.receipt.id.as_deref().unwrap_or("");
    if attr_str(node, "receipt_id") != Some(receipt_id) {
        return false;
    }
    if node.attributes.get("outcome")
        != Some(&serde_json::to_value(bundle.receipt.decision.outcome).unwrap_or(Value::Null))
        || node.attributes.get("reasons")
            != Some(&serde_json::json!(bundle.receipt.decision.reasons))
        || attr_str(node, "policy_hash") != Some(bundle.receipt.policy_hash.as_str())
        || node.attributes.get("commit_status")
            != Some(&serde_json::to_value(bundle.receipt.commit.status).unwrap_or(Value::Null))
    {
        return false;
    }
    node.parents.len() == 1 && node.parents[0] == bundle.ledger.transaction_node_id
}

fn verify_commit_record(bundle: &EffectBundle) -> (bool, String) {
    let receipt = &bundle.receipt;
    let decision = receipt.decision.outcome;
    let commit = &receipt.commit;
    let expected_written = receipt
        .effects
        .iter()
        .filter(|effect| matches!(effect.kind, EffectKind::Created | EffectKind::Modified))
        .count();
    let expected_deleted = receipt
        .effects
        .iter()
        .filter(|effect| effect.kind == EffectKind::Deleted)
        .count();
    let mut ok = true;
    let mut problems: Vec<String> = Vec::new();
    if !receipt.confinement.enforced {
        ok = false;
        problems.push(
            "transaction was not OS-confined (confinement.enforced=false); Aegis only verifies confined trials"
                .into(),
        );
    }
    let status_allowed = matches!(
        (commit.requested, decision, commit.status),
        (false, DecisionOutcome::Allow, CommitStatus::DryRun)
            | (false, DecisionOutcome::Block, CommitStatus::Blocked)
            | (true, DecisionOutcome::Block, CommitStatus::RolledBack)
            | (
                true,
                DecisionOutcome::Allow,
                CommitStatus::Committed | CommitStatus::Failed
            )
    );
    if !status_allowed {
        ok = false;
        problems.push(format!(
            "status {:?} is invalid for requested={} outcome={:?}",
            commit.status, commit.requested, decision
        ));
    }
    match commit.status {
        CommitStatus::Committed => {
            if commit.post_matches_after != Some(true) {
                ok = false;
                problems.push("committed transaction did not verify its post-commit tree".into());
            }
            if commit.post_root.as_deref() != Some(receipt.after_root.as_str()) {
                ok = false;
                problems.push("committed post root does not equal the signed after root".into());
            }
            if commit.files_written != expected_written || commit.files_deleted != expected_deleted
            {
                ok = false;
                problems.push("committed file counts do not match the effects".into());
            }
            if commit.error.is_some() {
                ok = false;
                problems.push("committed transaction carries an error".into());
            }
        }
        CommitStatus::Failed => {
            if commit.error.is_none() {
                ok = false;
                problems.push("failed commit has no error".into());
            }
            if commit
                .error
                .as_deref()
                .map(|error| error.contains("rollback was incomplete"))
                .unwrap_or(false)
            {
                ok = false;
                problems.push(
                    "rollback was incomplete; the workspace may be partially changed and this receipt is not a valid success or safe-failure record"
                        .into(),
                );
            }
        }
        CommitStatus::DryRun | CommitStatus::Blocked | CommitStatus::RolledBack => {
            if commit.files_written != 0 || commit.files_deleted != 0 {
                ok = false;
                problems.push("non-committing transaction reports changed files".into());
            }
            if commit.post_root.is_some() || commit.error.is_some() {
                ok = false;
                problems.push("non-committing transaction carries commit output".into());
            }
        }
    }
    if ok {
        (
            true,
            format!(
                "commit state {:?} is consistent with outcome {:?} ({} written, {} deleted)",
                commit.status, decision, commit.files_written, commit.files_deleted
            ),
        )
    } else {
        (false, problems.join("; "))
    }
}

fn attr_str<'a>(node: &'a qat_ledger::LedgerNode, key: &str) -> Option<&'a str> {
    node.attributes.get(key).and_then(Value::as_str)
}

/// Serialize a verify report as canonical-ish pretty JSON. Convenience for
/// callers that want a stable file artifact.
pub fn report_json(report: &AegisVerifyReport) -> Result<String, crate::AegisError> {
    let _ = canonical_json(report)?;
    Ok(serde_json::to_string_pretty(report)?)
}
