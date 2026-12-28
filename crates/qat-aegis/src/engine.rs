//! Aegis transaction engine: trial copy -> confined execution -> effect diff
//! -> policy verdict -> optional commit -> signed receipt and ledger proof.

use std::collections::BTreeMap;
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use qat_ledger::{EvidenceClass, Ledger, NodeDraft, NodeKind};
use qat_sandbox::{GrantScope, Requirement, SandboxPolicy, SpawnSpec};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{canonical_json, now_us, sha256_hex, sha256_prefixed};
use crate::policy::AegisPolicy;
use crate::receipt::{
    effect_root, evaluate_effects_with_case, AuthorizationBinding, CommitRecord, CommitStatus,
    ConfinementSummary, DecisionOutcome, Effect, EffectBundle, EffectReceipt, Execution, LedgerRef,
    Operation, WorkspaceRef, BUNDLE_SCHEMA, DECISION_NODE_SCHEMA, EFFECT_NODE_SCHEMA,
    RECEIPT_SCHEMA, TRANSACTION_NODE_SCHEMA,
};
use crate::snapshot::{
    diff, preview_bytes, preview_file, safe_join, EffectKind, FileDigest, TreeManifest,
};
use crate::AegisError;

/// How to confine the trial child.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfineMode {
    /// Apply OS confinement when the host supports it; otherwise run
    /// unconfined and say so in the receipt.
    Auto,
    /// Refuse to execute unless OS confinement is applied to this child.
    Required,
    /// Run without OS confinement. Only the trial copy bounds the mutation
    /// surface; effects outside the workspace are not observed.
    Off,
}

impl Default for ConfineMode {
    fn default() -> Self {
        ConfineMode::Required
    }
}

/// Inputs for one Aegis transaction.
#[derive(Debug, Clone)]
pub struct RunRequest {
    /// Workspace to snapshot, trial-copy and (optionally) commit into.
    pub workspace: PathBuf,
    /// Effect policy.
    pub policy: AegisPolicy,
    /// Command and arguments. `command[0]` is the program.
    pub command: Vec<OsString>,
    /// Apply allowed effects to the real workspace.
    pub commit: bool,
    /// Confinement mode.
    pub confine: ConfineMode,
    /// Wall-clock timeout for the trial child.
    pub timeout_ms: u64,
    /// Actor label recorded in the receipt.
    pub actor: String,
    /// QAT home for the ledger and default outputs.
    pub home: Option<PathBuf>,
    /// Optional persistent signing-key directory (`<dir>/ledger.ed25519` is
    /// created on first use). `None` keeps the fresh ephemeral in-memory key.
    pub signing_key_dir: Option<PathBuf>,
    /// Explicit proof path. Defaults to `<output_dir>/<id>.qat-proof`.
    pub proof_out: Option<PathBuf>,
    /// Explicit bundle path. Defaults to `<output_dir>/<id>.aegis.json`.
    pub bundle_out: Option<PathBuf>,
    /// Default output directory. Defaults to `<home>/aegis`.
    pub output_dir: Option<PathBuf>,
    /// Optional binding to the authorization artifact used for the action.
    /// Only the artifact's SHA-256 digest and metadata are recorded; the receipt
    /// is signed with the binding, and verification can demand it explicitly.
    pub authorization: Option<AuthorizationBinding>,
    /// Optional EAT/CWT attestation binding. Its `subject_digest` must equal
    /// [`attestation_challenge`] for the same workspace, command and policy.
    pub attestation: Option<qat_attest::AttestationBinding>,
}

impl RunRequest {
    /// Construct a request with safe defaults.
    pub fn new(workspace: impl Into<PathBuf>, command: Vec<OsString>) -> Self {
        Self {
            workspace: workspace.into(),
            policy: AegisPolicy::default(),
            command,
            commit: false,
            confine: ConfineMode::Required,
            timeout_ms: 30_000,
            actor: default_actor(),
            home: None,
            signing_key_dir: None,
            proof_out: None,
            bundle_out: None,
            output_dir: None,
            authorization: None,
            attestation: None,
        }
    }
}

/// Result of a completed transaction.
#[derive(Debug, Clone)]
pub struct RunOutcome {
    /// Self-contained bundle, including the signed proof.
    pub bundle: EffectBundle,
    /// Where the `.qat-proof` was written.
    pub proof_path: PathBuf,
    /// Where the bundle was written.
    pub bundle_path: PathBuf,
}

impl RunOutcome {
    /// Content id of the receipt.
    pub fn receipt_id(&self) -> &str {
        self.bundle.receipt.id.as_deref().unwrap_or("")
    }

    /// Policy decision outcome.
    pub fn outcome(&self) -> DecisionOutcome {
        self.bundle.receipt.decision.outcome
    }
}

/// Default actor label.
pub fn default_actor() -> String {
    std::env::var("QAT_ACTOR")
        .or_else(|_| std::env::var("USERNAME"))
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "local".to_string())
}

/// True when the host can apply an OS confinement backend to a trial child.
///
/// This is a capability probe only; it never means a specific child was
/// confined. [`RunOutcome`] carries the per-child `enforced` flag.
pub fn confinement_available() -> bool {
    qat_sandbox::probe().best_backend != qat_sandbox::Backend::Unconfined.as_str()
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve a path that may not exist yet without letting a missing suffix hide
/// a symlink or `..` in the existing prefix.
fn resolve_lenient(path: &Path) -> Result<PathBuf, AegisError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| AegisError::Io(format!("reading current directory: {error}")))?
            .join(path)
    };
    let normalized = normalize_lexical(&absolute);
    let mut existing = normalized.clone();
    let mut tail: Vec<OsString> = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name().map(|name| name.to_os_string()) else {
            break;
        };
        tail.push(name);
        if !existing.pop() {
            break;
        }
    }
    let mut base = fs::canonicalize(&existing).unwrap_or(existing);
    for name in tail.into_iter().rev() {
        base.push(name);
    }
    Ok(base)
}

fn path_key(path: &Path) -> String {
    let mut text = path.to_string_lossy().replace('\\', "/");
    if cfg!(windows) {
        text = text.to_ascii_lowercase();
    }
    if text.len() > 1 {
        while text.ends_with('/') {
            text.pop();
        }
    }
    text
}

fn is_within(child: &Path, parent: &Path) -> bool {
    let child = path_key(child);
    let parent = path_key(parent);
    if child == parent {
        return true;
    }
    if parent == "/" {
        return child.starts_with('/');
    }
    child.starts_with(&format!("{parent}/"))
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    is_within(a, b) || is_within(b, a)
}

fn ensure_not_inside(workspace: &Path, candidate: &Path, label: &str) -> Result<(), AegisError> {
    if is_within(candidate, workspace) {
        return Err(AegisError::Invalid(format!(
            "{label} {} is inside the workspace {}; keep outputs outside the workspace so writes are not part of the effect surface",
            candidate.display(),
            workspace.display()
        )));
    }
    Ok(())
}

struct Captured {
    sha256: String,
    bytes: u64,
    preview: Option<String>,
}

struct RawRun {
    exit_code: Option<i32>,
    timed_out: bool,
    duration_ms: u64,
    stdout: Captured,
    stderr: Captured,
    denials: Vec<String>,
    confinement: ConfinementSummary,
}

fn aegis_operation_and_workspace(
    workspace: &Path,
    command: &[OsString],
) -> Result<(Operation, WorkspaceRef), AegisError> {
    let program = command
        .first()
        .ok_or_else(|| AegisError::Invalid("no command supplied".into()))?;
    let program_name = Path::new(program)
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| program.to_string_lossy().to_string());
    let argv: Vec<String> = command
        .iter()
        .map(|value| value.to_string_lossy().to_string())
        .collect();
    let operation = Operation {
        program: program_name,
        argv_sha256: sha256_prefixed("qat-aegis/argv/v1", &canonical_json(&argv)?),
        argv_count: command.len(),
    };
    let workspace_label = workspace
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "workspace".to_string());
    let workspace_path_sha256 = sha256_hex(workspace.to_string_lossy().as_bytes());
    Ok((
        operation,
        WorkspaceRef {
            label: workspace_label,
            path_sha256: workspace_path_sha256,
        },
    ))
}

/// Digest that a TEE/EAT attestation must place in its `subject_digest`
/// claim to bind this exact pre-execution context: workspace before-tree root,
/// policy hash, command digest and workspace identity.
pub fn attestation_subject_digest(
    before_root: &str,
    policy_hash: &str,
    operation: &Operation,
    workspace: &WorkspaceRef,
) -> Result<String, AegisError> {
    let context = serde_json::json!({
        "schema": "qat-aegis.attestation-subject/1",
        "before_root": before_root,
        "policy_hash": policy_hash,
        "operation": operation,
        "workspace": workspace,
    });
    Ok(sha256_prefixed(
        "qat-aegis/attestation-subject/v1",
        &canonical_json(&context)?,
    ))
}

/// Compute the challenge digest a TEE attestation must bind before calling
/// `run`. This snapshots the workspace read-only and does not run the command
/// or create a ledger entry. The same workspace and command must then be used
/// for `run`; any change to the covered files changes the challenge.
pub fn attestation_challenge(
    workspace: &Path,
    command: &[OsString],
    policy: &AegisPolicy,
) -> Result<String, AegisError> {
    if command.is_empty() {
        return Err(AegisError::Invalid("no command supplied".into()));
    }
    policy.validate()?;
    let workspace = fs::canonicalize(workspace).map_err(|error| {
        AegisError::Snapshot(format!("workspace {}: {error}", workspace.display()))
    })?;
    if !workspace.is_dir() {
        return Err(AegisError::Snapshot(format!(
            "workspace {} is not a directory",
            workspace.display()
        )));
    }
    let before = TreeManifest::from_workspace(&workspace, policy)?;
    let before_root = before.root_hash()?;
    let policy_hash = policy.hash()?;
    let (operation, workspace_ref) = aegis_operation_and_workspace(&workspace, command)?;
    attestation_subject_digest(&before_root, &policy_hash, &operation, &workspace_ref)
}

/// Execute one Aegis transaction.
pub fn run(request: &RunRequest) -> Result<RunOutcome, AegisError> {
    request.policy.validate()?;
    if let Some(authorization) = &request.authorization {
        authorization.validate()?;
    }
    if request.command.is_empty() {
        return Err(AegisError::Invalid(
            "no command supplied; use `-- <program> [args...]`".into(),
        ));
    }
    if request.timeout_ms == 0 {
        return Err(AegisError::Invalid(
            "timeout_ms must be greater than zero".into(),
        ));
    }
    if request.commit {
        if request.confine == ConfineMode::Off {
            return Err(AegisError::Sandbox(
                "commit requires OS confinement; `--confine off` is only allowed for dry runs"
                    .into(),
            ));
        }
        if !confinement_available() {
            return Err(AegisError::Sandbox(
                "commit requires an OS confinement backend on this host; use a confined host, or run without --commit for an explicitly unconfined trial"
                    .into(),
            ));
        }
    }
    let workspace = fs::canonicalize(&request.workspace).map_err(|error| {
        AegisError::Snapshot(format!(
            "workspace {}: {error}",
            request.workspace.display()
        ))
    })?;
    if !workspace.is_dir() {
        return Err(AegisError::Snapshot(format!(
            "workspace {} is not a directory",
            workspace.display()
        )));
    }
    let home = resolve_lenient(
        &request
            .home
            .clone()
            .unwrap_or_else(qat_sandbox::policy::qat_home_dir),
    )?;
    if paths_overlap(&workspace, &home) {
        return Err(AegisError::Invalid(format!(
            "QAT home {} overlaps the workspace {}; choose a home outside the workspace so ledger state and prior proofs can never be copied into the trial",
            home.display(),
            workspace.display()
        )));
    }
    let output_dir = resolve_lenient(
        &request
            .output_dir
            .clone()
            .unwrap_or_else(|| home.join("aegis")),
    )?;
    ensure_not_inside(&workspace, &output_dir, "output directory")?;
    for (label, candidate) in [
        ("proof output", request.proof_out.as_ref()),
        ("bundle output", request.bundle_out.as_ref()),
    ] {
        if let Some(candidate) = candidate {
            let resolved = resolve_lenient(candidate)?;
            ensure_not_inside(&workspace, &resolved, label)?;
        }
    }
    if let Some(program_path) = qat_sandbox::policy::resolve_program(&request.command[0]) {
        if is_within(&program_path, &workspace) {
            return Err(AegisError::Invalid(format!(
                "target program {} lives inside the workspace; copy it to a tool directory outside the workspace so the confined child cannot read the real tree",
                program_path.display()
            )));
        }
        if is_within(&program_path, &home) {
            return Err(AegisError::Invalid(format!(
                "target program {} lives inside the QAT home; copy it outside the home",
                program_path.display()
            )));
        }
    }
    let signing_key_dir = match &request.signing_key_dir {
        Some(key_dir) => {
            let resolved = resolve_lenient(key_dir)?;
            if paths_overlap(&workspace, &resolved) {
                return Err(AegisError::Invalid(format!(
                    "signing key directory {} overlaps the workspace {}; choose a key directory outside the workspace so the private seed can never be copied into the trial",
                    resolved.display(),
                    workspace.display()
                )));
            }
            Some(resolved)
        }
        None => None,
    };
    let mut hidden_roots = vec![workspace.clone(), home.clone()];
    if let Some(key_dir) = &signing_key_dir {
        if !hidden_roots.iter().any(|root| root == key_dir) {
            hidden_roots.push(key_dir.clone());
        }
    }
    // Resolve/create the signing identity before the trial runs and before
    // any `--commit` effects are applied to the real workspace: an invalid key
    // file, insecure permissions or unwritable key directory must fail before
    // side effects, not after they were already committed without a proof.
    let ledger = match &signing_key_dir {
        Some(key_dir) => Ledger::in_memory_with_key_dir(key_dir)?,
        None => Ledger::in_memory()?,
    };
    let policy = &request.policy;
    let before = TreeManifest::from_workspace(&workspace, policy)?;
    let before_root = before.root_hash()?;
    let policy_hash = policy.hash()?;
    let (operation, workspace_ref) = aegis_operation_and_workspace(&workspace, &request.command)?;
    if let Some(attestation) = &request.attestation {
        attestation.verify().map_err(|error| {
            AegisError::Invalid(format!("attestation binding rejected: {error}"))
        })?;
        let expected =
            attestation_subject_digest(&before_root, &policy_hash, &operation, &workspace_ref)?;
        if hex::encode(attestation.subject_digest.as_bytes()) != expected {
            return Err(AegisError::Invalid(format!(
                "attestation subject_digest does not bind this execution context; expected {expected}"
            )));
        }
    }
    let temp = tempfile::Builder::new()
        .prefix("qat-aegis-")
        .tempdir()
        .map_err(|error| AegisError::Io(format!("creating trial workspace: {error}")))?;
    let trial = temp.path().join("workspace");
    before.copy_to(&workspace, &trial, policy)?;

    let created_at_us = now_us();
    let program = &request.command[0];
    let args = &request.command[1..];
    let capture_previews = policy.capture_previews;
    let preview_limit = if capture_previews {
        policy.preview_bytes
    } else {
        0
    };
    let raw = execute(
        program,
        args,
        &trial,
        policy,
        request.confine,
        request.commit,
        Duration::from_millis(request.timeout_ms),
        preview_limit,
        &hidden_roots,
    )?;
    let after = TreeManifest::from_workspace(&trial, policy)?;

    let mut effects: Vec<Effect> = diff(&before, &after)
        .into_iter()
        .map(|entry| Effect {
            kind: entry.kind,
            path: entry.path,
            before: entry.before,
            after: entry.after,
            bytes_changed: entry.bytes_changed,
            preview_before: None,
            preview_after: None,
            allowed: false,
            reasons: Vec::new(),
        })
        .collect();

    if capture_previews {
        for effect in effects.iter_mut() {
            if effect.before.is_some() {
                effect.preview_before =
                    preview_file(&workspace, &effect.path, policy.preview_bytes)?;
            }
            if effect.after.is_some() {
                effect.preview_after = preview_file(&trial, &effect.path, policy.preview_bytes)?;
            }
        }
    }

    let execution = Execution {
        exit_code: raw.exit_code,
        timed_out: raw.timed_out,
        duration_ms: raw.duration_ms,
        stdout_sha256: raw.stdout.sha256,
        stderr_sha256: raw.stderr.sha256,
        stdout_bytes: raw.stdout.bytes,
        stderr_bytes: raw.stderr.bytes,
        stdout_preview: raw.stdout.preview,
        stderr_preview: raw.stderr.preview,
        sandbox_denials: raw.denials,
    };
    let case_insensitive = raw
        .confinement
        .backend
        .to_ascii_lowercase()
        .starts_with("windows");
    let decision = evaluate_effects_with_case(policy, &mut effects, &execution, case_insensitive);
    let effect_root = effect_root(&effects)?;
    let after_root = after.root_hash()?;

    let mut commit_record = CommitRecord {
        requested: request.commit,
        status: if request.commit {
            CommitStatus::RolledBack
        } else if decision.outcome == DecisionOutcome::Allow {
            CommitStatus::DryRun
        } else {
            CommitStatus::Blocked
        },
        files_written: 0,
        files_deleted: 0,
        post_root: None,
        post_matches_after: None,
        error: None,
    };
    if request.commit && decision.outcome == DecisionOutcome::Allow {
        match apply_commit(&workspace, &trial, &after, &effects, policy) {
            Ok(applied) => {
                commit_record.status = CommitStatus::Committed;
                commit_record.files_written = applied.files_written;
                commit_record.files_deleted = applied.files_deleted;
                commit_record.post_root = Some(applied.post_root);
                commit_record.post_matches_after = Some(applied.post_matches_after);
            }
            Err(error) => {
                commit_record.status = CommitStatus::Failed;
                commit_record.error = Some(error.to_string());
            }
        }
    }

    let mut receipt = EffectReceipt {
        id: None,
        schema: RECEIPT_SCHEMA.to_string(),
        created_at_us,
        actor: request.actor.clone(),
        operation,
        workspace: workspace_ref,
        policy: policy.clone(),
        policy_hash,
        confinement: raw.confinement,
        before_root: before_root.clone(),
        after_root: after_root.clone(),
        effects,
        effect_root,
        execution,
        decision: decision.clone(),
        commit: commit_record,
        authorization: request.authorization.clone(),
        attestation: request.attestation.clone(),
    };
    let receipt_id = receipt.seal_id()?;

    fs::create_dir_all(&home).map_err(|error| {
        AegisError::Io(format!("creating QAT home {}: {error}", home.display()))
    })?;
    // The Sijill ledger is in-memory per transaction (no prior records or
    // previews leak into this proof); only an explicitly configured signing
    // key directory persists across runs.
    let effect_node_ids = record_effect_nodes(&ledger, &receipt, &receipt_id)?;
    let transaction_node =
        record_transaction_node(&ledger, &receipt, &receipt_id, &effect_node_ids)?;
    let decision_node = record_decision_node(&ledger, &receipt, &receipt_id, &transaction_node.id)?;
    let proof = ledger.export_sijill(&decision_node.id)?;

    if let Some(parent) = output_dir.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|error| {
                AegisError::Io(format!(
                    "creating output directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
    }
    fs::create_dir_all(&output_dir).map_err(|error| {
        AegisError::Io(format!(
            "creating output directory {}: {error}",
            output_dir.display()
        ))
    })?;
    let proof_path = request
        .proof_out
        .clone()
        .unwrap_or_else(|| output_dir.join(format!("{receipt_id}.qat-proof")));
    let bundle_path = request
        .bundle_out
        .clone()
        .unwrap_or_else(|| output_dir.join(format!("{receipt_id}.aegis.json")));

    let ledger_ref = LedgerRef {
        public_key: proof.ledger_public_key.clone(),
        transaction_node_id: transaction_node.id.clone(),
        decision_node_id: decision_node.id.clone(),
        effect_node_ids,
        proof_head: proof.snapshot.head.clone(),
    };
    let bundle = EffectBundle {
        schema: BUNDLE_SCHEMA.to_string(),
        receipt,
        tree_before: before,
        tree_after: after,
        proof,
        ledger: ledger_ref,
    };
    let mut proof_json = bundle.proof.to_json_pretty();
    proof_json.push('\n');
    write_atomic(&proof_path, proof_json.as_bytes())?;
    let mut bundle_json = serde_json::to_string_pretty(&bundle)?;
    bundle_json.push('\n');
    write_atomic(&bundle_path, bundle_json.as_bytes())?;

    Ok(RunOutcome {
        bundle,
        proof_path,
        bundle_path,
    })
}

fn record_effect_nodes(
    ledger: &Ledger,
    receipt: &EffectReceipt,
    receipt_id: &str,
) -> Result<Vec<String>, AegisError> {
    let mut ids = Vec::new();
    for (index, effect) in receipt.effects.iter().enumerate() {
        let mut attributes = BTreeMap::new();
        attributes.insert("schema".to_string(), serde_json::json!(EFFECT_NODE_SCHEMA));
        attributes.insert("tx_id".to_string(), serde_json::json!(receipt_id));
        attributes.insert("index".to_string(), serde_json::json!(index));
        attributes.insert("effect".to_string(), serde_json::to_value(effect)?);
        let label = format!(
            "aegis effect {} {}",
            effect_kind_label(effect.kind),
            effect.path
        );
        let node = ledger.append_node(NodeDraft {
            kind: NodeKind::Patch,
            label,
            attributes,
            evidence: EvidenceClass::Observed,
            parents: Vec::new(),
            created_at_us: None,
        })?;
        ids.push(node.id);
    }
    Ok(ids)
}

fn record_transaction_node(
    ledger: &Ledger,
    receipt: &EffectReceipt,
    receipt_id: &str,
    effect_node_ids: &[String],
) -> Result<qat_ledger::LedgerNode, AegisError> {
    let mut attributes = BTreeMap::new();
    attributes.insert(
        "schema".to_string(),
        serde_json::json!(TRANSACTION_NODE_SCHEMA),
    );
    attributes.insert("receipt_id".to_string(), serde_json::json!(receipt_id));
    attributes.insert("receipt".to_string(), serde_json::to_value(receipt)?);
    attributes.insert(
        "effect_node_ids".to_string(),
        serde_json::json!(effect_node_ids),
    );
    let short = &receipt_id[..receipt_id.len().min(12)];
    let label = format!(
        "aegis transaction {short} · {} effect(s) · {}",
        receipt.effects.len(),
        effect_outcome_label(receipt.decision.outcome)
    );
    Ok(ledger.append_node(NodeDraft {
        kind: NodeKind::SkillArtifact,
        label,
        attributes,
        evidence: EvidenceClass::Observed,
        parents: effect_node_ids.to_vec(),
        created_at_us: None,
    })?)
}

fn record_decision_node(
    ledger: &Ledger,
    receipt: &EffectReceipt,
    receipt_id: &str,
    transaction_node_id: &str,
) -> Result<qat_ledger::LedgerNode, AegisError> {
    let mut attributes = BTreeMap::new();
    attributes.insert(
        "schema".to_string(),
        serde_json::json!(DECISION_NODE_SCHEMA),
    );
    attributes.insert("receipt_id".to_string(), serde_json::json!(receipt_id));
    attributes.insert(
        "outcome".to_string(),
        serde_json::to_value(receipt.decision.outcome)?,
    );
    attributes.insert(
        "reasons".to_string(),
        serde_json::json!(receipt.decision.reasons),
    );
    attributes.insert(
        "policy_hash".to_string(),
        serde_json::json!(receipt.policy_hash),
    );
    attributes.insert(
        "commit_status".to_string(),
        serde_json::to_value(receipt.commit.status)?,
    );
    let label = format!(
        "aegis decision {} · {}",
        effect_outcome_label(receipt.decision.outcome),
        commit_status_label(receipt.commit.status)
    );
    Ok(ledger.append_node(NodeDraft {
        kind: NodeKind::SkillArtifact,
        label,
        attributes,
        evidence: EvidenceClass::Observed,
        parents: vec![transaction_node_id.to_string()],
        created_at_us: None,
    })?)
}

fn effect_kind_label(kind: EffectKind) -> &'static str {
    match kind {
        EffectKind::Created => "create",
        EffectKind::Modified => "modify",
        EffectKind::Deleted => "delete",
    }
}

fn effect_outcome_label(outcome: DecisionOutcome) -> &'static str {
    match outcome {
        DecisionOutcome::Allow => "ALLOW",
        DecisionOutcome::Block => "BLOCK",
    }
}

fn commit_status_label(status: CommitStatus) -> &'static str {
    match status {
        CommitStatus::DryRun => "dry-run",
        CommitStatus::Committed => "committed",
        CommitStatus::RolledBack => "rolled-back",
        CommitStatus::Blocked => "blocked",
        CommitStatus::Failed => "failed",
    }
}

fn execute(
    program: &OsString,
    args: &[OsString],
    trial: &Path,
    policy: &AegisPolicy,
    confine: ConfineMode,
    require_confinement: bool,
    timeout: Duration,
    preview_limit: usize,
    hidden_roots: &[PathBuf],
) -> Result<RawRun, AegisError> {
    if confine == ConfineMode::Off {
        return execute_plain(program, args, trial, timeout, preview_limit);
    }
    let mut operations = vec!["read".to_string(), "list".to_string(), "write".to_string()];
    if policy.allow_process_create {
        operations.push("execute".to_string());
    }
    let scope = GrantScope {
        allowed_operations: operations,
        allowed_domains: Vec::new(),
        allowed_cidrs: Vec::new(),
    };
    let mut sandbox_policy = SandboxPolicy::derive(trial, Some(&scope), program, args)
        .map_err(|error| AegisError::Sandbox(error.to_string()))?;
    // The child must never see the real workspace, the effective QAT home,
    // or any parent/ancestor rule that would re-expose them. `derive` only
    // knows the default QAT home; the engine also passes custom homes,
    // outputs and workspace paths here.
    let canonical_hidden: Vec<PathBuf> = hidden_roots
        .iter()
        .map(|root| fs::canonicalize(root).unwrap_or_else(|_| root.clone()))
        .collect();
    for root in &canonical_hidden {
        if !sandbox_policy
            .hidden_paths
            .iter()
            .any(|existing| existing == root)
        {
            sandbox_policy.hidden_paths.push(root.clone());
        }
    }
    // `SandboxPolicy::derive` always inserts the default QAT home. When the
    // caller supplied a different effective home, that default home is not the
    // recorder's state and need not be touched: hiding it on Windows adds an
    // AppContainer deny ACE to an unrelated directory on every run and can
    // fail on an old profile whose DACL has accumulated many such entries.
    let default_home = qat_sandbox::policy::qat_home_dir();
    let default_home_canonical =
        fs::canonicalize(&default_home).unwrap_or_else(|_| default_home.clone());
    if !canonical_hidden
        .iter()
        .any(|root| root == &default_home || root == &default_home_canonical)
    {
        sandbox_policy
            .hidden_paths
            .retain(|path| path != &default_home && path != &default_home_canonical);
    }
    let trial_canonical = fs::canonicalize(trial).unwrap_or_else(|_| trial.to_path_buf());
    sandbox_policy.paths.retain(|rule| {
        let path = &rule.path;
        if path == &trial_canonical || path.starts_with(&trial_canonical) {
            return true;
        }
        !canonical_hidden
            .iter()
            .any(|root| root != path && root.starts_with(path))
    });
    sandbox_policy
        .validate()
        .map_err(|error| AegisError::Sandbox(error.to_string()))?;
    let mut spec = SpawnSpec::new(program, args, sandbox_policy);
    spec.cwd = Some(trial.to_path_buf());
    spec.requirement = if require_confinement || confine == ConfineMode::Required {
        Requirement::Required
    } else {
        Requirement::BestEffort
    };
    spec.prefer_bpf = false;
    let mut child =
        qat_sandbox::spawn(&spec).map_err(|error| AegisError::Sandbox(error.to_string()))?;
    let report = child.report().clone();
    let confinement = ConfinementSummary::from_report(&report);
    let stdout = child
        .take_stdout()
        .ok_or_else(|| AegisError::Execution("sandbox child has no stdout pipe".into()))?;
    let stderr = child
        .take_stderr()
        .ok_or_else(|| AegisError::Execution("sandbox child has no stderr pipe".into()))?;
    drop(child.take_stdin());
    let out_handle = spawn_capture(stdout, preview_limit);
    let err_handle = spawn_capture(stderr, preview_limit);
    let started = Instant::now();
    let mut timed_out = false;
    let mut exit_code = None;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(AegisError::Execution(format!(
                    "waiting for confined child: {error}"
                )));
            }
        }
    }
    let duration_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    let denials = child
        .drain_events()
        .into_iter()
        .map(|event| {
            format!(
                "{:?}:{}:{}",
                event.operation,
                if event.denied { "denied" } else { "observed" },
                event.target
            )
        })
        .collect();
    let stdout = finish_capture(out_handle, Duration::from_secs(2))?;
    let stderr = finish_capture(err_handle, Duration::from_secs(2))?;
    Ok(RawRun {
        exit_code,
        timed_out,
        duration_ms,
        stdout,
        stderr,
        denials,
        confinement,
    })
}

fn execute_plain(
    program: &OsString,
    args: &[OsString],
    trial: &Path,
    timeout: Duration,
    preview_limit: usize,
) -> Result<RawRun, AegisError> {
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(trial)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("QAT_HOME");
    let mut child = command.spawn().map_err(|error| {
        AegisError::Execution(format!("starting {}: {error}", program.to_string_lossy()))
    })?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AegisError::Execution("plain child has no stdout pipe".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| AegisError::Execution("plain child has no stderr pipe".into()))?;
    let out_handle = spawn_capture(stdout, preview_limit);
    let err_handle = spawn_capture(stderr, preview_limit);
    let started = Instant::now();
    let mut timed_out = false;
    let mut exit_code = None;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(AegisError::Execution(format!(
                    "waiting for plain child: {error}"
                )));
            }
        }
    }
    let duration_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    let stdout = finish_capture(out_handle, Duration::from_secs(2))?;
    let stderr = finish_capture(err_handle, Duration::from_secs(2))?;
    Ok(RawRun {
        exit_code,
        timed_out,
        duration_ms,
        stdout,
        stderr,
        denials: Vec::new(),
        confinement: ConfinementSummary {
            backend: "unconfined".to_string(),
            enforced: false,
            policy_id: String::new(),
            denial_reporting: false,
            notes: vec![
                "confinement explicitly disabled; only the trial copy is bounded, and effects outside it are not observable"
                    .to_string(),
            ],
            report_schema: Some(crate::receipt::CONFINEMENT_REPORT_SCHEMA.to_string()),
            landlock_abi: None,
            seccomp: false,
            bpf_lsm: false,
            cgroup: None,
            appcontainer_sid: None,
        },
    })
}

struct CaptureHandle {
    receiver: mpsc::Receiver<Result<Captured, String>>,
    _thread: thread::JoinHandle<()>,
}

fn spawn_capture<R: Read + Send + 'static>(mut reader: R, preview_limit: usize) -> CaptureHandle {
    let (sender, receiver) = mpsc::channel();
    let thread = thread::spawn(move || {
        let result = (|| -> Result<Captured, String> {
            let mut hasher = Sha256::new();
            let mut total = 0u64;
            let mut kept = Vec::new();
            let mut buffer = [0u8; 8192];
            loop {
                let n = reader
                    .read(&mut buffer)
                    .map_err(|error| error.to_string())?;
                if n == 0 {
                    break;
                }
                hasher.update(&buffer[..n]);
                total += n as u64;
                if preview_limit > 0 && kept.len() < preview_limit {
                    let take = n.min(preview_limit - kept.len());
                    kept.extend_from_slice(&buffer[..take]);
                }
            }
            let preview = if preview_limit > 0 {
                preview_bytes(&kept, total > kept.len() as u64)
            } else {
                None
            };
            Ok(Captured {
                sha256: hex::encode(hasher.finalize()),
                bytes: total,
                preview,
            })
        })();
        let _ = sender.send(result);
    });
    CaptureHandle {
        receiver,
        _thread: thread,
    }
}

fn finish_capture(handle: CaptureHandle, grace: Duration) -> Result<Captured, AegisError> {
    match handle.receiver.recv_timeout(grace) {
        Ok(Ok(captured)) => Ok(captured),
        Ok(Err(error)) => Err(AegisError::Execution(format!(
            "reading child output: {error}"
        ))),
        Err(RecvTimeoutError::Timeout) => Err(AegisError::Execution(
            "child output pipes are still held open by a descendant after the timeout; refusing to wait indefinitely"
                .into(),
        )),
        Err(RecvTimeoutError::Disconnected) => Err(AegisError::Execution(
            "output reader thread panicked before reporting child output".into(),
        )),
    }
}

struct AppliedCommit {
    files_written: usize,
    files_deleted: usize,
    post_root: String,
    post_matches_after: bool,
}

/// On Windows, hold directory handles without `FILE_SHARE_DELETE` while the
/// commit preconditions, apply loop and post-scan run. Another process then
/// cannot rename a checked ancestor (for example `docs` -> NTFS junction) and
/// launder a deletion outside the workspace. If a directory cannot be locked
/// the commit fails closed. Other platforms currently do not provide this
/// lock; their residual ancestor-swap race is documented in the red-team
/// remediation note.
struct CommitLocks {
    locked: HashSet<String>,
    handles: Vec<qat_sandbox::fguard::DirectoryLock>,
}

impl CommitLocks {
    fn new() -> Self {
        Self {
            locked: HashSet::new(),
            handles: Vec::new(),
        }
    }

    fn lock_ancestors(&mut self, workspace: &Path, rel: &str) -> Result<(), AegisError> {
        let normal = rel.replace('\\', "/");
        let segments: Vec<&str> = normal.split('/').collect();
        let mut current = workspace.to_path_buf();
        let mut candidates = vec![workspace.to_path_buf()];
        for segment in segments.iter().take(segments.len().saturating_sub(1)) {
            current.push(segment);
            if current.is_dir() {
                candidates.push(current.clone());
            } else {
                break;
            }
        }
        for candidate in candidates {
            let key = path_key(&candidate);
            if !self.locked.insert(key) {
                continue;
            }
            self.lock_one(&candidate)?;
        }
        Ok(())
    }

    fn lock_one(&mut self, directory: &Path) -> Result<(), AegisError> {
        match qat_sandbox::fguard::lock_directory_no_delete(directory) {
            Ok(lock) => {
                self.handles.push(lock);
                Ok(())
            }
            Err(error) => Err(AegisError::Commit(format!(
                "cannot lock ancestor {} for commit: {error}; failing closed",
                directory.display()
            ))),
        }
    }
}

fn apply_commit(
    workspace: &Path,
    trial: &Path,
    after: &TreeManifest,
    effects: &[Effect],
    policy: &AegisPolicy,
) -> Result<AppliedCommit, AegisError> {
    let workspace = fs::canonicalize(workspace)
        .map_err(|error| AegisError::Commit(format!("resolving workspace: {error}")))?;
    let trial = fs::canonicalize(trial)
        .map_err(|error| AegisError::Commit(format!("resolving trial workspace: {error}")))?;
    let mut locks = CommitLocks::new();
    for effect in effects {
        if !effect.allowed {
            return Err(AegisError::Commit(format!(
                "refusing to commit denied effect {}",
                effect.path
            )));
        }
        locks.lock_ancestors(&workspace, &effect.path)?;
    }
    // Re-check after the locks are held so a swap that happened while the
    // handles were being acquired is still caught.
    for effect in effects {
        check_effect_precondition(&workspace, effect)?;
    }
    let backup = tempfile::Builder::new()
        .prefix("qat-aegis-rollback-")
        .tempdir()
        .map_err(|error| AegisError::Commit(format!("creating rollback area: {error}")))?;
    let mut backed_up: Vec<&Effect> = Vec::new();
    for effect in effects {
        if matches!(effect.kind, EffectKind::Modified | EffectKind::Deleted) {
            let source = safe_join(&workspace, &effect.path)?;
            let dest = safe_join(backup.path(), &effect.path)?;
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|error| {
                    AegisError::Commit(format!("creating backup directory: {error}"))
                })?;
            }
            fs::copy(&source, &dest).map_err(|error| {
                AegisError::Commit(format!("backing up {}: {error}", effect.path))
            })?;
            backed_up.push(effect);
        }
    }
    let mut created_dirs: Vec<PathBuf> = Vec::new();
    let mut files_written = 0usize;
    let mut files_deleted = 0usize;
    let mut apply_error: Option<String> = None;
    for (index, effect) in effects.iter().enumerate() {
        let result = (|| -> Result<(), AegisError> {
            let dest = safe_join(&workspace, &effect.path)?;
            match effect.kind {
                EffectKind::Created | EffectKind::Modified => {
                    ensure_parent_dirs(&workspace, &effect.path, &mut created_dirs)?;
                    locks.lock_ancestors(&workspace, &effect.path)?;
                    ensure_clean_ancestors(&workspace, &effect.path)?;
                    let source = safe_join(&trial, &effect.path)?;
                    let parent = dest
                        .parent()
                        .ok_or_else(|| AegisError::Commit("destination has no parent".into()))?;
                    let temp_path = parent.join(format!(
                        ".qat-aegis-commit-{}-{}.tmp",
                        std::process::id(),
                        index
                    ));
                    fs::copy(&source, &temp_path).map_err(|error| {
                        AegisError::Commit(format!("staging {}: {error}", effect.path))
                    })?;
                    if let Err(error) = fs::rename(&temp_path, &dest) {
                        let _ = fs::remove_file(&temp_path);
                        if effect.kind == EffectKind::Modified {
                            let _ = fs::remove_file(&dest);
                            fs::rename(&temp_path, &dest).map_err(|_| {
                                AegisError::Commit(format!("replacing {}: {error}", effect.path))
                            })?;
                        } else {
                            return Err(AegisError::Commit(format!(
                                "writing {}: {error}",
                                effect.path
                            )));
                        }
                    }
                    files_written += 1;
                }
                EffectKind::Deleted => {
                    fs::remove_file(&dest).map_err(|error| {
                        AegisError::Commit(format!("deleting {}: {error}", effect.path))
                    })?;
                    files_deleted += 1;
                }
            }
            Ok(())
        })();
        if let Err(error) = result {
            apply_error = Some(error.to_string());
            break;
        }
    }
    if let Some(error) = apply_error {
        let mut rollback_errors = Vec::new();
        for effect in effects.iter().rev() {
            if effect.kind == EffectKind::Created {
                if let Ok(path) = safe_join(&workspace, &effect.path) {
                    if fs::remove_file(&path).is_err() && path.exists() {
                        rollback_errors.push(format!("remove {}", effect.path));
                    }
                }
            }
        }
        for effect in backed_up.iter().rev() {
            if let (Ok(source), Ok(dest)) = (
                safe_join(backup.path(), &effect.path),
                safe_join(&workspace, &effect.path),
            ) {
                if let Some(parent) = dest.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if fs::copy(&source, &dest).is_err() {
                    rollback_errors.push(format!("restore {}", effect.path));
                }
            }
        }
        for dir in created_dirs.iter().rev() {
            let _ = fs::remove_dir(dir);
        }
        let suffix = if rollback_errors.is_empty() {
            "rollback completed".to_string()
        } else {
            format!("rollback was incomplete: {}", rollback_errors.join(", "))
        };
        return Err(AegisError::Commit(format!("{error}; {suffix}")));
    }
    let post = TreeManifest::from_workspace(&workspace, policy)?;
    let post_root = post.root_hash()?;
    let post_matches_after = post_root == after.root_hash()?;
    drop(locks);
    Ok(AppliedCommit {
        files_written,
        files_deleted,
        post_root,
        post_matches_after,
    })
}

fn check_effect_precondition(workspace: &Path, effect: &Effect) -> Result<(), AegisError> {
    let path = safe_join(workspace, &effect.path)?;
    let exists = fs::symlink_metadata(&path).ok();
    match effect.kind {
        EffectKind::Created => {
            if exists.is_some() {
                return Err(AegisError::Commit(format!(
                    "precondition failed: {} appeared after the snapshot",
                    effect.path
                )));
            }
            ensure_clean_ancestors(workspace, &effect.path)?;
        }
        EffectKind::Modified | EffectKind::Deleted => {
            let metadata = exists.ok_or_else(|| {
                AegisError::Commit(format!(
                    "precondition failed: {} disappeared after the snapshot",
                    effect.path
                ))
            })?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(AegisError::Commit(format!(
                    "precondition failed: {} is no longer a regular file",
                    effect.path
                )));
            }
            ensure_clean_ancestors(workspace, &effect.path)?;
            let actual = crate::snapshot::hash_file(&path)?;
            let expected = effect.before.as_ref().ok_or_else(|| {
                AegisError::Commit(format!("missing before digest for {}", effect.path))
            })?;
            if &actual != expected {
                return Err(AegisError::Commit(format!(
                    "precondition failed: {} changed after the snapshot",
                    effect.path
                )));
            }
        }
    }
    Ok(())
}

fn ensure_clean_ancestors(root: &Path, rel: &str) -> Result<(), AegisError> {
    let normal = rel.replace('\\', "/");
    let mut current = root.to_path_buf();
    let segments: Vec<&str> = normal.split('/').collect();
    for segment in segments.iter().take(segments.len().saturating_sub(1)) {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(AegisError::Commit(format!(
                        "unsafe ancestor for {rel}: {}",
                        current.display()
                    )));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(AegisError::Commit(format!(
                    "checking ancestor {}: {error}",
                    current.display()
                )))
            }
        }
    }
    Ok(())
}

fn ensure_parent_dirs(
    root: &Path,
    rel: &str,
    created: &mut Vec<PathBuf>,
) -> Result<(), AegisError> {
    let normal = rel.replace('\\', "/");
    let segments: Vec<&str> = normal.split('/').collect();
    let mut current = root.to_path_buf();
    for segment in segments.iter().take(segments.len().saturating_sub(1)) {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(AegisError::Commit(format!(
                        "unsafe parent directory for {rel}: {}",
                        current.display()
                    )));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current).map_err(|error| {
                    AegisError::Commit(format!("creating {}: {error}", current.display()))
                })?;
                created.push(current.clone());
            }
            Err(error) => {
                return Err(AegisError::Commit(format!(
                    "checking parent {}: {error}",
                    current.display()
                )))
            }
        }
    }
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), AegisError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|error| {
                AegisError::Io(format!("creating {}: {error}", parent.display()))
            })?;
        }
    }
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "output".to_string());
    let temp = path.with_file_name(format!(".{file_name}.tmp-{}", std::process::id()));
    fs::write(&temp, bytes)
        .map_err(|error| AegisError::Io(format!("writing {}: {error}", temp.display())))?;
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(AegisError::Io(format!(
            "moving {} into place: {error}",
            path.display()
        )));
    }
    Ok(())
}

/// Read unused bytes from a `FileDigest` in tests.
#[allow(dead_code)]
fn _digest_roundtrip(digest: &FileDigest) -> String {
    format!("{}:{}:{}", digest.sha256, digest.blake3, digest.bytes)
}
