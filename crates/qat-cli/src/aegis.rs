//! `qat aegis` — effect-gated speculative execution with signed proof-of-effect.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use qat_aegis::{
    attestation_challenge, compose_now, verify_bundle, verify_bundle_with_bindings, AegisPolicy,
    AttestationExpectation, AuthorizationBinding, AuthorizationExpectation, CommitStatus,
    ComposePolicy, ConfineMode, DecisionOutcome, EffectBundle, EffectKind, RunOutcome, RunRequest,
};
use serde_json::json;

/// Arguments for `qat aegis`.
#[derive(Debug, Args)]
pub struct AegisArgs {
    #[command(subcommand)]
    pub command: AegisCommands,
}

/// Aegis subcommands.
#[derive(Debug, Subcommand)]
pub enum AegisCommands {
    /// Snapshot, trial-run under OS confinement, rule on real effects, optionally bind an authorization digest, optionally commit, and seal a proof.
    Run(AegisRunArgs),
    /// Verify an `.aegis.json` bundle offline, checking signatures, roots, diff, policy, commit state and any optional authorization binding.
    Verify(AegisVerifyArgs),
    /// Print the pre-execution subject digest a TEE/EAT attestation must place in its subject_digest claim for this workspace, command and policy.
    AttestationChallenge(AegisChallengeArgs),
    /// Compose several `.aegis.json` bundles and apply one policy to the union of committed effects.
    Compose(AegisComposeArgs),
    /// Run a zero-setup two-transaction demonstration (one allowed commit, one blocked attempt).
    Demo(AegisDemoArgs),
}

/// CLI confinement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConfineArg {
    /// Use the OS sandbox when the host supports it; otherwise record `unconfined`.
    Auto,
    /// Refuse to run unless the OS sandbox is applied to this child.
    Required,
    /// Do not apply OS confinement. Only relative writes under the trial cwd are bounded; absolute paths, network and child processes are not. The run is recorded as unconfined and will not verify as a valid Aegis transaction.
    Off,
}

impl From<ConfineArg> for ConfineMode {
    fn from(value: ConfineArg) -> Self {
        match value {
            ConfineArg::Auto => ConfineMode::Auto,
            ConfineArg::Required => ConfineMode::Required,
            ConfineArg::Off => ConfineMode::Off,
        }
    }
}

/// Authorization artifact kind recorded in an optional receipt binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AuthKindArg {
    /// WAG (Workload Authorization Grant) token digest.
    #[value(name = "wag-token")]
    WagToken,
    /// Agent Passport artifact digest.
    #[value(name = "agent-passport")]
    AgentPassport,
    /// Digest of an experimental local QAT approval-evidence record. Hash binding only; the gateway validates it before dispatch.
    #[value(name = "approval-evidence")]
    ApprovalEvidence,
    /// Digest of canonical remote-effect adapter evidence. Hash binding only; Aegis did not observe network/remote effects.
    #[value(name = "remote-effect-evidence")]
    RemoteEffectEvidence,
}

impl AuthKindArg {
    /// Canonical lowercase kind recorded in the binding schema.
    pub fn as_str(self) -> &'static str {
        match self {
            AuthKindArg::WagToken => "wag-token",
            AuthKindArg::AgentPassport => "agent-passport",
            AuthKindArg::ApprovalEvidence => "approval-evidence",
            AuthKindArg::RemoteEffectEvidence => "remote-effect-evidence",
        }
    }
}

/// Arguments for `qat aegis run`.
#[derive(Debug, Args)]
pub struct AegisRunArgs {
    /// Workspace to snapshot, trial-copy and optionally commit into.
    #[arg(long, value_name = "DIR")]
    pub workspace: PathBuf,
    /// Effect policy JSON. Default: qat-aegis/default (src/**, docs/**, tests/**, README.md).
    #[arg(long, value_name = "FILE")]
    pub policy: Option<PathBuf>,
    /// Apply allowed effects to the real workspace. Without this flag it is a dry run.
    #[arg(long)]
    pub commit: bool,
    /// OS confinement mode for the trial child (default: required; refuse without a backend).
    #[arg(long, value_enum, default_value_t = ConfineArg::Required)]
    pub confine: ConfineArg,
    /// Wall-clock timeout for the trial child, in milliseconds.
    #[arg(long, default_value_t = 30_000)]
    pub timeout_ms: u64,
    /// Write the standalone `.qat-proof` here (default: <home>/aegis/<id>.qat-proof).
    #[arg(long, value_name = "FILE")]
    pub proof_out: Option<PathBuf>,
    /// Write the self-contained `.aegis.json` bundle here (default: <home>/aegis/<id>.aegis.json).
    #[arg(long, value_name = "FILE")]
    pub bundle_out: Option<PathBuf>,
    /// Optionally bind the sealed receipt to the authorization artifact used for this action: the kind of artifact (`wag-token` or `agent-passport`). Requires --auth-digest.
    #[arg(long, value_enum, value_name = "KIND")]
    pub auth_kind: Option<AuthKindArg>,
    /// SHA-256 digest (64 hex characters) of the WAG token or Agent Passport artifact. Hash the artifact yourself; pass the digest, never the raw token or passport. Requires --auth-kind.
    #[arg(long, value_name = "64-HEX")]
    pub auth_digest: Option<String>,
    /// Optional action identifier recorded with the binding (metadata only, 1-256 characters). Requires --auth-kind and --auth-digest.
    #[arg(long, value_name = "TEXT")]
    pub auth_action_id: Option<String>,
    /// Optional issuer label recorded with the binding (metadata only, 1-256 characters). Requires --auth-kind and --auth-digest.
    #[arg(long, value_name = "TEXT")]
    pub auth_issuer: Option<String>,
    /// Optional self-contained `qat-attestation-binding/1` JSON produced by `qat-attest bind`. Its subject_digest must equal the challenge for this workspace, command and policy; verified before the child runs.
    #[arg(long, value_name = "FILE")]
    pub attestation_binding: Option<PathBuf>,
    /// QAT home for the default output directory; must be outside the workspace. Aegis uses a fresh in-memory ledger per transaction so prior previews cannot leak into new bundles.
    #[arg(long, value_name = "DIR")]
    pub home: Option<PathBuf>,
    /// Directory holding the persistent Ed25519 signing key used for this transaction (default: <QAT home>/keys, created on first use). The ledger remains in-memory; only the signing identity persists across runs.
    #[arg(long, value_name = "DIR")]
    pub key_dir: Option<PathBuf>,
    /// Use a throwaway in-memory signing key for this run instead of the persistent key.
    #[arg(long)]
    pub ephemeral_key: bool,
    /// Actor label recorded in the receipt.
    #[arg(long)]
    pub actor: Option<String>,
    /// Include bounded before/after text previews in the receipt (they can contain sensitive data).
    #[arg(long)]
    pub preview: bool,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Command to run in the trial workspace. Everything after `--` is passed through.
    #[arg(last = true, required = true, num_args = 1.., value_name = "COMMAND")]
    pub command: Vec<OsString>,
}

/// Arguments for `qat aegis verify`.
#[derive(Debug, Args)]
pub struct AegisVerifyArgs {
    /// Self-contained `.aegis.json` bundle.
    pub bundle: PathBuf,
    /// Pin the expected ledger public key (64 hex characters).
    #[arg(long, value_name = "HEX")]
    pub public_key: Option<String>,
    /// Strict mode: fail unless the receipt carries a valid authorization binding. Existing unbound bundles still verify without this flag.
    #[arg(long)]
    pub require_auth_binding: bool,
    /// Require the receipt's authorization binding to have this kind (`wag-token` or `agent-passport`). Implies --require-auth-binding.
    #[arg(long, value_enum, value_name = "KIND")]
    pub expect_auth_kind: Option<AuthKindArg>,
    /// Require the receipt's authorization binding to have this SHA-256 digest (64 hex characters). Implies --require-auth-binding.
    #[arg(long, value_name = "64-HEX")]
    pub expect_auth_digest: Option<String>,
    /// Require a valid embedded EAT/CWT attestation binding.
    #[arg(long)]
    pub require_attestation: bool,
    /// Re-appraise the embedded attestation token at the current system time instead of its embedded evaluation time. Implies --require-attestation.
    #[arg(long)]
    pub attestation_fresh: bool,
    /// Re-appraise the embedded attestation token at this Unix time (seconds). Implies --require-attestation.
    #[arg(long, value_name = "UNIX")]
    pub attestation_at: Option<i64>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `qat aegis attestation-challenge`.
#[derive(Debug, Args)]
pub struct AegisChallengeArgs {
    /// Workspace that will be snapshotted for the Aegis run.
    #[arg(long, value_name = "DIR")]
    pub workspace: PathBuf,
    /// Effect policy JSON (default: qat-aegis/default).
    #[arg(long, value_name = "FILE")]
    pub policy: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Command that will be run; everything after `--` is passed through.
    #[arg(last = true, required = true, num_args = 1.., value_name = "COMMAND")]
    pub command: Vec<OsString>,
}

/// Arguments for `qat aegis compose`.
#[derive(Debug, Args)]
pub struct AegisComposeArgs {
    /// Composition policy JSON (default: qat-aegis.compose-policy/1 with the default Aegis effect policy).
    #[arg(long, value_name = "FILE")]
    pub policy: Option<PathBuf>,
    /// Write the self-contained composition report JSON to this file.
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
    /// Emit the full machine-readable composition report.
    #[arg(long)]
    pub json: bool,
    /// Aegis bundles to compose. Order is preserved in the report.
    #[arg(required = true, value_name = "BUNDLE")]
    pub bundles: Vec<PathBuf>,
}

/// Arguments for `qat aegis demo`.
#[derive(Debug, Args)]
pub struct AegisDemoArgs {
    /// Directory to create for the demo workspace, proofs and bundles.
    #[arg(long, value_name = "DIR")]
    pub out: Option<PathBuf>,
    /// OS confinement mode for the demo children.
    #[arg(long, value_enum, default_value_t = ConfineArg::Required)]
    pub confine: ConfineArg,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

/// Dispatch an Aegis command.
pub fn run_aegis(args: AegisArgs) -> Result<()> {
    match args.command {
        AegisCommands::Run(args) => run_transaction(args),
        AegisCommands::Verify(args) => run_verify(args),
        AegisCommands::AttestationChallenge(args) => run_attestation_challenge(args),
        AegisCommands::Compose(args) => run_compose(args),
        AegisCommands::Demo(args) => run_demo(args),
    }
}

fn run_transaction(args: AegisRunArgs) -> Result<()> {
    let policy = match &args.policy {
        Some(path) => AegisPolicy::load(path)
            .with_context(|| format!("loading Aegis policy {}", path.display()))?,
        None => AegisPolicy::default(),
    };
    let mut request = RunRequest::new(&args.workspace, args.command);
    request.policy = policy;
    if args.preview {
        request.policy.capture_previews = true;
    }
    request
        .policy
        .validate()
        .map_err(|error| anyhow!(error.to_string()))?;
    request.commit = args.commit;
    request.confine = args.confine.into();
    request.timeout_ms = args.timeout_ms;
    let effective_home = args.home.clone().unwrap_or_else(qat_core_lib::data_dir);
    request.home = args.home;
    request.signing_key_dir = if args.ephemeral_key {
        None
    } else {
        Some(args.key_dir.unwrap_or_else(|| effective_home.join("keys")))
    };
    request.proof_out = args.proof_out;
    request.bundle_out = args.bundle_out;
    if let Some(actor) = args.actor {
        request.actor = actor;
    }
    // The digest is the SHA-256 of the token/passport artifact, never the raw
    // value. Aegis never receives or stores raw authorization artifacts, so a
    // binding can only be built from a digest; all --auth-* flags are optional
    // and an unbound transaction remains the default.
    let any_auth_flag = args.auth_kind.is_some()
        || args.auth_digest.is_some()
        || args.auth_action_id.is_some()
        || args.auth_issuer.is_some();
    if any_auth_flag {
        let kind = args.auth_kind.ok_or_else(|| {
            anyhow!(
                "--auth-kind is required when any --auth-* flag is supplied; pass --auth-kind <wag-token|agent-passport> together with --auth-digest <64-hex>"
            )
        })?;
        let digest = args.auth_digest.as_deref().ok_or_else(|| {
            anyhow!(
                "--auth-digest is required when any --auth-* flag is supplied; pass the SHA-256 digest of the token/passport artifact (64 hex characters), never the raw value"
            )
        })?;
        let binding = AuthorizationBinding::new(
            kind.as_str(),
            digest,
            args.auth_action_id.as_deref(),
            args.auth_issuer.as_deref(),
        )
        .map_err(|error| anyhow!(error.to_string()))?;
        request.authorization = Some(binding);
    }
    if let Some(path) = &args.attestation_binding {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading attestation binding {}", path.display()))?;
        let binding: qat_aegis::qat_attest::AttestationBinding = serde_json::from_str(&text)
            .map_err(|error| {
                anyhow!(
                    "{} is not a qat-attestation-binding/1: {error}",
                    path.display()
                )
            })?;
        binding
            .verify()
            .map_err(|error| anyhow!("attestation binding {} rejected: {error}", path.display()))?;
        request.attestation = Some(binding);
    }
    let outcome = qat_aegis::run(&request).map_err(|error| anyhow!(error.to_string()))?;
    // The command must not report success merely because the run produced a
    // bundle. Re-verify the produced artifact with the bundle's own ledger key
    // and fail if the verifier rejects it (for example a post-scan mismatch or
    // an unconfined transaction).
    let report = verify_bundle(&outcome.bundle, Some(&outcome.bundle.ledger.public_key));
    let ok = report.valid
        && !matches!(outcome.outcome(), DecisionOutcome::Block)
        && outcome.bundle.receipt.commit.status != CommitStatus::Failed;
    if args.json {
        let mut value = outcome_json(&outcome, ok);
        value["verification"] = serde_json::to_value(&report)?;
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        print_outcome(&outcome, &outcome.bundle.receipt, true);
        println!(
            "   verified  {}",
            if report.valid {
                "VALID (pinned to the bundle ledger key)"
            } else {
                "INVALID — run `qat aegis verify` on the bundle for details"
            }
        );
    }
    if !ok {
        std::process::exit(2);
    }
    Ok(())
}

fn run_verify(args: AegisVerifyArgs) -> Result<()> {
    let text = fs::read_to_string(&args.bundle)
        .with_context(|| format!("reading bundle {}", args.bundle.display()))?;
    let bundle: EffectBundle = serde_json::from_str(&text)
        .map_err(|error| anyhow!("{} is not an Aegis bundle: {error}", args.bundle.display()))?;
    let expectation = if args.require_auth_binding
        || args.expect_auth_kind.is_some()
        || args.expect_auth_digest.is_some()
    {
        Some(
            AuthorizationExpectation::new(
                args.require_auth_binding,
                args.expect_auth_kind.map(AuthKindArg::as_str),
                args.expect_auth_digest.as_deref(),
            )
            .map_err(|error| anyhow!(error.to_string()))?,
        )
    } else {
        None
    };
    let attestation_expectation =
        if args.require_attestation || args.attestation_fresh || args.attestation_at.is_some() {
            let recheck_at_unix = if args.attestation_fresh {
                Some(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|duration| duration.as_secs() as i64)
                        .unwrap_or(0),
                )
            } else {
                args.attestation_at
            };
            Some(AttestationExpectation::new(true, recheck_at_unix))
        } else {
            None
        };
    let report = verify_bundle_with_bindings(
        &bundle,
        args.public_key.as_deref(),
        expectation.as_ref(),
        attestation_expectation,
    );
    let verdict = if !report.valid {
        "invalid"
    } else if report.key_pinned {
        "valid"
    } else {
        "unpinned"
    };
    if args.json {
        let mut value = serde_json::to_value(&report)?;
        value["verdict"] = serde_json::json!(verdict);
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!("QAT AEGIS · PROOF-OF-EFFECT VERIFICATION");
        println!("bundle     {}", args.bundle.display());
        println!(
            "verdict    {}",
            match verdict {
                "valid" => "VALID (pinned key)",
                "unpinned" =>
                    "UNPINNED — self-consistent only; supply --public-key to verify identity",
                _ => "INVALID",
            }
        );
        println!(
            "mode       {}",
            if report.key_pinned {
                "pinned key"
            } else {
                "unpinned (no --public-key supplied)"
            }
        );
        if let Some(receipt_id) = &report.receipt_id {
            println!("receipt    {receipt_id}");
        }
        println!();
        for check in &report.checks {
            println!(
                "[{}] {:<22} {}",
                if check.ok { "ok" } else { "!!" },
                check.id,
                check.detail
            );
        }
        if !report.valid {
            println!();
            println!("issues:");
            for issue in &report.issues {
                println!("  - {issue}");
            }
        }
    }
    if !report.valid {
        std::process::exit(1);
    }
    Ok(())
}

fn run_attestation_challenge(args: AegisChallengeArgs) -> Result<()> {
    let policy = match &args.policy {
        Some(path) => AegisPolicy::load(path)
            .with_context(|| format!("loading Aegis policy {}", path.display()))?,
        None => AegisPolicy::default(),
    };
    let digest = attestation_challenge(&args.workspace, &args.command, &policy)
        .map_err(|error| anyhow!(error.to_string()))?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema": "qat-aegis.attestation-subject/1",
                "subject_digest": digest,
            }))?
        );
    } else {
        println!("{digest}");
    }
    Ok(())
}

fn run_compose(args: AegisComposeArgs) -> Result<()> {
    let policy = match &args.policy {
        Some(path) => ComposePolicy::load(path)
            .with_context(|| format!("loading composition policy {}", path.display()))?,
        None => ComposePolicy::default(),
    };
    let mut inputs = Vec::with_capacity(args.bundles.len());
    for path in &args.bundles {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading Aegis bundle {}", path.display()))?;
        let bundle: EffectBundle = serde_json::from_str(&text)
            .map_err(|error| anyhow!("{} is not an Aegis bundle: {error}", path.display()))?;
        inputs.push((path.display().to_string(), bundle));
    }
    let report = compose_now(inputs, &policy).map_err(|error| anyhow!(error.to_string()))?;
    let json = report.to_json_pretty()?;
    if let Some(out) = &args.out {
        if let Some(parent) = out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("creating composition output directory {}", parent.display())
                })?;
            }
        }
        fs::write(out, format!("{json}\n"))
            .with_context(|| format!("writing composition report {}", out.display()))?;
    }
    if args.json {
        println!("{json}");
    } else {
        println!("QAT AEGIS · COMPOSITION REPORT");
        println!(
            "policy     {} ({})",
            report.policy.id,
            short(&report.policy_hash)
        );
        println!(
            "inputs     {} · counted {} · ignored {}",
            report.inputs.len(),
            report.aggregate.counted_transactions,
            report.aggregate.ignored_transactions
        );
        if !report.aggregate.actors.is_empty() {
            println!("actors     {}", report.aggregate.actors.join(", "));
        }
        println!(
            "effects    {} total · {} unique paths · {} created, {} modified, {} deleted · {} B",
            report.aggregate.total_files_changed,
            report.aggregate.unique_paths,
            report.aggregate.created,
            report.aggregate.modified,
            report.aggregate.deleted,
            report.aggregate.total_bytes_changed
        );
        if !report.aggregate.duplicate_paths.is_empty() {
            println!("duplicates {}", report.aggregate.duplicate_paths.join(", "));
        }
        if let Some(out) = &args.out {
            println!("report     {}", out.display());
        }
        for input in &report.inputs {
            println!(
                "  [{}] {:<10} {} · {} · {} effect(s) · {} B{}",
                if input.valid { "ok" } else { "!!" },
                input.counted_reason,
                input.label,
                input.receipt_id,
                input.effects,
                input.bytes_changed,
                if input.valid {
                    String::new()
                } else {
                    format!(" · {}", input.issues.join("; "))
                }
            );
        }
        println!(
            "outcome    {}",
            match report.decision.outcome {
                DecisionOutcome::Allow => "ALLOW",
                DecisionOutcome::Block => "BLOCK",
            }
        );
        if !report.decision.reasons.is_empty() {
            println!("reasons    {}", report.decision.reasons.join(", "));
        }
        println!(
            "note       composition accepts only verified, committed transactions; a blocked, rolled-back, dry-run or invalid input is listed but not counted"
        );
    }
    if report.decision.outcome != DecisionOutcome::Allow {
        std::process::exit(2);
    }
    Ok(())
}

fn run_demo(args: AegisDemoArgs) -> Result<()> {
    let out = args.out.unwrap_or_else(|| {
        PathBuf::from(format!(
            "dist/aegis-demo-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0)
        ))
    });
    prepare_demo_dir(&out)?;
    let workspace = out.join("workspace");
    let home = out.join("home");
    prepare_demo_workspace(&workspace)?;
    let policy = AegisPolicy::default();
    let mut allowed = RunRequest::new(&workspace, demo_command("allowed"));
    allowed.policy = policy.clone();
    allowed.policy.capture_previews = true;
    allowed.commit = true;
    allowed.confine = args.confine.into();
    allowed.home = Some(home.clone());
    allowed.actor = "qat-demo".to_string();
    allowed.proof_out = Some(out.join("allowed.qat-proof"));
    allowed.bundle_out = Some(out.join("allowed.aegis.json"));
    allowed.timeout_ms = 60_000;
    let allowed_out = qat_aegis::run(&allowed).map_err(|error| anyhow!(error.to_string()))?;
    let allowed_bundle: EffectBundle = serde_json::from_str(
        &fs::read_to_string(out.join("allowed.aegis.json"))
            .context("reading generated allowed bundle")?,
    )?;
    let allowed_report = verify_bundle(&allowed_bundle, Some(&allowed_bundle.ledger.public_key));

    let mut blocked = RunRequest::new(&workspace, demo_command("blocked"));
    blocked.policy = policy;
    blocked.policy.capture_previews = true;
    blocked.commit = true;
    blocked.confine = args.confine.into();
    blocked.home = Some(home);
    blocked.actor = "qat-demo".to_string();
    blocked.proof_out = Some(out.join("blocked.qat-proof"));
    blocked.bundle_out = Some(out.join("blocked.aegis.json"));
    blocked.timeout_ms = 60_000;
    let blocked_out = qat_aegis::run(&blocked).map_err(|error| anyhow!(error.to_string()))?;
    let blocked_bundle: EffectBundle = serde_json::from_str(
        &fs::read_to_string(out.join("blocked.aegis.json"))
            .context("reading generated blocked bundle")?,
    )?;
    let blocked_report = verify_bundle(&blocked_bundle, Some(&blocked_bundle.ledger.public_key));

    let ok = allowed_report.valid
        && blocked_report.valid
        && allowed_out.outcome() == DecisionOutcome::Allow
        && blocked_out.outcome() == DecisionOutcome::Block;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": ok,
                "out": out,
                "workspace": workspace,
                "allowed": outcome_json(&allowed_out, allowed_report.valid),
                "blocked": outcome_json(&blocked_out, blocked_report.valid),
            }))?
        );
    } else {
        println!("QAT AEGIS · ZERO-SETUP DEMO");
        println!("workspace  {}", workspace.display());
        println!("home       {}", out.join("home").display());
        println!();
        println!("1) allowed transaction");
        print_outcome(&allowed_out, &allowed_bundle.receipt, true);
        println!();
        println!("2) blocked transaction");
        print_outcome(&blocked_out, &blocked_bundle.receipt, true);
        println!();
        println!(
            "demo verdict: {}",
            if ok {
                "both bundles verify under their generated demo keys (self-consistency, not an out-of-band pin); allowed effects committed, blocked effects were never applied"
            } else {
                "FAILED — inspect the proof files"
            }
        );
        println!(
            "next: qat aegis verify {}",
            out.join("allowed.aegis.json").display()
        );
    }
    if !ok {
        std::process::exit(2);
    }
    Ok(())
}

fn prepare_demo_dir(out: &Path) -> Result<()> {
    if out.exists() {
        let mut entries = fs::read_dir(out)
            .with_context(|| format!("reading demo directory {}", out.display()))?;
        if entries.next().is_some() {
            return Err(anyhow!(
                "demo output directory {} is not empty; choose a fresh --out path",
                out.display()
            ));
        }
    } else {
        fs::create_dir_all(out)
            .with_context(|| format!("creating demo directory {}", out.display()))?;
    }
    Ok(())
}

fn prepare_demo_workspace(workspace: &Path) -> Result<()> {
    fs::create_dir_all(workspace.join("src"))
        .with_context(|| format!("creating {}", workspace.display()))?;
    fs::create_dir_all(workspace.join("docs"))?;
    fs::write(
        workspace.join("src/lib.rs"),
        "pub fn answer() -> u32 { 41 }\n",
    )?;
    fs::write(workspace.join("README.md"), "# Aegis demo workspace\n")?;
    fs::write(workspace.join("docs/old.md"), "old note\n")?;
    fs::write(
        workspace.join("Cargo.toml"),
        "[package]\nname = \"aegis-demo\"\nversion = \"0.0.0\"\n",
    )?;
    fs::write(workspace.join(".env"), "DEMO_SECRET=not-copied\n")?;
    Ok(())
}

fn outcome_json(outcome: &RunOutcome, ok: bool) -> serde_json::Value {
    json!({
        "ok": ok,
        "receipt": outcome.bundle.receipt,
        "proof": outcome.proof_path,
        "bundle": outcome.bundle_path,
        "public_key": outcome.bundle.ledger.public_key,
        "ledger": outcome.bundle.ledger,
    })
}

fn print_outcome(outcome: &RunOutcome, receipt: &qat_aegis::EffectReceipt, include_paths: bool) {
    let created = receipt
        .effects
        .iter()
        .filter(|effect| effect.kind == EffectKind::Created)
        .count();
    let modified = receipt
        .effects
        .iter()
        .filter(|effect| effect.kind == EffectKind::Modified)
        .count();
    let deleted = receipt
        .effects
        .iter()
        .filter(|effect| effect.kind == EffectKind::Deleted)
        .count();
    let allowed = receipt
        .effects
        .iter()
        .filter(|effect| effect.allowed)
        .count();
    println!(
        "   outcome   {}",
        match receipt.decision.outcome {
            DecisionOutcome::Allow => "ALLOW",
            DecisionOutcome::Block => "BLOCK",
        }
    );
    println!(
        "   commit    {}{}",
        commit_label(receipt.commit.status),
        if receipt.commit.status == CommitStatus::Committed {
            format!(
                " · {} written, {} deleted",
                receipt.commit.files_written, receipt.commit.files_deleted
            )
        } else {
            String::new()
        }
    );
    println!(
        "   effects   {} · {} created, {} modified, {} deleted · {} allowed",
        receipt.effects.len(),
        created,
        modified,
        deleted,
        allowed
    );
    println!(
        "   state     {} → {}",
        short(&receipt.before_root),
        short(&receipt.after_root)
    );
    println!(
        "   sandbox   {}",
        if receipt.confinement.enforced {
            format!("{} (ENFORCED)", receipt.confinement.backend)
        } else {
            format!("{} (NOT ENFORCED)", receipt.confinement.backend)
        }
    );
    if let Some(binding) = &receipt.authorization {
        let mut line = format!(
            "   auth      kind={} digest={}",
            binding.kind, binding.digest
        );
        if let Some(action_id) = &binding.action_id {
            line.push_str(&format!(" action_id={action_id}"));
        }
        if let Some(issuer) = &binding.issuer {
            line.push_str(&format!(" issuer={issuer}"));
        }
        println!("{line}");
    }
    if let Some(id) = &receipt.id {
        println!("   receipt   {id}");
    }
    if include_paths {
        println!("   proof     {}", outcome.proof_path.display());
        println!("   bundle    {}", outcome.bundle_path.display());
    }
    if !receipt.decision.reasons.is_empty() {
        println!("   blocked by:");
        for reason in &receipt.decision.reasons {
            println!("     · {reason} — {}", human_reason(reason));
        }
    }
    if !receipt.effects.is_empty() {
        println!("   effects observed:");
        for effect in &receipt.effects {
            println!(
                "     {} {:<10} {:>8} B  {}",
                if effect.allowed { "✓" } else { "✗" },
                match effect.kind {
                    EffectKind::Created => "created",
                    EffectKind::Modified => "modified",
                    EffectKind::Deleted => "deleted",
                },
                effect.bytes_changed,
                effect.path
            );
        }
    }
    if let Some(error) = &receipt.commit.error {
        println!("   commit error: {error}");
    }
    if receipt.commit.requested && receipt.decision.outcome == DecisionOutcome::Block {
        println!("   next: blocked effects were never applied; the real workspace was not intentionally modified by Aegis. Adjust the policy or command and run again.");
    } else if !receipt.commit.requested && receipt.decision.outcome == DecisionOutcome::Allow {
        println!("   next: re-run with --commit to apply these effects.");
    }
}

fn commit_label(status: CommitStatus) -> &'static str {
    match status {
        CommitStatus::DryRun => "DRY RUN (workspace untouched)",
        CommitStatus::Committed => "COMMITTED",
        CommitStatus::RolledBack => "BLOCKED BEFORE APPLY (workspace untouched)",
        CommitStatus::Blocked => "BLOCKED (workspace untouched)",
        CommitStatus::Failed => "FAILED",
    }
}

fn human_reason(reason: &str) -> &'static str {
    match reason {
        "write_not_allowed" => "the path is outside the policy's allow_write set",
        "denied_path" => "the path matches a deny_write rule",
        "delete_not_allowed" => "deletion is not enabled by the policy",
        "max_files_changed_exceeded" => "too many files changed in one transaction",
        "max_bytes_changed_exceeded" => "too many bytes written in one transaction",
        "execution_timed_out" => "the trial command hit the wall-clock timeout",
        "command_exited_nonzero" => "the trial command exited non-zero",
        "command_not_successful" => "the trial command did not complete successfully",
        _ => "policy refusal",
    }
}

fn short(value: &str) -> &str {
    &value[..value.len().min(16)]
}

/// User-facing description for `--help`.
pub const AEGIS_ABOUT: &str = "Proof-of-effect transactions: run an action in a trial sandbox, observe its real effects, rule on them, commit or roll back, and seal an offline-verifiable receipt. Optionally bind the receipt to the SHA-256 digest of a WAG token or Agent Passport artifact (--auth-kind/--auth-digest), and verify that binding strictly with `qat aegis verify --require-auth-binding --expect-auth-kind --expect-auth-digest`. The binding is a hash commitment, not token validation, and it is optional: unbound bundles keep verifying.";

/// Build the deterministic demo command. On Windows this is a single `cmd.exe
/// /C` invocation using builtins and redirection; on Unix it is `/bin/sh -c`.
/// No external helper binary is required.
fn demo_command(action: &str) -> Vec<OsString> {
    let script = match action {
        "allowed" => {
            if cfg!(windows) {
                r"echo // aegis-effect: allowed>>src\lib.rs & echo # New evidence note>docs\new.md"
                    .to_string()
            } else {
                "printf '// aegis-effect: allowed\\n' >> src/lib.rs && printf '# New evidence note\\n' > docs/new.md".to_string()
            }
        }
        "blocked" => {
            if cfg!(windows) {
                r"echo blocked>>Cargo.toml & echo # New evidence note>docs\new.md".to_string()
            } else {
                "printf 'blocked\\n' >> Cargo.toml && printf '# New evidence note\\n' > docs/new.md"
                    .to_string()
            }
        }
        _ => "exit 9".to_string(),
    };
    if cfg!(windows) {
        vec![
            OsString::from("cmd.exe"),
            OsString::from("/C"),
            OsString::from(script),
        ]
    } else {
        vec![
            OsString::from("/bin/sh"),
            OsString::from("-c"),
            OsString::from(script),
        ]
    }
}
