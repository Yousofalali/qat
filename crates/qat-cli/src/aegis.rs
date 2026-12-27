//! `qat aegis` — effect-gated speculative execution with signed proof-of-effect.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use qat_aegis::{
    verify_bundle, AegisPolicy, CommitStatus, ConfineMode, DecisionOutcome, EffectBundle,
    EffectKind, RunOutcome, RunRequest,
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
    /// Snapshot, trial-run under OS confinement, rule on real effects, optionally commit, and seal a proof.
    Run(AegisRunArgs),
    /// Verify an `.aegis.json` bundle offline, checking signatures, roots, diff, policy and commit state.
    Verify(AegisVerifyArgs),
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
    /// QAT home for the default output directory; must be outside the workspace. Aegis uses a fresh in-memory ledger per transaction so prior previews cannot leak into new bundles.
    #[arg(long, value_name = "DIR")]
    pub home: Option<PathBuf>,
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
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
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
    request.home = args.home;
    request.proof_out = args.proof_out;
    request.bundle_out = args.bundle_out;
    if let Some(actor) = args.actor {
        request.actor = actor;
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
    let report = verify_bundle(&bundle, args.public_key.as_deref());
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("QAT AEGIS · PROOF-OF-EFFECT VERIFICATION");
        println!("bundle     {}", args.bundle.display());
        println!(
            "verdict    {}",
            if report.valid { "VALID" } else { "INVALID" }
        );
        println!(
            "mode       {}",
            if report.key_pinned {
                "pinned key"
            } else {
                "self-consistent (no key pin)"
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
pub const AEGIS_ABOUT: &str = "Proof-of-effect transactions: run an action in a trial sandbox, observe its real effects, rule on them, commit or roll back, and seal an offline-verifiable receipt.";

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
