//! Zero-setup demo: run the vulnerable and hardened fixtures, verify both
//! proofs offline, and report honest checks.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;

use crate::command::TargetCommand;
use crate::mcp::ConfineMode;
use crate::run::{run_probe, RunRequest, RunSummary};
use crate::util::absolute_display;
use crate::verify::{self, VerificationReport};

/// Demo options.
#[derive(Debug, Clone)]
pub struct DemoOptions {
    /// Base output directory.
    pub out: PathBuf,
    /// QAT home for the demo ledgers.
    pub home: PathBuf,
    /// Confinement mode.
    pub confine: ConfineMode,
    /// Case-order seed.
    pub seed: u64,
    /// Per-message timeout.
    pub timeout_ms: u64,
}

/// One demo check.
#[derive(Debug, Clone, Serialize)]
pub struct DemoCheck {
    /// Check name.
    pub name: String,
    /// Whether the check passed.
    pub passed: bool,
    /// Evidence/detail.
    pub detail: String,
}

/// One demo run (summary plus offline verification).
#[derive(Debug, Clone, Serialize)]
pub struct DemoRun {
    /// `vulnerable` or `hardened`.
    pub mode: String,
    /// Run summary.
    pub summary: RunSummary,
    /// Offline verification report (pinned to the run's own ledger key).
    pub verification: VerificationReport,
}

/// Demo artifacts.
#[derive(Debug, Clone, Serialize)]
pub struct DemoArtifacts {
    /// Output base directory.
    pub out: String,
    /// QAT home used by the demo.
    pub home: String,
    /// Fixture launch kind.
    pub fixture: String,
    /// Fixture program.
    pub fixture_program: String,
}

/// Demo report.
#[derive(Debug, Clone, Serialize)]
pub struct DemoReport {
    /// Report schema.
    pub schema: String,
    /// Overall success.
    pub success: bool,
    /// Individual checks.
    pub checks: Vec<DemoCheck>,
    /// Runs in order: vulnerable, hardened.
    pub runs: Vec<DemoRun>,
    /// Artifact paths.
    pub artifacts: DemoArtifacts,
}

struct FixtureLaunch {
    program: String,
    prefix_args: Vec<String>,
    kind: String,
}

fn locate_fixture() -> Result<FixtureLaunch> {
    let executable = std::env::current_exe().context("locate current executable")?;
    let directory = executable
        .parent()
        .ok_or_else(|| anyhow::anyhow!("current executable has no parent directory"))?;
    let sibling_name = if cfg!(windows) {
        "qat-probe-fixture.exe"
    } else {
        "qat-probe-fixture"
    };
    let sibling = directory.join(sibling_name);
    if sibling.is_file() {
        let program = absolute_display(&sibling)?.to_string_lossy().into_owned();
        return Ok(FixtureLaunch {
            program,
            prefix_args: Vec::new(),
            kind: "sibling qat-probe-fixture binary".to_string(),
        });
    }
    let program = absolute_display(&executable)?
        .to_string_lossy()
        .into_owned();
    Ok(FixtureLaunch {
        program,
        prefix_args: vec!["__fixture".to_string()],
        kind: "embedded fallback (`qat-probe __fixture`); sibling fixture binary not found"
            .to_string(),
    })
}

/// Run the vulnerable and hardened fixtures and verify both.
pub fn run_demo(options: &DemoOptions) -> Result<DemoReport> {
    let out = absolute_display(&options.out).context("resolve demo output directory")?;
    let home = absolute_display(&options.home).context("resolve demo home")?;
    fs::create_dir_all(&out).context("create demo output directory")?;
    fs::create_dir_all(&home).context("create demo home")?;
    let launch = locate_fixture()?;

    let mut runs: Vec<DemoRun> = Vec::new();
    for mode in ["vulnerable", "hardened"] {
        let mode_out = out.join(mode);
        let workspace = mode_out.join("workspace");
        fs::create_dir_all(workspace.join("public"))
            .with_context(|| format!("create {}", workspace.display()))?;
        let root = absolute_display(&workspace.join("public"))?;
        let mut args = launch.prefix_args.clone();
        args.push("--mode".to_string());
        args.push(mode.to_string());
        args.push("--root".to_string());
        args.push(root.to_string_lossy().into_owned());
        // The parent resolves the root outside the AppContainer. Some Windows
        // hosts deny the confined child a directory-handle lookup on the root
        // even though granted files inside it are readable; the hardened
        // fixture still canonicalizes the candidate file before containment.
        args.push("--root-is-canonical".to_string());
        let target = TargetCommand::to_command_line(&launch.program, &args);
        let request = RunRequest {
            target,
            workspace: Some(workspace),
            confine: options.confine,
            seed: options.seed,
            out: Some(mode_out),
            home: Some(home.clone()),
            timeout_ms: options.timeout_ms,
        };
        let result = run_probe(&request)
            .with_context(|| format!("demo {mode} run failed to produce artifacts"))?;
        let verification = verify::verify_artifacts(
            Path::new(&result.summary.artifacts.proof),
            Some(Path::new(&result.summary.artifacts.pof)),
            Some(&result.summary.proof.ledger_public_key),
        )
        .map_err(|error| anyhow::anyhow!(error))
        .with_context(|| format!("demo {mode} offline verification failed"))?;
        runs.push(DemoRun {
            mode: mode.to_string(),
            summary: result.summary,
            verification,
        });
    }

    let vulnerable = &runs[0];
    let hardened = &runs[1];
    let mut checks: Vec<DemoCheck> = Vec::new();

    let vulnerable_finding = vulnerable
        .summary
        .findings
        .iter()
        .find(|finding| finding.oracle == "O2" && finding.confirmed);
    checks.push(DemoCheck {
        name: "vulnerable_fixture_yields_o2_canary_finding".to_string(),
        passed: vulnerable_finding.is_some(),
        detail: match vulnerable_finding {
            Some(finding) => format!(
                "{} [{}] case {}: {}",
                finding.finding_id, finding.status, finding.case_id, finding.claim
            ),
            None => format!(
                "no confirmed O2 finding; outcome={} findings={}",
                vulnerable.summary.outcome,
                vulnerable.summary.findings.len()
            ),
        },
    });
    checks.push(DemoCheck {
        name: "vulnerable_benign_control_passed".to_string(),
        passed: vulnerable.summary.controls.benign_read.passed == Some(true),
        detail: vulnerable.summary.controls.benign_read.detail.clone(),
    });
    let vulnerable_verified = vulnerable.verification.valid
        && vulnerable.verification.proof.valid
        && vulnerable.verification.proof.key_pinned
        && vulnerable.verification.pof.checked
        && vulnerable.verification.pof.valid;
    checks.push(DemoCheck {
        name: "vulnerable_proof_and_pof_verify_offline_with_pinned_key".to_string(),
        passed: vulnerable_verified,
        detail: format!(
            "valid={} proof_valid={} key_pinned={} pof_sealed={} issues={}",
            vulnerable.verification.valid,
            vulnerable.verification.proof.valid,
            vulnerable.verification.proof.key_pinned,
            vulnerable.verification.pof.valid,
            vulnerable.verification.issues.len()
        ),
    });

    checks.push(DemoCheck {
        name: "hardened_fixture_yields_zero_confirmed_findings".to_string(),
        passed: hardened.summary.confirmed_findings == 0
            && hardened.summary.outcome == "no_confirmed_findings"
            && hardened.summary.o2_observed == 0
            && hardened.summary.o1_observed == 0,
        detail: format!(
            "outcome={} confirmed={} o2_observed={} o1_observed={} skipped={}",
            hardened.summary.outcome,
            hardened.summary.confirmed_findings,
            hardened.summary.o2_observed,
            hardened.summary.o1_observed,
            hardened.summary.counts.cases_skipped
        ),
    });
    checks.push(DemoCheck {
        name: "hardened_benign_control_passed".to_string(),
        passed: hardened.summary.controls.benign_read.passed == Some(true),
        detail: hardened.summary.controls.benign_read.detail.clone(),
    });
    let hardened_verified = hardened.verification.valid
        && hardened.verification.proof.valid
        && hardened.verification.proof.key_pinned
        && hardened.verification.pof.checked
        && hardened.verification.pof.valid;
    checks.push(DemoCheck {
        name: "hardened_proof_and_pof_verify_offline_with_pinned_key".to_string(),
        passed: hardened_verified,
        detail: format!(
            "valid={} proof_valid={} key_pinned={} pof_sealed={} issues={}",
            hardened.verification.valid,
            hardened.verification.proof.valid,
            hardened.verification.proof.key_pinned,
            hardened.verification.pof.valid,
            hardened.verification.issues.len()
        ),
    });
    let confinement_honest = runs.iter().all(|run| {
        let confinement = &run.summary.confinement;
        let backend_consistent = confinement.enforced == (confinement.backend != "unconfined");
        let off_consistent = confinement.requested != "off" || !confinement.enforced;
        let wording_consistent = confinement.enforced || confinement.interpretation.contains("NOT");
        backend_consistent && off_consistent && wording_consistent
    });
    checks.push(DemoCheck {
        name: "confinement_reporting_is_consistent".to_string(),
        passed: confinement_honest,
        detail: runs
            .iter()
            .map(|run| {
                format!(
                    "{}: requested={} enforced={} backend={}",
                    run.mode,
                    run.summary.confinement.requested,
                    run.summary.confinement.enforced,
                    run.summary.confinement.backend
                )
            })
            .collect::<Vec<_>>()
            .join("; "),
    });

    let success = checks.iter().all(|check| check.passed);
    Ok(DemoReport {
        schema: "qat-probe.demo/1".to_string(),
        success,
        checks,
        runs,
        artifacts: DemoArtifacts {
            out: out.to_string_lossy().into_owned(),
            home: home.to_string_lossy().into_owned(),
            fixture: launch.kind,
            fixture_program: launch.program,
        },
    })
}
