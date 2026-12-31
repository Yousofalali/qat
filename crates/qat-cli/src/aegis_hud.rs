//! `qat aegis-hud` — live terminal readiness dashboard for the Aegis evidence room.
//!
//! Each frame re-runs real local checks: it loads the shipped Aegis sample
//! bundles and verifies them with [`qat_aegis::verify_bundle`], confirms the
//! shipped tampered Lens sample is rejected, composes two copies of the allowed
//! bundle with [`qat_aegis::compose_now`] and `ComposePolicy::default()`, and
//! probes host confinement capability with
//! [`qat_aegis::confinement_available`].
//!
//! This is a local self-check of repository sample evidence. It is not an
//! external audit, not a sandbox run, and not a trust anchor for an embedded
//! ledger key. See `docs/AEGIS_HUD.md`.

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use chrono::{SecondsFormat, Utc};
use clap::Args;
use qat_aegis::{
    compose_now, confinement_available, verify_bundle, AegisVerifyReport, CommitStatus,
    ComposePolicy, DecisionOutcome, EffectBundle,
};
use serde::Serialize;

/// Schema identifier for `qat aegis-hud --json`.
pub const HUD_SCHEMA: &str = "qat-aegis.hud-report/1";

/// Repository-relative paths of the shipped samples the HUD reads.
const ALLOWED_ASSET: &str = "examples/aegis-demo/allowed.aegis.json";
const BLOCKED_ASSET: &str = "examples/aegis-demo/blocked.aegis.json";
const TAMPERED_ASSET: &str = "docs/wasm/sample-tampered.aegis.json";

const DEFAULT_INTERVAL_MS: u64 = 1500;
const MIN_INTERVAL_MS: u64 = 250;
const MAX_INTERVAL_MS: u64 = 60_000;

const FRAME_WIDTH: usize = 88;
const ID_WIDTH: usize = 16;
const TITLE_WIDTH: usize = 54;
const DETAIL_INDENT: &str = "        ";
const DETAIL_WIDTH: usize = FRAME_WIDTH - DETAIL_INDENT.len();

/// Arguments for `qat aegis-hud`.
#[derive(Debug, Args)]
pub struct AegisHudArgs {
    /// Print one frame and exit (non-interactive; friendly for logs and pipes).
    #[arg(long)]
    pub once: bool,
    /// Emit one machine-readable JSON report and exit (implies --once).
    #[arg(long)]
    pub json: bool,
    /// Refresh interval for live mode, in milliseconds.
    #[arg(
        long,
        value_name = "MS",
        default_value_t = DEFAULT_INTERVAL_MS,
        value_parser = clap::value_parser!(u64).range(MIN_INTERVAL_MS..=MAX_INTERVAL_MS)
    )]
    pub interval_ms: u64,
    /// Disable ANSI colors (live mode still clears, homes and redraws).
    #[arg(long)]
    pub no_color: bool,
}

/// One HUD check row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HudCheck {
    /// Stable check id.
    pub id: &'static str,
    /// Human-readable check title.
    pub title: &'static str,
    /// Required checks contribute to the overall verdict and exit status.
    pub required: bool,
    /// Whether the check passed on this evaluation.
    pub ok: bool,
    /// What was observed, including runtime values and the asset used.
    pub detail: String,
    /// Wall-clock latency of this check, in milliseconds.
    pub ms: u64,
}

/// Host facts reported alongside the checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HudHost {
    /// `std::env::consts::OS`.
    pub os: &'static str,
    /// `std::env::consts::ARCH`.
    pub arch: &'static str,
    /// `qat_aegis::confinement_available()`: a capability probe, not a child result.
    pub confinement_available: bool,
}

/// Counts for the overall verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HudSummary {
    /// `"PASS"` or `"FAIL"`, determined only by required checks.
    pub verdict: &'static str,
    /// All checks, required plus informational.
    pub total: usize,
    /// All checks that passed.
    pub passed: usize,
    /// All checks that failed.
    pub failed: usize,
    /// Number of required checks.
    pub required_total: usize,
    /// Required checks that passed.
    pub required_passed: usize,
    /// Required checks that failed.
    pub required_failed: usize,
    /// Number of informational checks.
    pub informational_total: usize,
    /// Informational checks that passed.
    pub informational_passed: usize,
    /// Informational checks that failed.
    pub informational_failed: usize,
}

/// One complete HUD evaluation, also the `--json` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HudReport {
    /// [`HUD_SCHEMA`].
    pub schema: &'static str,
    /// `qat` package version.
    pub version: &'static str,
    /// RFC 3339 UTC timestamp, millisecond precision.
    pub timestamp: String,
    /// True when every required check passed.
    pub ok: bool,
    /// Checks in display order.
    pub checks: Vec<HudCheck>,
    /// Host capability facts.
    pub host: HudHost,
    /// Required and informational counts.
    pub summary: HudSummary,
}

/// Search roots for repository-relative sample files.
#[derive(Debug, Clone)]
struct AssetLocator {
    roots: Vec<PathBuf>,
}

impl AssetLocator {
    /// Current directory and its ancestors, then executable parent and ancestors.
    fn discover() -> Self {
        let cwd = std::env::current_dir().ok();
        let exe = std::env::current_exe().ok();
        Self::from_paths(cwd.as_deref(), exe.as_deref())
    }

    fn from_paths(cwd: Option<&Path>, exe: Option<&Path>) -> Self {
        let mut roots = Vec::new();
        if let Some(cwd) = cwd {
            push_ancestors(&mut roots, cwd);
        }
        if let Some(parent) = exe.and_then(|path| path.parent()) {
            push_ancestors(&mut roots, parent);
        }
        Self { roots }
    }

    /// First existing file named `relative` under any search root.
    fn locate(&self, relative: &str) -> Option<PathBuf> {
        self.roots
            .iter()
            .map(|root| root.join(relative))
            .find(|candidate| candidate.is_file())
    }
}

fn push_ancestors(roots: &mut Vec<PathBuf>, start: &Path) {
    for ancestor in start.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let path = ancestor.to_path_buf();
        if !roots.contains(&path) {
            roots.push(path);
        }
    }
}

fn missing_detail(relative: &str, locator: &AssetLocator) -> String {
    let roots: Vec<String> = locator
        .roots
        .iter()
        .map(|root| root.display().to_string())
        .collect();
    let searched = match roots.len() {
        0 => "no candidate roots (cwd and executable path unavailable)".to_string(),
        n if n <= 3 => roots.join("; "),
        n => format!("{}; ... (+{} more)", roots[..3].join("; "), n - 3),
    };
    format!(
        "missing {relative}; searched: {searched}. Run from the QAT repository root (or a package containing examples/aegis-demo and docs/wasm) so {relative} is reachable."
    )
}

fn load_bundle(
    locator: &AssetLocator,
    relative: &str,
) -> std::result::Result<EffectBundle, String> {
    let path = locator
        .locate(relative)
        .ok_or_else(|| missing_detail(relative, locator))?;
    let text = std::fs::read_to_string(&path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    serde_json::from_str(&text)
        .map_err(|error| format!("{} is not a readable Aegis bundle: {error}", path.display()))
}

struct Verdict {
    ok: bool,
    detail: String,
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn outcome_label(outcome: DecisionOutcome) -> &'static str {
    match outcome {
        DecisionOutcome::Allow => "allow",
        DecisionOutcome::Block => "block",
    }
}

fn commit_label(status: CommitStatus) -> &'static str {
    match status {
        CommitStatus::DryRun => "dry_run",
        CommitStatus::Committed => "committed",
        CommitStatus::RolledBack => "rolled_back",
        CommitStatus::Blocked => "blocked",
        CommitStatus::Failed => "failed",
    }
}

fn total_bytes(bundle: &EffectBundle) -> u64 {
    bundle.receipt.effects.iter().fold(0u64, |total, effect| {
        total.saturating_add(effect.bytes_changed)
    })
}

fn check_counts(report: &AegisVerifyReport) -> (usize, usize) {
    let passed = report.checks.iter().filter(|check| check.ok).count();
    (passed, report.checks.len())
}

fn failed_or_none(report: &AegisVerifyReport) -> String {
    let failed: Vec<&str> = report
        .checks
        .iter()
        .filter(|check| !check.ok)
        .map(|check| check.id.as_str())
        .collect();
    if failed.is_empty() {
        "none".to_string()
    } else {
        failed.join(", ")
    }
}

/// Verify the allowed bundle in self-consistent mode (the embedded key signs the
/// proof; no external key is pinned).
fn evaluate_allowed(bundle: &EffectBundle) -> Verdict {
    let report = verify_bundle(bundle, None);
    let (passed, total) = check_counts(&report);
    if report.valid {
        Verdict {
            ok: true,
            detail: format!(
                "valid; verification_mode={} (embedded key; not externally pinned); {passed}/{total} checks passed; outcome={}; commit={}; {} effect(s), {} B; {ALLOWED_ASSET}",
                report.verification_mode,
                outcome_label(bundle.receipt.decision.outcome),
                commit_label(bundle.receipt.commit.status),
                bundle.receipt.effects.len(),
                total_bytes(bundle),
            ),
        }
    } else {
        Verdict {
            ok: false,
            detail: format!(
                "invalid; verification_mode={}; failed checks: {}; {} issue(s) reported; {ALLOWED_ASSET}",
                report.verification_mode,
                failed_or_none(&report),
                report.issues.len(),
            ),
        }
    }
}

/// The blocked sample must verify, carry a block outcome, and record a commit
/// that was blocked or rolled back (not committed).
fn evaluate_blocked(bundle: &EffectBundle) -> Verdict {
    let report = verify_bundle(bundle, None);
    let (passed, total) = check_counts(&report);
    let outcome = bundle.receipt.decision.outcome;
    let commit = bundle.receipt.commit.status;
    let outcome_ok = outcome == DecisionOutcome::Block;
    let commit_ok = matches!(commit, CommitStatus::Blocked | CommitStatus::RolledBack);
    if report.valid && outcome_ok && commit_ok {
        Verdict {
            ok: true,
            detail: format!(
                "valid; verification_mode={}; outcome=block; commit={} (not committed; {} written, {} deleted); {passed}/{total} checks passed; {} effect(s), {} B; {BLOCKED_ASSET}",
                report.verification_mode,
                commit_label(commit),
                bundle.receipt.commit.files_written,
                bundle.receipt.commit.files_deleted,
                bundle.receipt.effects.len(),
                total_bytes(bundle),
            ),
        }
    } else {
        Verdict {
            ok: false,
            detail: format!(
                "not acceptable: valid={}, outcome={} (expected block), commit={} (expected blocked or rolled_back); failed checks: {}; {BLOCKED_ASSET}",
                report.valid,
                outcome_label(outcome),
                commit_label(commit),
                failed_or_none(&report),
            ),
        }
    }
}

/// The shipped tampered sample must be rejected, and the report must name the
/// failed checks.
fn evaluate_tampered(bundle: &EffectBundle) -> Verdict {
    let report = verify_bundle(bundle, None);
    let failed: Vec<&str> = report
        .checks
        .iter()
        .filter(|check| !check.ok)
        .map(|check| check.id.as_str())
        .collect();
    let (_, total) = check_counts(&report);
    if !report.valid && !failed.is_empty() {
        Verdict {
            ok: true,
            detail: format!(
                "rejected; valid=false; failed checks: {} ({} of {total}); {TAMPERED_ASSET}",
                failed.join(", "),
                failed.len(),
            ),
        }
    } else if report.valid {
        Verdict {
            ok: false,
            detail: format!(
                "NOT rejected: valid=true; the tampered sample passed verification; {TAMPERED_ASSET}"
            ),
        }
    } else {
        Verdict {
            ok: false,
            detail: format!(
                "rejected (valid=false) but no failed check ids were reported; {} issue(s); {TAMPERED_ASSET}",
                report.issues.len(),
            ),
        }
    }
}

/// Compose two copies of the allowed bundle with the real `compose_now` and
/// `ComposePolicy::default()`. Expected counts are derived at runtime from the
/// loaded allowed bundle; they are not a hard-coded pass line.
fn evaluate_composition(bundle: &EffectBundle) -> Verdict {
    let expected_transactions = 2usize;
    let expected_effects = bundle.receipt.effects.len().saturating_mul(2);
    let expected_bytes = total_bytes(bundle).saturating_mul(2);
    let inputs = vec![
        (format!("{ALLOWED_ASSET}#1"), bundle.clone()),
        (format!("{ALLOWED_ASSET}#2"), bundle.clone()),
    ];
    let report = match compose_now(inputs, &ComposePolicy::default()) {
        Ok(report) => report,
        Err(error) => {
            return Verdict {
                ok: false,
                detail: format!("compose_now failed: {error}; {ALLOWED_ASSET} x2"),
            };
        }
    };
    let aggregate = &report.aggregate;
    let ok = report.decision.outcome == DecisionOutcome::Allow
        && aggregate.counted_transactions == expected_transactions
        && aggregate.ignored_transactions == 0
        && aggregate.total_files_changed == expected_effects
        && aggregate.total_bytes_changed == expected_bytes;
    let actual = format!(
        "decision={}; {} transactions counted ({} ignored); {} effects / {} B",
        outcome_label(report.decision.outcome),
        aggregate.counted_transactions,
        aggregate.ignored_transactions,
        aggregate.total_files_changed,
        aggregate.total_bytes_changed,
    );
    if ok {
        Verdict {
            ok: true,
            detail: format!(
                "{actual}; expected at runtime from 2x allowed bundle: {} transactions, {} effects, {} B; compose_now + ComposePolicy::default() ({})",
                expected_transactions, expected_effects, expected_bytes, report.policy.id,
            ),
        }
    } else {
        let reasons = if report.decision.reasons.is_empty() {
            "none".to_string()
        } else {
            report.decision.reasons.join(", ")
        };
        Verdict {
            ok: false,
            detail: format!(
                "{actual}; expected at runtime from 2x allowed bundle: allow, {} transactions (0 ignored), {} effects, {} B; reasons=[{reasons}]; {ALLOWED_ASSET} x2",
                expected_transactions, expected_effects, expected_bytes,
            ),
        }
    }
}

fn host_check(available: bool, ms: u64) -> HudCheck {
    let detail = if available {
        "confinement_available()=true; capability probe only — this HUD launches no child process and makes no claim that any child was confined".to_string()
    } else {
        "confinement_available()=false; qat-sandbox reported no OS confinement backend; bundle verification still works, but new Aegis runs may refuse to run without confinement (capability probe only; no child launched)".to_string()
    };
    HudCheck {
        id: "host-confinement",
        title: "Host confinement capability (informational probe)",
        required: false,
        ok: available,
        detail,
        ms,
    }
}

fn run_asset_check(
    locator: &AssetLocator,
    id: &'static str,
    title: &'static str,
    required: bool,
    asset: &str,
    evaluate: fn(&EffectBundle) -> Verdict,
) -> HudCheck {
    let start = Instant::now();
    let verdict = match load_bundle(locator, asset) {
        Ok(bundle) => evaluate(&bundle),
        Err(detail) => Verdict { ok: false, detail },
    };
    HudCheck {
        id,
        title,
        required,
        ok: verdict.ok,
        detail: verdict.detail,
        ms: elapsed_ms(start),
    }
}

fn evaluate_checks(locator: &AssetLocator, confinement: bool, probe_ms: u64) -> Vec<HudCheck> {
    vec![
        run_asset_check(
            locator,
            "allowed-bundle",
            "Allowed demo bundle verifies valid",
            true,
            ALLOWED_ASSET,
            evaluate_allowed,
        ),
        run_asset_check(
            locator,
            "blocked-bundle",
            "Blocked demo bundle verifies valid; commit not applied",
            true,
            BLOCKED_ASSET,
            evaluate_blocked,
        ),
        run_asset_check(
            locator,
            "tampered-sample",
            "Tampered Lens sample is rejected",
            true,
            TAMPERED_ASSET,
            evaluate_tampered,
        ),
        run_asset_check(
            locator,
            "composition",
            "Two allowed bundles compose to allow",
            true,
            ALLOWED_ASSET,
            evaluate_composition,
        ),
        host_check(confinement, probe_ms),
    ]
}

fn build_report(checks: Vec<HudCheck>, host: HudHost) -> HudReport {
    let total = checks.len();
    let passed = checks.iter().filter(|check| check.ok).count();
    let failed = total - passed;
    let required_total = checks.iter().filter(|check| check.required).count();
    let required_passed = checks
        .iter()
        .filter(|check| check.required && check.ok)
        .count();
    let required_failed = required_total - required_passed;
    let informational_total = total - required_total;
    let informational_passed = checks
        .iter()
        .filter(|check| !check.required && check.ok)
        .count();
    let informational_failed = informational_total - informational_passed;
    let ok = required_failed == 0;
    HudReport {
        schema: HUD_SCHEMA,
        version: env!("CARGO_PKG_VERSION"),
        timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        ok,
        checks,
        host,
        summary: HudSummary {
            verdict: if ok { "PASS" } else { "FAIL" },
            total,
            passed,
            failed,
            required_total,
            required_passed,
            required_failed,
            informational_total,
            informational_passed,
            informational_failed,
        },
    }
}

fn collect_report(locator: &AssetLocator) -> HudReport {
    let probe_start = Instant::now();
    let confinement = confinement_available();
    let probe_ms = elapsed_ms(probe_start);
    let checks = evaluate_checks(locator, confinement, probe_ms);
    let host = HudHost {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        confinement_available: confinement,
    };
    build_report(checks, host)
}

fn sgr(code: &str, text: &str, color: bool) -> String {
    if color {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

fn fit(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    let mut fitted: String = text.chars().take(width.saturating_sub(1)).collect();
    fitted.push('…');
    fitted
}

fn wrap_text(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        let separator = usize::from(!current.is_empty());
        if current.chars().count() + separator + word.chars().count() <= width {
            if separator == 1 {
                current.push(' ');
            }
            current.push_str(word);
            continue;
        }
        if !current.is_empty() {
            lines.push(std::mem::take(&mut current));
        }
        let mut chunk = String::new();
        for ch in word.chars() {
            chunk.push(ch);
            if chunk.chars().count() >= width {
                lines.push(std::mem::take(&mut chunk));
            }
        }
        current = chunk;
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn render_frame(report: &HudReport, color: bool, live: bool, interval_ms: u64) -> String {
    let mut lines: Vec<String> = Vec::new();
    let title = "QAT AEGIS // EVIDENCE ROOM";
    let version = format!("qat {}", report.version);
    let gap = FRAME_WIDTH
        .saturating_sub(title.chars().count() + version.chars().count())
        .max(2);
    lines.push(format!(
        "{}{}{}",
        sgr("1;36", title, color),
        " ".repeat(gap),
        sgr("2", &version, color),
    ));
    lines.push(format!(
        "{} · {}",
        sgr("2", &report.timestamp, color),
        sgr(
            "2",
            "local readiness self-check, not an external audit",
            color
        ),
    ));
    let capability = if report.host.confinement_available {
        sgr("32", "available", color)
    } else {
        sgr("33", "unavailable", color)
    };
    lines.push(format!(
        "host {}/{} · confinement capability: {} {}",
        report.host.os,
        report.host.arch,
        capability,
        sgr("2", "(probe only; no child run)", color),
    ));
    lines.push(sgr("2", &"─".repeat(FRAME_WIDTH), color));

    for check in &report.checks {
        let (marker, code) = match (check.required, check.ok) {
            (_, true) => ("PASS", "1;32"),
            (true, false) => ("FAIL", "1;31"),
            (false, false) => ("WARN", "1;33"),
        };
        lines.push(format!(
            "  {}  {:<ID_WIDTH$}  {:<TITLE_WIDTH$}  {:>6}",
            sgr(code, marker, color),
            check.id,
            fit(check.title, TITLE_WIDTH),
            format!("{} ms", check.ms),
        ));
        for detail_line in wrap_text(&check.detail, DETAIL_WIDTH) {
            lines.push(format!("{DETAIL_INDENT}{detail_line}"));
        }
    }

    lines.push(sgr("2", &"─".repeat(FRAME_WIDTH), color));
    let summary = &report.summary;
    let mut overall = format!(
        "OVERALL: {} — required {}/{} passed",
        summary.verdict, summary.required_passed, summary.required_total
    );
    if summary.required_failed > 0 {
        let failed: Vec<&str> = report
            .checks
            .iter()
            .filter(|check| check.required && !check.ok)
            .map(|check| check.id)
            .collect();
        overall.push_str(&format!("; failed: {}", failed.join(", ")));
    }
    overall.push_str(&format!(
        " · informational {}/{} passed",
        summary.informational_passed, summary.informational_total
    ));
    if summary.informational_failed > 0 {
        overall.push_str(" (informational only; does not change the verdict)");
    }
    let overall_code = if report.ok { "1;32" } else { "1;31" };
    lines.push(sgr(overall_code, &overall, color));

    if live {
        let color_note = if color {
            "color: on (--no-color to disable)"
        } else {
            "color: off"
        };
        lines.push(sgr(
            "2",
            &format!("Ctrl+C to exit · refresh every {interval_ms} ms · {color_note}"),
            color,
        ));
    } else {
        lines.push(sgr(
            "2",
            "single frame · run without --once on a TTY for live refresh · --json for machine-readable output",
            color,
        ));
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Wrap a rendered frame in cursor-hide, clear/home and cursor-show. The cursor
/// is shown at the end of every frame, so a Ctrl+C between frames leaves the
/// terminal usable.
fn live_frame(report: &HudReport, color: bool, interval_ms: u64) -> String {
    let body = render_frame(report, color, true, interval_ms);
    format!("\x1b[?25l\x1b[2J\x1b[H{body}\x1b[?25h")
}

enum EmitOutcome {
    Written,
    ClosedPipe,
}

fn write_stdout(text: &str) -> Result<EmitOutcome> {
    let mut stdout = io::stdout().lock();
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => Ok(EmitOutcome::Written),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(EmitOutcome::ClosedPipe),
        Err(error) => Err(anyhow!("writing aegis-hud output: {error}")),
    }
}

fn finish(report: &HudReport) -> Result<()> {
    if report.ok {
        Ok(())
    } else {
        Err(anyhow!("aegis-hud required checks failed"))
    }
}

/// Run the Aegis readiness HUD.
///
/// Live on an interactive TTY; one frame for `--once`, `--json`, or a non-TTY
/// stdout. Exit status comes from required checks; live mode keeps refreshing
/// on failure and exits on Ctrl+C.
pub fn run_hud(args: AegisHudArgs) -> Result<()> {
    let locator = AssetLocator::discover();
    let stdout_is_tty = io::stdout().is_terminal();
    let live = !args.once && !args.json && stdout_is_tty;

    if args.json {
        let report = collect_report(&locator);
        let text = serde_json::to_string_pretty(&report).context("serializing aegis-hud report")?;
        if matches!(write_stdout(&format!("{text}\n"))?, EmitOutcome::ClosedPipe) {
            return Ok(());
        }
        return finish(&report);
    }

    if !live {
        let report = collect_report(&locator);
        let color = !args.no_color && stdout_is_tty;
        let frame = render_frame(&report, color, false, args.interval_ms);
        if matches!(write_stdout(&frame)?, EmitOutcome::ClosedPipe) {
            return Ok(());
        }
        return finish(&report);
    }

    let color = !args.no_color;
    let interval = Duration::from_millis(args.interval_ms);
    loop {
        let frame_start = Instant::now();
        let report = collect_report(&locator);
        let frame = live_frame(&report, color, args.interval_ms);
        if matches!(write_stdout(&frame)?, EmitOutcome::ClosedPipe) {
            return Ok(());
        }
        let spent = frame_start.elapsed();
        if spent < interval {
            std::thread::sleep(interval - spent);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
    }

    fn repo_locator() -> AssetLocator {
        AssetLocator {
            roots: vec![repo_root()],
        }
    }

    fn host(confinement_available: bool) -> HudHost {
        HudHost {
            os: "test",
            arch: "test",
            confinement_available,
        }
    }

    fn fixture_checks() -> Vec<HudCheck> {
        vec![
            HudCheck {
                id: "allowed-bundle",
                title: "Allowed demo bundle verifies valid",
                required: true,
                ok: true,
                detail: "valid; self-consistent; 14/14 checks passed".to_string(),
                ms: 12,
            },
            HudCheck {
                id: "blocked-bundle",
                title: "Blocked demo bundle verifies valid; commit not applied",
                required: true,
                ok: true,
                detail: "valid; outcome=block; commit=rolled_back".to_string(),
                ms: 9,
            },
            HudCheck {
                id: "tampered-sample",
                title: "Tampered Lens sample is rejected",
                required: true,
                ok: true,
                detail: "rejected; failed checks: receipt-id, effect-root".to_string(),
                ms: 8,
            },
            HudCheck {
                id: "composition",
                title: "Two allowed bundles compose to allow",
                required: true,
                ok: true,
                detail: "decision=allow; 4 effects / 156 B".to_string(),
                ms: 5,
            },
            HudCheck {
                id: "host-confinement",
                title: "Host confinement capability (informational probe)",
                required: false,
                ok: false,
                detail: "confinement_available()=false; no child launched".to_string(),
                ms: 0,
            },
        ]
    }

    #[test]
    fn search_roots_cover_cwd_and_exe_ancestors_without_duplicates() {
        let base = std::env::temp_dir().join("qat-hud-roots-test");
        let cwd = base.join("work").join("repo");
        let exe = cwd.join("target").join("debug").join("qat.exe");
        let locator = AssetLocator::from_paths(Some(&cwd), Some(&exe));

        assert_eq!(locator.roots.first(), Some(&cwd));
        let repo_hits = locator.roots.iter().filter(|root| **root == cwd).count();
        assert_eq!(
            repo_hits, 1,
            "shared cwd/exe ancestors must be deduplicated"
        );
        assert!(locator.roots.contains(&base.join("work")));
        assert!(locator.roots.contains(&cwd.join("target").join("debug")));
    }

    #[test]
    fn locate_prefers_cwd_assets_over_exe_ancestors() {
        let temp = tempfile::tempdir().expect("tempdir");
        let cwd = temp.path().join("checkout");
        let exe_root = temp.path().join("package");
        let cwd_asset = cwd.join(ALLOWED_ASSET);
        let exe_asset = exe_root.join(ALLOWED_ASSET);
        std::fs::create_dir_all(cwd_asset.parent().expect("cwd parent")).expect("mkdir cwd");
        std::fs::create_dir_all(exe_asset.parent().expect("exe parent")).expect("mkdir exe");
        std::fs::write(&cwd_asset, "from-cwd").expect("write cwd asset");
        std::fs::write(&exe_asset, "from-exe").expect("write exe asset");

        let locator =
            AssetLocator::from_paths(Some(&cwd), Some(&exe_root.join("bin").join("qat.exe")));
        assert_eq!(locator.locate(ALLOWED_ASSET), Some(cwd_asset));
        assert_eq!(locator.locate(BLOCKED_ASSET), None);
    }

    #[test]
    fn missing_assets_fail_with_actionable_detail_instead_of_panicking() {
        let temp = tempfile::tempdir().expect("tempdir");
        let locator = AssetLocator::from_paths(Some(temp.path()), None);
        let checks = evaluate_checks(&locator, false, 0);
        assert_eq!(checks.len(), 5);

        for check in checks.iter().filter(|check| check.required) {
            assert!(
                !check.ok,
                "{} should fail when samples are missing",
                check.id
            );
            assert!(
                check.detail.contains("missing"),
                "{} detail should explain the missing asset: {}",
                check.id,
                check.detail
            );
        }
        let allowed = checks
            .iter()
            .find(|check| check.id == "allowed-bundle")
            .expect("allowed row");
        assert!(allowed.detail.contains(ALLOWED_ASSET));
        assert!(allowed.detail.contains("repository root"));
        let tampered = checks
            .iter()
            .find(|check| check.id == "tampered-sample")
            .expect("tampered row");
        assert!(tampered.detail.contains(TAMPERED_ASSET));

        let host_row = checks
            .iter()
            .find(|check| check.id == "host-confinement")
            .expect("host row");
        assert!(!host_row.required);
        assert!(!host_row.ok);

        let report = build_report(checks, host(false));
        assert!(!report.ok);
        assert_eq!(report.summary.verdict, "FAIL");
        assert_eq!(report.summary.required_total, 4);
        assert_eq!(report.summary.required_failed, 4);
        assert_eq!(report.summary.informational_total, 1);
        assert_eq!(report.summary.informational_failed, 1);
    }

    #[test]
    fn repo_samples_pass_all_required_checks_and_report_runtime_values() {
        let checks = evaluate_checks(&repo_locator(), true, 0);
        let by_id = |id: &str| {
            checks
                .iter()
                .find(|check| check.id == id)
                .unwrap_or_else(|| panic!("missing check {id}"))
        };

        let allowed = by_id("allowed-bundle");
        assert!(allowed.ok, "allowed check failed: {}", allowed.detail);
        assert!(allowed.detail.contains("verification_mode=self-consistent"));
        assert!(allowed.detail.contains("outcome=allow"));
        assert!(allowed.detail.contains("commit=committed"));

        let blocked = by_id("blocked-bundle");
        assert!(blocked.ok, "blocked check failed: {}", blocked.detail);
        assert!(blocked.detail.contains("outcome=block"));
        assert!(
            blocked.detail.contains("commit=rolled_back")
                || blocked.detail.contains("commit=blocked"),
            "blocked detail should name the non-committing status: {}",
            blocked.detail
        );

        let tampered = by_id("tampered-sample");
        assert!(tampered.ok, "tampered check failed: {}", tampered.detail);
        assert!(tampered.detail.contains("rejected"));
        assert!(tampered.detail.contains("valid=false"));
        for failed in [
            "receipt-id",
            "effect-root",
            "effect-nodes",
            "transaction-node",
        ] {
            assert!(
                tampered.detail.contains(failed),
                "tampered detail should name {failed}: {}",
                tampered.detail
            );
        }

        let composition = by_id("composition");
        assert!(
            composition.ok,
            "composition check failed: {}",
            composition.detail
        );
        assert!(composition.detail.contains("decision=allow"));
        assert!(composition
            .detail
            .contains("2 transactions counted (0 ignored)"));
        assert!(composition.detail.contains("4 effects / 156 B"));
        assert!(composition.detail.contains("ComposePolicy::default()"));

        let host_row = by_id("host-confinement");
        assert!(!host_row.required);
        assert!(host_row.ok);

        let report = build_report(checks, host(true));
        assert!(report.ok);
        assert_eq!(report.summary.verdict, "PASS");
        assert_eq!(report.summary.required_passed, 4);
        assert_eq!(report.summary.required_failed, 0);
        assert_eq!(report.summary.informational_passed, 1);
        assert_eq!(report.summary.informational_failed, 0);
    }

    #[test]
    fn check_semantics_reject_the_wrong_bundle_for_each_claim() {
        let locator = repo_locator();
        let allowed = load_bundle(&locator, ALLOWED_ASSET).expect("allowed bundle");
        let blocked = load_bundle(&locator, BLOCKED_ASSET).expect("blocked bundle");
        let tampered = load_bundle(&locator, TAMPERED_ASSET).expect("tampered bundle");

        assert!(evaluate_allowed(&allowed).ok);
        assert!(!evaluate_allowed(&tampered).ok);

        assert!(evaluate_blocked(&blocked).ok);
        assert!(
            !evaluate_blocked(&allowed).ok,
            "an allowed commit is not blocked"
        );

        assert!(evaluate_tampered(&tampered).ok);
        assert!(
            !evaluate_tampered(&allowed).ok,
            "a valid bundle is not a tamper hit"
        );

        assert!(evaluate_composition(&allowed).ok);
        assert!(
            !evaluate_composition(&tampered).ok,
            "composing invalid bundles must not pass"
        );
        assert!(
            !evaluate_composition(&blocked).ok,
            "composing non-committed bundles must not pass"
        );
    }

    #[test]
    fn plain_once_frame_contains_hero_rows_verdict_and_timestamp() {
        let report = build_report(fixture_checks(), host(false));
        let frame = render_frame(&report, false, false, DEFAULT_INTERVAL_MS);

        assert!(frame.contains("QAT AEGIS // EVIDENCE ROOM"));
        assert!(frame.contains(&report.timestamp));
        assert!(frame.contains(&format!("qat {}", report.version)));
        assert!(frame.contains("allowed-bundle"));
        assert!(frame.contains("tampered-sample"));
        assert!(frame.contains("PASS"));
        assert!(
            frame.contains("WARN"),
            "informational host failure is a WARN row"
        );
        assert!(frame.contains("OVERALL: PASS — required 4/4 passed"));
        assert!(frame.contains("informational 0/1 passed"));
        assert!(frame.contains("does not change the verdict"));
        assert!(
            !frame.contains("\x1b["),
            "plain frame must not contain ANSI"
        );
        assert!(
            !frame.contains("Ctrl+C to exit"),
            "once mode is not interactive"
        );

        let value = serde_json::to_value(&report).expect("report JSON");
        assert_eq!(value["ok"], true);
        assert_eq!(value["summary"]["verdict"], "PASS");
    }

    #[test]
    fn live_frame_clears_homes_hides_cursor_and_reports_failures() {
        let mut checks = fixture_checks();
        checks[1].ok = false;
        let report = build_report(checks, host(true));
        assert!(!report.ok);

        let frame = live_frame(&report, true, 1500);
        assert!(
            frame.contains("\x1b[?25l"),
            "must hide the cursor while drawing"
        );
        assert!(frame.contains("\x1b[2J"), "must clear the screen");
        assert!(frame.contains("\x1b[H"), "must home the cursor");
        assert!(
            frame.contains("\x1b[?25h"),
            "must restore the cursor after every frame"
        );
        assert!(frame.contains("Ctrl+C to exit"));
        assert!(frame.contains("refresh every 1500 ms"));
        assert!(frame.contains("OVERALL: FAIL — required 3/4 passed"));
        assert!(frame.contains("failed: blocked-bundle"));
        assert!(frame.contains("\x1b[1;31m"), "failure marker should be red");
        assert!(
            frame.contains("\x1b[1;32m"),
            "passing marker should be green"
        );

        let plain = render_frame(&report, false, true, 1500);
        assert!(plain.contains("Ctrl+C to exit"));
        assert!(plain.contains("OVERALL: FAIL"));
        assert!(
            !plain.contains("\x1b["),
            "--no-color must drop color SGR sequences from the rendered frame"
        );
        let once_plain = render_frame(&report, false, false, 1500);
        assert!(!once_plain.contains("Ctrl+C to exit"));
    }

    #[test]
    fn json_report_has_documented_schema() {
        let report = build_report(fixture_checks(), host(false));
        let value = serde_json::to_value(&report).expect("report JSON");
        let object = value.as_object().expect("top-level object");
        for key in [
            "schema",
            "version",
            "timestamp",
            "ok",
            "checks",
            "host",
            "summary",
        ] {
            assert!(object.contains_key(key), "missing top-level key {key}");
        }
        let checks = value["checks"].as_array().expect("checks array");
        assert_eq!(checks.len(), 5);
        for check in checks {
            for key in ["id", "title", "required", "ok", "detail", "ms"] {
                assert!(check.get(key).is_some(), "missing checks[].{key}");
            }
        }
        for key in ["os", "arch", "confinement_available"] {
            assert!(value["host"].get(key).is_some(), "missing host.{key}");
        }
        for key in [
            "verdict",
            "total",
            "passed",
            "failed",
            "required_total",
            "required_passed",
            "required_failed",
            "informational_total",
            "informational_passed",
            "informational_failed",
        ] {
            assert!(value["summary"].get(key).is_some(), "missing summary.{key}");
        }
        assert_eq!(value["schema"], HUD_SCHEMA);
        assert_eq!(value["ok"], true);
        assert_eq!(value["summary"]["verdict"], "PASS");
        assert_eq!(value["summary"]["required_total"], 4);
        assert_eq!(value["summary"]["informational_total"], 1);
        assert_eq!(value["summary"]["failed"], 1);
    }

    #[test]
    fn cli_parses_aegis_hud_flags_and_rejects_tiny_intervals() {
        let cli = crate::Cli::try_parse_from([
            "qat",
            "aegis-hud",
            "--once",
            "--json",
            "--interval-ms",
            "750",
            "--no-color",
        ])
        .expect("parse aegis-hud flags");
        match cli.command {
            Some(crate::Commands::AegisHud(args)) => {
                assert!(args.once);
                assert!(args.json);
                assert_eq!(args.interval_ms, 750);
                assert!(args.no_color);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let default = crate::Cli::try_parse_from(["qat", "aegis-hud"]).expect("parse defaults");
        match default.command {
            Some(crate::Commands::AegisHud(args)) => {
                assert!(!args.once);
                assert!(!args.json);
                assert_eq!(args.interval_ms, DEFAULT_INTERVAL_MS);
                assert!(!args.no_color);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        assert!(
            crate::Cli::try_parse_from(["qat", "aegis-hud", "--interval-ms", "10"]).is_err(),
            "intervals below the minimum must be rejected"
        );
    }
}
