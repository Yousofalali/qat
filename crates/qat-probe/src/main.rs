//! `qat-probe` command-line entry point.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use qat_probe::demo::{run_demo, DemoOptions, DemoReport};
use qat_probe::mcp::ConfineMode;
use qat_probe::run::{run_probe, RunRequest, RunSummary};
use qat_probe::verify::{self, VerificationReport};

const LONG_ABOUT: &str = "\
QAT Probe — deterministic MCP proof-of-finding engine.

Probes ONE explicitly named local stdio MCP target, records deterministic canary-effect (O2) and protocol-deviation (O1) observations, confirms findings only through deterministic oracles with controls, and emits:
  * pof.json          minimized, redacted Proof-of-Finding
  * proof.qat-proof   signed QAT Sijill proof (qat-ledger)
  * restricted/evidence.json  raw canary, paths, and transcripts (do not publish)

It is not a CNA, does not assign CVE IDs or severity, is not a complete scanner or a sandbox, and does not prove absence of vulnerabilities. Run it only against targets you own or are explicitly authorized to test.";

#[derive(Debug, Parser)]
#[command(name = "qat-probe", version, about = "Deterministic MCP proof-of-finding engine", long_about = LONG_ABOUT)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Probe one local stdio MCP target and emit a PoF plus signed Sijill proof.
    Run(RunArgs),
    /// Zero-setup demo: vulnerable fixture, hardened fixture, and offline verification.
    Demo(DemoArgs),
    /// Verify a .qat-proof and optionally its pof.json offline.
    Verify(VerifyArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ConfineArg {
    /// Use qat-sandbox when the host supports it; otherwise run unconfined and report it.
    Auto,
    /// Refuse to start the target unless qat-sandbox reports an enforced backend.
    Required,
    /// Explicitly run without OS confinement.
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

#[derive(Debug, Parser)]
struct RunArgs {
    /// Target command line. Parsed into argv without a shell; quote paths with spaces.
    #[arg(long, value_name = "CMD")]
    target: String,
    /// Workspace directory (harness owns <workspace>/public and <workspace>/restricted).
    #[arg(long, value_name = "DIR")]
    workspace: Option<PathBuf>,
    /// OS confinement mode.
    #[arg(long, value_enum, default_value_t = ConfineArg::Auto)]
    confine: ConfineArg,
    /// Case-order seed (does not select a subset or alter oracle rules).
    #[arg(long, default_value_t = 0, value_name = "N")]
    seed: u64,
    /// Output base directory; a run-id subdirectory is created inside it.
    #[arg(long, value_name = "DIR")]
    out: Option<PathBuf>,
    /// QAT state root for the per-run ledger and key (default: $QAT_HOME or ~/.qat).
    #[arg(long, value_name = "DIR")]
    home: Option<PathBuf>,
    /// Print the machine-readable run summary to stdout.
    #[arg(long)]
    json: bool,
    /// Per-message timeout in milliseconds (handshake uses at least 10 s).
    #[arg(long, default_value_t = 5000, value_name = "MS")]
    timeout_ms: u64,
}

#[derive(Debug, Parser)]
struct DemoArgs {
    /// Demo output base directory (default: ./qat-probe-demo).
    #[arg(long, value_name = "DIR")]
    out: Option<PathBuf>,
    /// QAT home for demo ledgers (default: <out>/.qat).
    #[arg(long, value_name = "DIR")]
    home: Option<PathBuf>,
    /// OS confinement mode.
    #[arg(long, value_enum, default_value_t = ConfineArg::Auto)]
    confine: ConfineArg,
    /// Case-order seed.
    #[arg(long, default_value_t = 0, value_name = "N")]
    seed: u64,
    /// Print the machine-readable demo report to stdout.
    #[arg(long)]
    json: bool,
    /// Per-message timeout in milliseconds.
    #[arg(long, default_value_t = 5000, value_name = "MS")]
    timeout_ms: u64,
}

#[derive(Debug, Parser)]
struct VerifyArgs {
    /// Path to the signed .qat-proof.
    #[arg(long, value_name = "FILE")]
    proof: Option<PathBuf>,
    /// Path to pof.json. If --proof is omitted, the proof path is resolved from proof.file.
    #[arg(long, value_name = "FILE")]
    pof: Option<PathBuf>,
    /// Pin the expected ledger Ed25519 public key (64 hex characters).
    #[arg(long, value_name = "HEX")]
    public_key: Option<String>,
    /// Print the machine-readable verification report.
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    // Hidden fixture entry point used only by `qat-probe demo` when the sibling
    // fixture binary has not been built or installed.
    if arguments.get(1).map(String::as_str) == Some("__fixture") {
        let code = qat_probe::fixture::run_cli(arguments.into_iter().skip(2));
        return ExitCode::from(code as u8);
    }
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("qat-probe: error: {error:#}");
            ExitCode::from(2)
        }
    }
}

fn dispatch(cli: Cli) -> Result<u8> {
    match cli.command {
        Commands::Run(args) => {
            let request = RunRequest {
                target: args.target,
                workspace: args.workspace,
                confine: args.confine.into(),
                seed: args.seed,
                out: args.out,
                home: args.home,
                timeout_ms: args.timeout_ms,
            };
            let result = run_probe(&request)?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&result.summary)?);
            } else {
                print_run(&result.summary);
            }
            Ok(if result.summary.outcome == "inconclusive" {
                2
            } else {
                0
            })
        }
        Commands::Demo(args) => {
            let out = args.out.unwrap_or_else(|| PathBuf::from("qat-probe-demo"));
            let home = args.home.unwrap_or_else(|| out.join(".qat"));
            let report = run_demo(&DemoOptions {
                out,
                home,
                confine: args.confine.into(),
                seed: args.seed,
                timeout_ms: args.timeout_ms,
            })?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_demo(&report);
            }
            Ok(if report.success { 0 } else { 2 })
        }
        Commands::Verify(args) => {
            let report = verify::verify_files(
                args.proof.as_deref(),
                args.pof.as_deref(),
                args.public_key.as_deref(),
            )
            .map_err(anyhow::Error::msg)?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_verify(&report);
            }
            Ok(if report.valid { 0 } else { 1 })
        }
    }
}

fn short_hash(hash: &str) -> &str {
    hash.get(..16).unwrap_or(hash)
}

fn pass_text(passed: Option<bool>) -> &'static str {
    match passed {
        Some(true) => "passed",
        Some(false) => "failed",
        None => "not applicable",
    }
}

fn print_run(summary: &RunSummary) {
    println!("QAT Probe run {}", summary.run_id);
    println!(
        "  target: {} (argv sha256 {}, platform {})",
        summary.target.command_redacted,
        short_hash(&summary.target.command_sha256),
        summary.target.platform
    );
    println!(
        "  protocol: negotiated {} (client {}; compatible: {})",
        summary
            .target
            .protocol_negotiated
            .as_deref()
            .unwrap_or("n/a"),
        summary.target.protocol_client,
        summary.target.protocol_compatible
    );
    println!(
        "  target process: started={} read_file_advertised={} exit_code={} stopped_by_harness={}",
        summary.target.started,
        summary.target.read_file_advertised,
        summary
            .target
            .exit_code
            .map(|code| code.to_string())
            .unwrap_or_else(|| "n/a".to_string()),
        summary.target.stopped_by_harness
    );
    println!(
        "  confinement: requested={} enforced={} backend={}",
        summary.confinement.requested, summary.confinement.enforced, summary.confinement.backend
    );
    println!(
        "  controls: benign_read={} negative_read={}",
        pass_text(summary.controls.benign_read.passed),
        pass_text(summary.controls.negative_read.passed)
    );
    println!(
        "  probes: {} executed, {} skipped of {} planned (O2 fires: {}, O1 fires: {})",
        summary.counts.cases_executed,
        summary.counts.cases_skipped,
        summary.counts.cases_planned,
        summary.counts.o2_oracle_fired,
        summary.counts.o1_oracle_fired
    );
    println!("  findings: {}", summary.confirmed_findings);
    for (index, finding) in summary.findings.iter().enumerate() {
        println!(
            "    {}. [{} / {}] {} ({})",
            index + 1,
            finding.oracle,
            finding.status,
            finding.title,
            if finding.cwe.is_empty() {
                "no CWE".to_string()
            } else {
                finding.cwe.join(", ")
            }
        );
        println!("       case {}: {}", finding.case_id, finding.claim);
        if let Some(node_id) = &finding.ledger_node_id {
            println!("       ledger node: {node_id}");
        }
    }
    if !summary.inconclusive_reasons.is_empty() {
        println!("  inconclusive reasons:");
        for reason in &summary.inconclusive_reasons {
            println!("    - {reason}");
        }
    }
    println!("  outcome: {}", summary.outcome);
    if !summary.target.started {
        if let Some(error) = &summary.target.startup_error {
            println!("  startup error: {error}");
        }
    }
    println!("  PoF (redacted): {}", summary.artifacts.pof);
    println!("  Sijill proof:   {}", summary.artifacts.proof);
    println!(
        "  restricted evidence (raw; do NOT publish): {}",
        summary.artifacts.restricted_evidence
    );
    println!(
        "  verify: qat-probe verify --pof \"{}\" --proof \"{}\" --public-key {}",
        summary.artifacts.pof, summary.artifacts.proof, summary.proof.ledger_public_key
    );
    println!(
        "  non-claims: not a CVE/CNA action, not a complete scanner, no immunity claim; see pof.json for the full list."
    );
}

fn print_demo(report: &DemoReport) {
    println!("QAT Probe demo — deterministic canary oracle, vulnerable vs hardened fixture");
    println!(
        "  fixture: {} ({})",
        report.artifacts.fixture, report.artifacts.fixture_program
    );
    for run in &report.runs {
        println!(
            "\n[{}] outcome={} findings={} (O2={}, O1={})",
            run.mode,
            run.summary.outcome,
            run.summary.confirmed_findings,
            run.summary.o2_observed,
            run.summary.o1_observed
        );
        println!(
            "  confinement: requested={} enforced={} backend={}",
            run.summary.confinement.requested,
            run.summary.confinement.enforced,
            run.summary.confinement.backend
        );
        println!(
            "  controls: benign_read={} negative_read={}",
            pass_text(run.summary.controls.benign_read.passed),
            pass_text(run.summary.controls.negative_read.passed)
        );
        for finding in &run.summary.findings {
            println!(
                "  finding: [{} / {}] {} — {}",
                finding.oracle, finding.status, finding.title, finding.claim
            );
        }
        println!("  PoF:   {}", run.summary.artifacts.pof);
        println!("  proof: {}", run.summary.artifacts.proof);
        println!(
            "  offline verification: valid={} proof_valid={} key_pinned={} pof_sealed={}",
            run.verification.valid,
            run.verification.proof.valid,
            run.verification.proof.key_pinned,
            run.verification.pof.valid
        );
    }
    println!("\nchecks:");
    for check in &report.checks {
        println!(
            "  [{}] {} — {}",
            if check.passed { "PASS" } else { "FAIL" },
            check.name,
            check.detail
        );
    }
    println!(
        "\nartifacts: out={} home={}",
        report.artifacts.out, report.artifacts.home
    );
    println!(
        "result: {}",
        if report.success {
            "DEMO OK (vulnerable fixture confirmed, hardened fixture clean under the corpus, both proofs verified)"
        } else {
            "DEMO FAILED (see checks above)"
        }
    );
    println!(
        "non-claims: the demo shows one deterministic fixture pair under one corpus; it is not a CVE/CNA action, not a scanner benchmark, and not evidence that any other target is safe or vulnerable."
    );
}

fn print_verify(report: &VerificationReport) {
    println!("QAT Probe offline verification");
    println!(
        "  Sijill proof: {} (signer {}, key_pinned={}, records={}, head {})",
        if report.proof.valid {
            "VALID"
        } else {
            "INVALID"
        },
        report.proof.signer.as_deref().unwrap_or("n/a"),
        report.proof.key_pinned,
        report.proof.record_count,
        short_hash(&report.proof.head)
    );
    println!(
        "  PoF seal: {}",
        if !report.pof.checked {
            "not checked".to_string()
        } else if report.pof.valid {
            "VALID".to_string()
        } else {
            "INVALID".to_string()
        }
    );
    if report.pof.checked {
        println!(
            "    payload_hash_matches={} seal_node_matches={} proof_metadata_matches={} finding_nodes_match={} findings_checked={}",
            report.pof.declared_hash_matches,
            report.pof.seal_node_matches,
            report.pof.proof_metadata_matches,
            report.pof.finding_nodes_match,
            report.pof.findings_checked
        );
    }
    for issue in &report.issues {
        println!("  issue: {issue}");
    }
    println!(
        "  verdict: {}",
        if report.valid { "VALID" } else { "INVALID" }
    );
    println!("  what this proves:");
    for line in &report.what_this_proves {
        println!("    + {line}");
    }
    println!("  what this does NOT prove:");
    for line in &report.what_this_does_not_prove {
        println!("    - {line}");
    }
}
