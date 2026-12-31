//! `qat-flow` — taint lattice, egress decisions and causal blame over a proof.
//!
//! ```text
//! qat-flow blame --proof FILE [--json]   full decisions + upstream blame
//! qat-flow check --proof FILE [--json]   concise gate, exit 1 on a violation
//! ```
//!
//! This tool never verifies signatures or hashes. It reports that limitation
//! in every text and JSON report (`structural_only: true`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use serde::Serialize;

use qat_flow::{
    analyze, AnalysisReport, FlowError, Proof, ALLOWED_EGRESS_RULE, CONFUSED_DEPUTY_RULE,
};

#[derive(Parser)]
#[command(
    name = "qat-flow",
    version,
    about = "Dynamic taint lattice and causal blame replay over .qat-proof DAGs",
    long_about = "Replay ordered proof node records through a confidentiality x integrity taint lattice, block SECRET data at UNTRUSTED_EXTERNAL egress sinks (the confused-deputy rule), and attribute upstream causal blame by normalised path counts.\n\nStructural replay only: signatures and hashes are NOT verified. Run `qat proof verify` (or qat-verify-wasm) first when authenticity matters."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print taint decisions and upstream causal blame for flagged egress sinks
    Blame(ProofArgs),
    /// Check for SECRET data at an UNTRUSTED_EXTERNAL egress sink; exit 1 on violation
    Check(ProofArgs),
}

#[derive(Args)]
struct ProofArgs {
    /// Path to the .qat-proof JSON document
    #[arg(long, value_name = "FILE")]
    proof: PathBuf,
    /// Emit the full machine-readable qat-flow-report/1 JSON document
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct CliReport<'a> {
    proof_file: String,
    #[serde(flatten)]
    analysis: &'a AnalysisReport,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let (args, is_check) = match &cli.command {
        Command::Blame(args) => (args, false),
        Command::Check(args) => (args, true),
    };

    let report = match Proof::from_file(&args.proof).and_then(|proof| analyze(&proof)) {
        Ok(report) => report,
        Err(error) => return report_error(&args.proof, args.json, &error),
    };

    if args.json {
        let payload = CliReport {
            proof_file: args.proof.display().to_string(),
            analysis: &report,
        };
        match serde_json::to_string_pretty(&payload) {
            Ok(text) => println!("{text}"),
            Err(error) => {
                eprintln!("qat-flow: cannot serialise report: {error}");
                return ExitCode::from(2);
            }
        }
    } else if is_check {
        print_check_text(&args.proof, &report);
    } else {
        print_blame_text(&args.proof, &report);
    }

    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn report_error(path: &Path, json: bool, error: &FlowError) -> ExitCode {
    if json {
        let payload = serde_json::json!({
            "schema": "qat-flow-error/1",
            "ok": false,
            "proof_file": path.display().to_string(),
            "error": error.to_string(),
        });
        if let Ok(text) = serde_json::to_string_pretty(&payload) {
            println!("{text}");
        }
    }
    eprintln!("qat-flow: {error}");
    ExitCode::from(2)
}

fn print_blame_text(path: &Path, report: &AnalysisReport) {
    println!("qat-flow - taint lattice & causal blame replay");
    println!("proof  : {}", path.display());
    println!(
        "format : {} | records {} ({} nodes, {} edges)",
        report.proof.format, report.proof.records, report.proof.nodes, report.proof.edges
    );
    println!(
        "notice : structural replay only; proof signatures and hashes are NOT verified by qat-flow."
    );
    println!();

    println!("Taint propagation (effective labels)");
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for node in &report.nodes {
        *counts.entry(node.effective_taint.to_string()).or_default() += 1;
    }
    for (label, count) in &counts {
        println!("  {label}: {count}");
    }
    println!();

    println!("Taint decisions (egress sinks: {})", report.decisions.len());
    if report.decisions.is_empty() {
        println!("  (none) no node is flagged as an egress sink");
    } else {
        let rows: Vec<Vec<String>> = report
            .decisions
            .iter()
            .map(|decision| {
                vec![
                    if decision.blocked { "BLOCK" } else { "ALLOW" }.to_string(),
                    decision.sink_record.to_string(),
                    short_id(&decision.sink_id),
                    decision.taint.to_string(),
                    one_line(&decision.sink_label),
                ]
            })
            .collect();
        print_table(&["VERDICT", "RECORD", "SINK ID", "TAINT", "LABEL"], &rows);
        if report.decisions.iter().any(|decision| decision.blocked) {
            println!("  block rule: {CONFUSED_DEPUTY_RULE}");
        }
        if report.decisions.iter().any(|decision| !decision.blocked) {
            println!("  allow rule: {ALLOWED_EGRESS_RULE}");
        }
    }
    println!();

    println!("Causal blame (upstream path shares)");
    if report.blame.is_empty() {
        println!("  (none) no flagged egress sink");
    } else {
        for sink in &report.blame {
            println!();
            println!(
                "Sink {} (record {}, {}) - {}",
                short_id(&sink.sink_id),
                sink.sink_record,
                if sink.blocked { "BLOCK" } else { "ALLOW" },
                one_line(&sink.sink_label)
            );
            println!(
                "  taint: {} | upstream path incidences: {}",
                sink.sink_taint, sink.total_path_incidences
            );
            if sink.entries.is_empty() {
                println!("  (none) taint originates at the sink itself; no upstream ancestors");
                continue;
            }
            let rows: Vec<Vec<String>> = sink
                .entries
                .iter()
                .enumerate()
                .map(|(rank, entry)| {
                    vec![
                        (rank + 1).to_string(),
                        format!("{:.2}%", entry.score * 100.0),
                        entry.path_count.clone(),
                        entry.record.to_string(),
                        short_id(&entry.node_id),
                        entry.own_taint.to_string(),
                        entry.effective_taint.to_string(),
                        one_line(&entry.label),
                    ]
                })
                .collect();
            print_table(
                &[
                    "RANK",
                    "SHARE",
                    "PATHS",
                    "RECORD",
                    "NODE ID",
                    "OWN TAINT",
                    "EFFECTIVE TAINT",
                    "LABEL",
                ],
                &rows,
            );
        }
    }
    println!();
    println!("Text abbreviates ids longer than 18 characters; use --json for full ids and values.");
    if report.ok {
        println!("Result: OK (0 blocked egress sinks)");
    } else {
        println!(
            "Result: VIOLATION ({} blocked egress sink(s))",
            report.violations.len()
        );
    }
}

fn print_check_text(path: &Path, report: &AnalysisReport) {
    println!("qat-flow check: {}", if report.ok { "OK" } else { "FAIL" });
    println!("proof  : {}", path.display());
    println!(
        "format : {} | records {} ({} nodes, {} edges)",
        report.proof.format, report.proof.records, report.proof.nodes, report.proof.edges
    );
    println!(
        "notice : structural replay only; proof signatures and hashes are NOT verified by qat-flow."
    );
    println!(
        "egress sinks: {} | blocked: {}",
        report.decisions.len(),
        report.violations.len()
    );
    if report.ok {
        println!("violations: 0");
        println!(
            "result: no SECRET data reaches an UNTRUSTED_EXTERNAL egress sink under the documented rules"
        );
    } else {
        println!("violations: {}", report.violations.len());
        for violation in &report.violations {
            println!(
                "  - BLOCK sink {} (record {}): \"{}\"",
                violation.sink_id,
                violation.sink_record,
                one_line(&violation.sink_label)
            );
            println!("      taint: {}", violation.taint);
            println!("      rule : {}", violation.rule);
        }
        println!(
            "run `qat-flow blame --proof \"{}\"` for the upstream blame table",
            path.display()
        );
    }
}

fn short_id(id: &str) -> String {
    const LIMIT: usize = 18;
    if id.chars().count() <= LIMIT {
        return id.to_string();
    }
    let prefix: String = id.chars().take(LIMIT - 2).collect();
    format!("{prefix}..")
}

fn one_line(text: &str) -> String {
    text.chars()
        .map(|character| match character {
            '\n' | '\r' | '\t' => ' ',
            other => other,
        })
        .collect()
}

fn print_table(headers: &[&str], rows: &[Vec<String>]) {
    let mut widths: Vec<usize> = headers
        .iter()
        .map(|header| header.chars().count())
        .collect();
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            if let Some(width) = widths.get_mut(index) {
                *width = (*width).max(cell.chars().count());
            }
        }
    }
    let header_cells: Vec<String> = headers.iter().map(|header| header.to_string()).collect();
    println!("{}", format_row(&header_cells, &widths));
    for row in rows {
        println!("{}", format_row(row, &widths));
    }
}

fn format_row(cells: &[String], widths: &[usize]) -> String {
    let mut line = String::new();
    for (index, cell) in cells.iter().enumerate() {
        if index > 0 {
            line.push_str("  ");
        }
        line.push_str(cell);
        if let Some(width) = widths.get(index) {
            let padding = width.saturating_sub(cell.chars().count());
            line.push_str(&" ".repeat(padding));
        }
    }
    line.trim_end().to_string()
}
