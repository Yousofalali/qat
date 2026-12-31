//! `qat exec` — run one Wasm module through `qat-exec` and record the report.
//!
//! The standalone `qat-exec` binary still prints a JSON report and does not
//! open a ledger. The product CLI path records that report as a signed ledger
//! node so a run presented as evidence is hash-chained.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{anyhow, Context, Result};
use clap::Args;
use qat_core_lib::ledger::{EvidenceClass, NodeDraft, NodeKind};
use qat_core_lib::QatRuntime;
use qat_exec::{execute, ExecLimits, ExecReport, RunOutcome};
use serde_json::json;
use sha2::{Digest, Sha256};

/// Arguments for `qat exec`.
#[derive(Debug, Args)]
pub struct ExecArgs {
    /// Module file (.wasm, or .wat text) to execute.
    #[arg(long, value_name = "FILE")]
    pub wasm: PathBuf,
    /// Decision certificate JSON. Omit to run with no certificate.
    #[arg(long, value_name = "FILE")]
    pub cert: Option<PathBuf>,
    /// Pinned Ed25519 issuer public key as 64 hex characters, or a file containing it.
    #[arg(long, value_name = "HEX_OR_FILE")]
    pub issuer_key: Option<String>,
    /// QAT home whose ledger receives the signed exec record.
    #[arg(long, value_name = "DIR")]
    pub home: Option<PathBuf>,
    /// Wasmtime fuel budget.
    #[arg(long, default_value_t = 50_000_000)]
    pub fuel: u64,
    /// Wall-clock timeout in milliseconds.
    #[arg(long, default_value_t = 5_000)]
    pub timeout_ms: u64,
}

/// Run the module, print the report, and append a signed ledger node.
pub fn run_exec(args: &ExecArgs) -> Result<()> {
    let wasm = std::fs::read(&args.wasm)
        .with_context(|| format!("reading module {}", args.wasm.display()))?;
    let cert = match &args.cert {
        Some(path) => Some(
            std::fs::read(path)
                .with_context(|| format!("reading certificate {}", path.display()))?,
        ),
        None => None,
    };
    let issuer = match &args.issuer_key {
        Some(value) => Some(load_issuer_key(value)?),
        None => None,
    };
    let limits = ExecLimits {
        fuel: args.fuel,
        wall_timeout_ms: args.timeout_ms,
        ..ExecLimits::default()
    };
    let report = execute(&wasm, cert.as_deref(), issuer.as_deref(), &limits)
        .map_err(|error| anyhow!(error.to_string()))?;
    let home = args.home.clone().unwrap_or_else(qat_core_lib::data_dir);
    let node_id = record_exec_report(&home, &args.wasm, &report)?;
    let guest_exit = guest_exit_code(&report.outcome);
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": guest_exit == 0,
            "ledger_node": node_id,
            "report": report,
        }))?
    );
    if guest_exit != 0 {
        // The ledger record is already written. Propagate the guest status so
        // shells and CI do not treat a nonzero WASI exit as success.
        std::process::exit(guest_exit);
    }
    Ok(())
}

fn guest_exit_code(outcome: &RunOutcome) -> i32 {
    match outcome {
        RunOutcome::Return { .. } => 0,
        RunOutcome::Exit { code } => (*code).clamp(0, 255),
    }
}

fn record_exec_report(
    home: &std::path::Path,
    wasm: &std::path::Path,
    report: &ExecReport,
) -> Result<String> {
    let runtime = QatRuntime::open(home).map_err(|error| anyhow!(error.to_string()))?;
    let report_json = serde_json::to_vec(report)?;
    let report_sha256 = hex::encode(Sha256::digest(&report_json));
    let mut attributes = BTreeMap::new();
    attributes.insert("record_type".to_string(), json!("qat_exec_run"));
    attributes.insert("module_sha256".to_string(), json!(report.module_sha256));
    attributes.insert("report_sha256".to_string(), json!(report_sha256));
    attributes.insert("certificate".to_string(), json!(report.certificate));
    attributes.insert("wasm_path".to_string(), json!(wasm.display().to_string()));
    attributes.insert(
        "outcome".to_string(),
        serde_json::to_value(&report.outcome)?,
    );
    let node = runtime
        .append_node(NodeDraft {
            kind: NodeKind::SkillArtifact,
            label: format!(
                "qat-exec {}",
                &report.module_sha256[..12.min(report.module_sha256.len())]
            ),
            attributes,
            evidence: EvidenceClass::Observed,
            parents: Vec::new(),
            created_at_us: None,
        })
        .map_err(|error| anyhow!(error.to_string()))?;
    Ok(node.id)
}

fn load_issuer_key(value: &str) -> Result<String> {
    let trimmed = value.trim();
    if qat_exec::parse_verifying_key_hex(trimmed).is_ok() {
        return Ok(trimmed.to_string());
    }
    let path = std::path::Path::new(trimmed);
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading issuer key file {}", path.display()))?;
    qat_exec::parse_verifying_key_hex(text.trim()).map_err(|error| anyhow!(error.to_string()))?;
    Ok(text.trim().to_string())
}
