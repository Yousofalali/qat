//! `qat-quorum` — build and verify k-of-n quorum certificates.
//!
//! ```text
//! qat-quorum --gen-demo --out quorum-cert.json
//! qat-quorum --verify quorum-cert.json [--policy policy.json] [--now UNIX_SECONDS]
//! ```
//!
//! `--gen-demo` writes the certificate JSON to `--out` and prints the same
//! JSON on stdout; the human summary and the verification result go to
//! stderr, so stdout stays machine-readable. `--verify` prints the
//! [`VerificationReport`] JSON on stdout and exits `0` only when the
//! certificate is valid at `--now` (default: current Unix time).
//!
//! `--verify` without `--policy` trusts the policy embedded in the
//! certificate. That is convenient for demos but **not** a trust anchor: pin
//! the expected policy file with `--policy` when verifying a certificate you
//! did not issue yourself.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::Parser;
use qat_quorum::{demo_certificate, verify_quorum, QuorumCertificate, QuorumPolicy};

/// k-of-n Byzantine threshold authorization certificates for high-risk actions.
#[derive(Debug, Parser)]
#[command(
    name = "qat-quorum",
    version,
    about = "Build (demo) and verify k-of-n Ed25519 quorum certificates"
)]
struct Cli {
    /// Generate the built-in 2-of-3 demo certificate (default when --verify is absent).
    #[arg(long, conflicts_with = "verify")]
    gen_demo: bool,

    /// Write the generated demo certificate JSON to FILE.
    #[arg(long, value_name = "FILE", conflicts_with = "verify")]
    out: Option<PathBuf>,

    /// Verify an existing certificate JSON file and print the report JSON.
    #[arg(long, value_name = "FILE")]
    verify: Option<PathBuf>,

    /// Trusted policy JSON to pin for --verify (default: the certificate's embedded policy).
    #[arg(long, value_name = "FILE", requires = "verify")]
    policy: Option<PathBuf>,

    /// Unix timestamp in seconds used as "now" (default: current time).
    #[arg(long, value_name = "UNIX_SECONDS")]
    now: Option<i64>,
}

fn unix_now() -> Result<i64> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    i64::try_from(seconds).context("system clock does not fit in i64")
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path, what: &str) -> Result<T> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading {what} {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parsing {what} {}", path.display()))
}

fn write_text(path: &Path, text: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating directory {}", parent.display()))?;
        }
    }
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))
}

fn run_demo(cli: &Cli) -> Result<i32> {
    let now = match cli.now {
        Some(now) => now,
        None => unix_now()?,
    };
    let outcome = demo_certificate(now);
    let cert_json = serde_json::to_string_pretty(&outcome.certificate)?;

    if let Some(out) = &cli.out {
        let mut text = cert_json.clone();
        text.push('\n');
        write_text(out, &text)?;
    }

    // stdout: the certificate only, so `... | jq` and redirection work.
    println!("{cert_json}");

    eprintln!(
        "qat-quorum: demo: {}-of-{} policy; {} attestations from {}; decision_hash={}; nonce={}",
        outcome.certificate.policy.k,
        outcome.certificate.policy.n,
        outcome.certificate.attestations.len(),
        outcome.signers.join(", "),
        outcome.certificate.decision_hash,
        outcome.certificate.nonce,
    );
    eprintln!(
        "qat-quorum: verify (now={now}): valid={} allow={} deny={} invalid={} violations={}",
        outcome.report.valid,
        outcome.report.allow_count,
        outcome.report.deny_count,
        outcome.report.invalid_count,
        serde_json::to_string(&outcome.report.violation_codes())?,
    );
    eprintln!(
        "qat-quorum: verification report: {}",
        serde_json::to_string(&outcome.report)?
    );
    if let Some(out) = &cli.out {
        eprintln!("qat-quorum: wrote {}", out.display());
    }
    eprintln!(
        "qat-quorum: note: the demo keys are public stand-ins, NOT independent verifiers; do not use them for real authorization"
    );

    if outcome.report.valid {
        Ok(0)
    } else {
        eprintln!(
            "qat-quorum: internal error: demo certificate did not self-verify: {}",
            outcome.report.violation_codes().join(", ")
        );
        Ok(1)
    }
}

fn run_verify(cli: &Cli, path: &Path) -> Result<i32> {
    let cert: QuorumCertificate = read_json(path, "certificate")?;
    let (policy, pinned) = match &cli.policy {
        Some(policy_path) => (read_json::<QuorumPolicy>(policy_path, "policy")?, true),
        None => (cert.policy.clone(), false),
    };
    let now = match cli.now {
        Some(now) => now,
        None => unix_now()?,
    };
    let report = verify_quorum(&cert, &policy, now);
    println!("{}", serde_json::to_string_pretty(&report)?);

    if pinned {
        eprintln!(
            "qat-quorum: verifying {} against pinned policy at now={now}",
            path.display()
        );
    } else {
        eprintln!(
            "qat-quorum: verifying {} against the policy EMBEDDED IN THE CERTIFICATE at now={now}; pass --policy FILE to pin trusted keys",
            path.display()
        );
    }
    if report.valid {
        eprintln!(
            "qat-quorum: VALID {}-of-{}: allow={} deny={} invalid={}",
            report.k, report.n, report.allow_count, report.deny_count, report.invalid_count
        );
        Ok(0)
    } else {
        eprintln!(
            "qat-quorum: REJECTED: {}",
            report.violation_codes().join(", ")
        );
        Ok(1)
    }
}

fn run() -> Result<i32> {
    let cli = Cli::parse();
    if let Some(path) = &cli.verify {
        return run_verify(&cli, path);
    }
    run_demo(&cli)
}

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("qat-quorum: error: {error:#}");
            std::process::exit(2);
        }
    }
}
