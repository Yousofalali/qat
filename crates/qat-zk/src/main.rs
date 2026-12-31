//! `qat-zk` command line.
//!
//! ```text
//! qat-zk prove  --proof <sijill.json> --policy <policy.json> --out <receipt.json>
//!               [--reveal none|all|0,2] [--salt-seed <hex-file>] [--sign-key <hex-file>]
//! qat-zk verify --receipt <receipt.json> --policy <policy.json>
//!               [--proof <sijill.json>] [--issuer-public-key <64-hex>]
//! ```
//!
//! `prove` writes a `qat-zk-receipt/1` JSON document. `verify` prints a
//! `qat-zk-verify-report/1` JSON document to stdout and exits 0 only for a
//! verified receipt. This tool is a commitment-based selective-disclosure
//! system, NOT a zero-knowledge proof system.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use qat_zk::{
    invalid_report, now_us, parse_policy, parse_seed_hex, prove_from_proof, verify_receipt,
    ProveOptions, Reveal, RECEIPT_FORMAT,
};
use serde_json::Value;

#[derive(Parser)]
#[command(
    name = "qat-zk",
    version,
    about = "Commitment-based selective-disclosure compliance receipts for QAT Sijill proofs. NOT a zero-knowledge proof system."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Issue a selective-disclosure compliance receipt for a qat-sijill/1 proof.
    Prove {
        /// Path to the qat-sijill/1 proof bundle.
        #[arg(long)]
        proof: PathBuf,
        /// Path to the qat-compliance-policy/1 policy JSON.
        #[arg(long)]
        policy: PathBuf,
        /// Where to write the qat-zk-receipt/1 JSON.
        #[arg(long)]
        out: PathBuf,
        /// Which records to reveal: `none`, `all`, or comma-separated indices.
        #[arg(long, default_value = "none")]
        reveal: String,
        /// Optional file with a 32-byte hex salt seed (enables re-opening more
        /// records later with the same commitment root). Random if omitted.
        #[arg(long)]
        salt_seed: Option<PathBuf>,
        /// Optional file with a 32-byte Ed25519 seed (64 hex chars) used to
        /// sign the receipt.
        #[arg(long)]
        sign_key: Option<PathBuf>,
    },
    /// Verify a receipt offline. Prints a qat-zk-verify-report/1 JSON report.
    Verify {
        /// Path to the qat-zk-receipt/1 JSON.
        #[arg(long)]
        receipt: PathBuf,
        /// Path to the qat-compliance-policy/1 policy JSON.
        #[arg(long)]
        policy: PathBuf,
        /// Optionally supply the original qat-sijill/1 proof: all counts are
        /// then recomputed from it (no privacy from this verifier).
        #[arg(long)]
        proof: Option<PathBuf>,
        /// Pin the issuer's Ed25519 public key (64 hex chars). Required for a
        /// pass: an unsigned or unpinned receipt is rejected.
        #[arg(long)]
        issuer_public_key: Option<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("qat-zk: {error}");
            ExitCode::from(2)
        }
    }
}

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("cannot read `{}`: {error}", path.display()))
}

fn read_json(path: &Path) -> Result<Value, String> {
    let text = read_text(path)?;
    serde_json::from_str(&text)
        .map_err(|error| format!("`{}` is not valid JSON: {error}", path.display()))
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Command::Prove {
            proof,
            policy,
            out,
            reveal,
            salt_seed,
            sign_key,
        } => {
            let proof_value = read_json(&proof)?;
            let policy_text = read_text(&policy)?;
            let policy = parse_policy(&policy_text)
                .map_err(|error| format!("invalid policy `{}`: {error}", policy.display()))?;
            let reveal = Reveal::parse(&reveal).map_err(|error| error.to_string())?;
            let salt_seed = match salt_seed {
                Some(path) => Some(
                    parse_seed_hex(&read_text(&path)?)
                        .map_err(|error| format!("invalid salt seed file: {error}"))?,
                ),
                None => None,
            };
            let signing_seed = match sign_key {
                Some(path) => Some(
                    parse_seed_hex(&read_text(&path)?)
                        .map_err(|error| format!("invalid signing key file: {error}"))?,
                ),
                None => None,
            };

            if reveal == Reveal::None && salt_seed.is_none() {
                eprintln!(
                    "qat-zk: note: no --salt-seed supplied; hidden record salts come from a random per-run seed that is not stored, so hidden records cannot be re-opened from this receipt later"
                );
            }

            let receipt = prove_from_proof(
                &proof_value,
                &policy,
                &ProveOptions {
                    reveal,
                    salt_seed,
                    signing_seed,
                    created_at_us: now_us(),
                },
            )
            .map_err(|error| error.to_string())?;

            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|error| {
                        format!("cannot create `{}`: {error}", parent.display())
                    })?;
                }
            }
            let json = serde_json::to_string_pretty(&receipt)
                .map_err(|error| format!("cannot serialize receipt: {error}"))?;
            fs::write(&out, format!("{json}\n"))
                .map_err(|error| format!("cannot write `{}`: {error}", out.display()))?;

            println!("qat-zk receipt written to {}", out.display());
            println!("  kind: selective-disclosure-commitment (NOT zero-knowledge)");
            println!("  format: {RECEIPT_FORMAT}; policy: {}", receipt.policy_id);
            println!("  claims: total={} observed={} inferred={} in_scope={} out_of_scope={} compliant={}",
                receipt.claims.total_records,
                receipt.claims.observed_records,
                receipt.claims.inferred_records,
                receipt.claims.in_scope_records,
                receipt.claims.out_of_scope_records,
                receipt.claims.compliant,
            );
            println!(
                "  commitments: {}; disclosed records: {}",
                receipt.commitments.len(),
                receipt.disclosures.len()
            );
            println!(
                "  source: qat-sijill/1 bundle_hash={} record_count={}",
                receipt.source.bundle_hash, receipt.source.record_count
            );
            match &receipt.attestation {
                Some(attestation) => println!(
                    "  attestation: ed25519 public_key={}",
                    attestation.public_key
                ),
                None => println!("  attestation: none (unsigned receipt)"),
            }
            if receipt.disclosures.len() == receipt.commitments.len() {
                println!("  note: every record is disclosed; the receipt is fully transparent and reveals all record payloads");
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Verify {
            receipt,
            policy,
            proof,
            issuer_public_key,
        } => {
            let receipt_text = read_text(&receipt)?;
            let policy_text = match read_text(&policy) {
                Ok(text) => text,
                Err(error) => {
                    let report = invalid_report(error, None);
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                    return Ok(ExitCode::from(1));
                }
            };
            let parsed_policy = parse_policy(&policy_text);
            if let Err(error) = &parsed_policy {
                let report = invalid_report(format!("invalid policy: {error}"), None);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
                return Ok(ExitCode::from(1));
            }
            let policy = parsed_policy.expect("checked above");
            if let Some(pinned) = &issuer_public_key {
                if pinned.len() != 64 || !pinned.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    let report = invalid_report(
                        "--issuer-public-key must be 64 hex characters",
                        Some(policy.hash()),
                    );
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                    return Ok(ExitCode::from(1));
                }
            }
            let parsed_receipt = serde_json::from_str::<qat_zk::Receipt>(&receipt_text);
            let receipt = match parsed_receipt {
                Ok(receipt) => receipt,
                Err(error) => {
                    let report = invalid_report(
                        format!("invalid qat-zk-receipt/1 document: {error}"),
                        Some(policy.hash()),
                    );
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                    return Ok(ExitCode::from(1));
                }
            };
            let source_proof = match proof {
                Some(path) => match read_json(&path) {
                    Ok(value) => Some(value),
                    Err(error) => {
                        let report = invalid_report(
                            format!("invalid source proof: {error}"),
                            Some(policy.hash()),
                        );
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).unwrap_or_default()
                        );
                        return Ok(ExitCode::from(1));
                    }
                },
                None => None,
            };
            let report = verify_receipt(
                &receipt,
                &policy,
                source_proof.as_ref(),
                issuer_public_key.as_deref(),
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
            Ok(if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
    }
}
