//! `qat-passport` command line.
//!
//! ```text
//! qat-passport keygen [--seed-out key.hex] [--public-out key.pub]
//! qat-passport issue --spec spec.json --issuer-key <hex-or-file>
//!                    [--passport-out passport.json] [--openings-out openings.json]
//! qat-passport prove-disclosure --passport passport.json [--openings openings.json]
//!                    --path <path> [--path <path> ...] --out disclosure.json [--nonce <text>]
//! qat-passport prove-range --passport passport.json --openings openings.json
//!                    --path <path> --min <u64> --max <u64> --out pred.json
//! qat-passport prove --passport passport.json [--openings openings.json]
//!                    --request request.json --out presentation.json [--nonce <text>]
//! qat-passport verify <proof.json> [--now <unix>] [--issuer-public-key <hex>]
//!                    [--expected-root <hex>] [--expected-nonce <text>]
//! ```

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{ArgAction, Parser, Subcommand};
use qat_passport::model::{IssueSpec, OpeningsFile, Passport, PresentationRequest, VerifyOptions};
use qat_passport::util::parse_hex_exact;
use qat_passport::{
    generate_issuer_seed, issue_passport, now_unix, prove_disclosure, prove_presentation,
    prove_range, public_key_from_seed, verify_json_str,
};
use serde_json::{json, Value};

#[derive(Parser)]
#[command(
    name = "qat-passport",
    version,
    about = "Signed qat-passport/2 credentials with Bulletproofs range predicates and selective disclosure"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a soft software Ed25519 issuer seed and public key (demo/prototype).
    Keygen {
        #[arg(long)]
        seed_out: Option<PathBuf>,
        #[arg(long)]
        public_out: Option<PathBuf>,
    },
    /// Issue a signed passport and a private openings file.
    Issue {
        #[arg(long)]
        spec: PathBuf,
        /// 32-byte Ed25519 seed as 64 hex chars, or a path to a file containing it.
        #[arg(long)]
        issuer_key: String,
        #[arg(long)]
        passport_out: Option<PathBuf>,
        #[arg(long)]
        openings_out: Option<PathBuf>,
        /// Directory for default passport.json/openings.json outputs.
        #[arg(long = "out-dir", alias = "out")]
        out_dir: Option<PathBuf>,
        /// Override issued_at (Unix seconds); defaults to the current time.
        #[arg(long)]
        issued_at: Option<u64>,
    },
    /// Selective disclosure (plaintext openings; NOT zero-knowledge).
    ProveDisclosure {
        #[arg(long)]
        passport: PathBuf,
        #[arg(long)]
        openings: Option<PathBuf>,
        #[arg(long = "path", required = true, action = ArgAction::Append)]
        paths: Vec<String>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        nonce: Option<String>,
    },
    /// Zero-knowledge Bulletproofs range predicate (min <= value <= max).
    ProveRange {
        #[arg(long)]
        passport: PathBuf,
        #[arg(long)]
        openings: PathBuf,
        #[arg(long)]
        path: String,
        #[arg(long)]
        min: u64,
        #[arg(long)]
        max: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Combine multiple range proofs and/or plaintext disclosures in one presentation.
    Prove {
        #[arg(long)]
        passport: PathBuf,
        #[arg(long)]
        openings: Option<PathBuf>,
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        nonce: Option<String>,
    },
    /// Verify a range, disclosure, or presentation JSON offline. Exit 0 only for "valid".
    Verify {
        /// Proof JSON path (positional).
        input: Option<PathBuf>,
        /// Proof JSON path (flag form).
        #[arg(long = "input")]
        input_flag: Option<PathBuf>,
        /// Proof JSON path (alias for --input).
        #[arg(long)]
        presentation: Option<PathBuf>,
        /// Override current Unix time for deterministic freshness checks.
        #[arg(long)]
        now: Option<u64>,
        /// Pin the expected issuer Ed25519 public key (64 hex chars).
        #[arg(long)]
        issuer_public_key: Option<String>,
        /// Pin the expected issuer_root (64 hex chars).
        #[arg(long)]
        expected_root: Option<String>,
        /// Require a specific presentation nonce.
        #[arg(long)]
        expected_nonce: Option<String>,
    },
}

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("cannot read `{}`: {error}", path.display()))
}

fn read_json(path: &Path) -> Result<Value, String> {
    let text = read_text(path)?;
    serde_json::from_str(&text)
        .map_err(|error| format!("`{}` is not valid JSON: {error}", path.display()))
}

fn write_text(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("cannot create `{}`: {error}", parent.display()))?;
        }
    }
    fs::write(path, text).map_err(|error| format!("cannot write `{}`: {error}", path.display()))
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|error| format!("cannot serialize output: {error}"))?;
    text.push('\n');
    write_text(path, &text)
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|error| format!("cannot serialize result: {error}"))?;
    println!("{text}");
    Ok(())
}

fn read_seed(argument: &str) -> Result<[u8; 32], String> {
    let direct = argument.trim().trim_start_matches("0x");
    if let Ok(seed) = parse_hex_exact::<32>(direct, "issuer key") {
        return Ok(seed);
    }
    let text = read_text(Path::new(argument))
        .map_err(|_| "issuer key must be 64 hex chars (32-byte Ed25519 seed) or a readable file containing that seed".to_string())?;
    parse_hex_exact::<32>(text.trim().trim_start_matches("0x"), "issuer key")
        .map_err(|error| error.to_string())
}

fn read_passport(path: &Path) -> Result<Passport, String> {
    let value = read_json(path)?;
    serde_json::from_value(value)
        .map_err(|error| format!("`{}` is not a valid passport: {error}", path.display()))
}

fn read_openings(path: &Path) -> Result<OpeningsFile, String> {
    let value = read_json(path)?;
    serde_json::from_value(value)
        .map_err(|error| format!("`{}` is not a valid openings file: {error}", path.display()))
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Command::Keygen {
            seed_out,
            public_out,
        } => {
            let seed = generate_issuer_seed();
            let public_key = public_key_from_seed(&seed);
            let seed_hex = hex::encode(seed);
            let public_hex = hex::encode(public_key);
            if let Some(path) = &seed_out {
                write_text(path, &format!("{seed_hex}\n"))?;
            }
            if let Some(path) = &public_out {
                write_text(path, &format!("{public_hex}\n"))?;
            }
            print_json(&json!({
                "schema": "qat-passport.keygen-result/1",
                "seed": seed_hex,
                "public_key": public_hex,
                "seed_out": seed_out.map(|path| path.display().to_string()),
                "public_out": public_out.map(|path| path.display().to_string()),
                "warning": "software demo key: protect the seed; prefer a pinned issuer public key"
            }))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Issue {
            spec,
            issuer_key,
            passport_out,
            openings_out,
            out_dir,
            issued_at,
        } => {
            let spec_value: IssueSpec =
                serde_json::from_value(read_json(&spec)?).map_err(|error| {
                    format!("`{}` is not a valid issue spec: {error}", spec.display())
                })?;
            let seed = read_seed(&issuer_key)?;
            let issued_at = issued_at.unwrap_or_else(now_unix);
            let output =
                issue_passport(&spec_value, &seed, issued_at).map_err(|error| error.to_string())?;
            let dir = out_dir.unwrap_or_default();
            let passport_path = passport_out.unwrap_or_else(|| {
                if dir.as_os_str().is_empty() {
                    PathBuf::from("passport.json")
                } else {
                    dir.join("passport.json")
                }
            });
            let openings_path = openings_out.unwrap_or_else(|| {
                if dir.as_os_str().is_empty() {
                    PathBuf::from("openings.json")
                } else {
                    dir.join("openings.json")
                }
            });
            write_json(&passport_path, &output.passport)?;
            write_json(&openings_path, &output.openings)?;
            let numeric_private = output.openings.openings.len();
            print_json(&json!({
                "schema": "qat-passport.issue-result/1",
                "passport": passport_path.display().to_string(),
                "openings": openings_path.display().to_string(),
                "issuer_public_key": output.public_key,
                "issuer_root": output.passport.issuer_root,
                "attributes": output.passport.attributes.len(),
                "numeric_private": numeric_private,
                "expires_at": output.passport.expires_at
            }))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::ProveDisclosure {
            passport,
            openings,
            paths,
            out,
            nonce,
        } => {
            let passport = read_passport(&passport)?;
            let openings = match openings {
                Some(path) => Some(read_openings(&path)?),
                None => None,
            };
            let object = prove_disclosure(&passport, openings.as_ref(), &paths, nonce)
                .map_err(|error| error.to_string())?;
            write_json(&out, &object)?;
            let revealed: Vec<&str> = object
                .reveals
                .iter()
                .map(|item| item.path.as_str())
                .collect();
            print_json(&json!({
                "schema": object.schema,
                "out": out.display().to_string(),
                "proof_path": object.proof_path,
                "reveals": revealed,
                "nonce": object.nonce,
                "warning": "selective disclosure reveals plaintext openings (value and blinding for numeric_private); it is NOT zero-knowledge"
            }))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::ProveRange {
            passport,
            openings,
            path,
            min,
            max,
            out,
        } => {
            let passport = read_passport(&passport)?;
            let openings = read_openings(&openings)?;
            let object = prove_range(&passport, &openings, &path, min, max)
                .map_err(|error| error.to_string())?;
            write_json(&out, &object)?;
            print_json(&json!({
                "schema": object.schema,
                "out": out.display().to_string(),
                "path": object.item.path,
                "min": object.item.min,
                "max": object.item.max,
                "bits": object.item.bits,
                "zero_knowledge": true
            }))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Prove {
            passport,
            openings,
            request,
            out,
            nonce,
        } => {
            let passport = read_passport(&passport)?;
            let openings = match openings {
                Some(path) => Some(read_openings(&path)?),
                None => None,
            };
            let request: PresentationRequest = serde_json::from_value(read_json(&request)?)
                .map_err(|error| {
                    format!(
                        "`{}` is not a valid presentation request: {error}",
                        request.display()
                    )
                })?;
            let presentation = prove_presentation(&passport, openings.as_ref(), &request, nonce)
                .map_err(|error| error.to_string())?;
            write_json(&out, &presentation)?;
            print_json(&json!({
                "schema": presentation.schema,
                "out": out.display().to_string(),
                "nonce": presentation.nonce,
                "disclosures": presentation.disclosures.len(),
                "range_proofs": presentation.range_proofs.len(),
                "zero_knowledge": presentation.disclosures.is_empty() && !presentation.range_proofs.is_empty()
            }))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Verify {
            input,
            input_flag,
            presentation,
            now,
            issuer_public_key,
            expected_root,
            expected_nonce,
        } => {
            let mut supplied = Vec::new();
            if let Some(path) = input {
                supplied.push(path);
            }
            if let Some(path) = input_flag {
                supplied.push(path);
            }
            if let Some(path) = presentation {
                supplied.push(path);
            }
            if supplied.is_empty() {
                return Err("verify requires a proof JSON path (positional or --input)".to_string());
            }
            if supplied.len() > 1 {
                return Err("verify accepts exactly one proof input".to_string());
            }
            let text = read_text(&supplied[0])?;
            let options = VerifyOptions {
                now_unix: now.unwrap_or_else(now_unix),
                expected_issuer_public_key: issuer_public_key,
                expected_root,
                expected_nonce,
                rng_seed: None,
            };
            let report = verify_json_str(&text, &options);
            print_json(&report)?;
            Ok(if report.is_valid() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("qat-passport: {error}");
            ExitCode::from(2)
        }
    }
}
