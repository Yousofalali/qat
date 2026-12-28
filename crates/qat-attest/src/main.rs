use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use qat_attest::{
    appraise, export_binding, reappraise_binding, verify_binding, Appraisal, AppraisalPolicy,
    AttestationAlgorithm, AttestationBinding, TrustKey, BINDING_VERIFICATION_SCHEMA,
};

#[derive(Parser)]
#[command(
    name = "qat-attest",
    version,
    about = "Pinned-key EAT/CWT (COSE_Sign1) appraiser and binding exporter"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Appraise an EAT/CWT token and print the qat-eat-appraisal/1 result.
    Verify(VerifyArgs),
    /// Appraise and, only if APPROVED, print a qat-attestation-binding/1 JSON record.
    Bind(BindArgs),
    /// Verify a self-contained binding and re-appraise its embedded token offline.
    VerifyBinding(VerifyBindingArgs),
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum AlgorithmArg {
    Es256,
    Eddsa,
}

impl From<AlgorithmArg> for AttestationAlgorithm {
    fn from(value: AlgorithmArg) -> Self {
        match value {
            AlgorithmArg::Es256 => Self::Es256,
            AlgorithmArg::Eddsa => Self::EdDsa,
        }
    }
}

#[derive(Args)]
struct AppraisalArgs {
    /// Path to the binary CBOR COSE_Sign1 EAT/CWT token.
    #[arg(long)]
    token: PathBuf,
    /// Pinned verification key as hex or as a path to a text file containing hex.
    #[arg(long)]
    trust_key: String,
    /// Expected COSE signature algorithm.
    #[arg(long, value_enum)]
    algorithm: AlgorithmArg,
    /// Expected eat_nonce value, hex.
    #[arg(long)]
    expect_nonce: String,
    /// Expected measurement claim value, hex.
    #[arg(long)]
    expect_measurement: String,
    /// Expected subject_digest / report_data claim value, hex.
    #[arg(long)]
    expect_subject_digest: String,
    /// Require dbgstat in {2,3,4} (disabled since boot or permanent) instead of {1,2,3,4}.
    #[arg(long)]
    require_secure: bool,
}

#[derive(Args)]
struct VerifyArgs {
    #[command(flatten)]
    appraisal: AppraisalArgs,
    /// Emit compact qat-eat-appraisal/1 JSON (otherwise print a human summary).
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct BindArgs {
    #[command(flatten)]
    appraisal: AppraisalArgs,
}

#[derive(Args)]
struct VerifyBindingArgs {
    /// Path to a qat-attestation-binding/1 JSON file.
    #[arg(long)]
    binding: PathBuf,
    /// Re-appraise the embedded token at this Unix time instead of the embedded evaluation time.
    #[arg(long, conflicts_with = "fresh")]
    at: Option<i64>,
    /// Re-appraise the embedded token at the current system time.
    #[arg(long, conflicts_with = "at")]
    fresh: bool,
}

fn decode_hex_arg(name: &str, value: &str) -> Result<Vec<u8>, String> {
    let trimmed = value.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if body.is_empty() {
        return Err(format!("{name} must not be empty"));
    }
    hex::decode(body).map_err(|error| format!("{name}: invalid hex: {error}"))
}

fn unix_now() -> Result<i64, String> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock is before UNIX epoch: {error}"))?
        .as_secs();
    i64::try_from(seconds).map_err(|_| "system clock seconds exceed i64".to_string())
}

struct AppraisedInput {
    token_bytes: Vec<u8>,
    policy: AppraisalPolicy,
    appraisal: Appraisal,
}

fn load_appraisal(args: &AppraisalArgs) -> Result<AppraisedInput, String> {
    let token_bytes = fs::read(&args.token)
        .map_err(|error| format!("cannot read token {}: {error}", args.token.display()))?;
    let expected_nonce = decode_hex_arg("--expect-nonce", &args.expect_nonce)?;
    let expected_measurement = decode_hex_arg("--expect-measurement", &args.expect_measurement)?;
    let expected_subject_digest =
        decode_hex_arg("--expect-subject-digest", &args.expect_subject_digest)?;
    if expected_nonce.is_empty()
        || expected_measurement.is_empty()
        || expected_subject_digest.is_empty()
    {
        return Err("expected nonce, measurement and subject digest must not be empty".to_string());
    }

    let key = TrustKey::from_hex_or_file(args.algorithm.into(), &args.trust_key)
        .map_err(|error| format!("trust key: {error}"))?;
    let policy = AppraisalPolicy::new(
        &expected_nonce,
        &expected_measurement,
        &expected_subject_digest,
        unix_now()?,
    )
    .with_require_secure(args.require_secure);
    let appraisal = appraise(&token_bytes, &key, &policy);
    Ok(AppraisedInput {
        token_bytes,
        policy,
        appraisal,
    })
}

fn print_human(appraisal: &Appraisal) {
    println!("verdict: {}", appraisal.verdict.as_str());
    println!("schema: {}", appraisal.schema);
    println!("algorithm: {}", appraisal.algorithm);
    println!("trusted_key: {}", appraisal.trusted_key);
    println!("key_fingerprint: {}", appraisal.key_fingerprint);
    println!("signature_valid: {}", appraisal.signature_valid);
    println!("nonce_matches: {}", appraisal.nonce_matches);
    println!("measurement_matches: {}", appraisal.measurement_matches);
    println!(
        "subject_digest_matches: {}",
        appraisal.subject_digest_matches
    );
    println!("time_valid: {}", appraisal.time_valid);
    println!("debug_disabled: {}", appraisal.debug_disabled);
    println!("evidence_sha256: {}", appraisal.evidence_sha256);
    println!(
        "claims: {}",
        serde_json::to_string(&appraisal.claims).unwrap_or_else(|_| "{}".to_string())
    );
    if appraisal.issues.is_empty() {
        println!("issues: none");
    } else {
        for issue in &appraisal.issues {
            println!("issue: {} - {}", issue.code, issue.detail);
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Command::Verify(args) => {
            let input = load_appraisal(&args.appraisal)?;
            let appraisal = &input.appraisal;
            if args.json {
                println!("{}", appraisal.to_json());
            } else {
                print_human(appraisal);
            }
            if appraisal.is_appraised() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        Command::Bind(args) => {
            let input = load_appraisal(&args.appraisal)?;
            let appraisal = &input.appraisal;
            if !appraisal.is_appraised() {
                eprintln!("{}", appraisal.to_json());
                return Ok(ExitCode::from(1));
            }
            let binding = export_binding(appraisal, &input.token_bytes, &input.policy)
                .map_err(|error| format!("cannot export binding: {error}"))?;
            println!("{}", binding.to_json());
            Ok(ExitCode::SUCCESS)
        }
        Command::VerifyBinding(args) => {
            let bytes = fs::read(&args.binding).map_err(|error| {
                format!("cannot read binding {}: {error}", args.binding.display())
            })?;
            let binding: AttestationBinding = serde_json::from_slice(&bytes)
                .map_err(|error| format!("invalid qat-attestation-binding/1 JSON: {error}"))?;

            let embedded = match verify_binding(&binding) {
                Ok(appraisal) => appraisal,
                Err(error) => {
                    eprintln!("qat-attest: verify-binding rejected: {error}");
                    return Ok(ExitCode::from(1));
                }
            };

            let (time_basis, reappraised_at, appraisal) = if args.fresh {
                let now = unix_now()?;
                match reappraise_binding(&binding, now) {
                    Ok(appraisal) => ("fresh", now, appraisal),
                    Err(error) => {
                        eprintln!("qat-attest: verify-binding rejected: {error}");
                        return Ok(ExitCode::from(1));
                    }
                }
            } else if let Some(at) = args.at {
                match reappraise_binding(&binding, at) {
                    Ok(appraisal) => ("at", at, appraisal),
                    Err(error) => {
                        eprintln!("qat-attest: verify-binding rejected: {error}");
                        return Ok(ExitCode::from(1));
                    }
                }
            } else {
                ("embedded", binding.evaluated_at_unix_secs, embedded)
            };

            let report = serde_json::json!({
                "schema": BINDING_VERIFICATION_SCHEMA,
                "valid": true,
                "time_basis": time_basis,
                "reappraised_at_unix_secs": reappraised_at,
                "binding_appraisal_digest": binding.appraisal_digest,
                "reappraisal_digest": appraisal.appraisal_digest(),
                "evidence_sha256": binding.evidence_sha256,
                "key_fingerprint": binding.key_fingerprint,
                "appraiser_version": binding.appraiser_version,
                "appraisal": appraisal,
            });
            let report = serde_json::to_string(&report)
                .map_err(|error| format!("cannot serialize verification report: {error}"))?;
            println!("{report}");
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("qat-attest: {error}");
            ExitCode::from(2)
        }
    }
}
