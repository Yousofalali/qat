//! `qat-exec` command line: run an untrusted module under the kernel, and
//! operator-side helpers to generate an issuer key and mint decision
//! certificates for it.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use ed25519_dalek::SigningKey;
use qat_exec::{
    capability_request_hash, execute, module_sha256_hex, now_unix_us, parse_signing_key_hex,
    parse_verifying_key_hex, DecisionCertificate, ExecError, ExecLimits, RunOutcome,
};
use rand::rngs::OsRng;
use rand::RngCore;

#[derive(Parser)]
#[command(
    name = "qat-exec",
    version,
    about = "Capability-safe WASM execution kernel: empty WASI preview1 sandbox + Ed25519 decision-certificate-gated host capabilities"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run one untrusted module (`_start() -> ()` WASI command or `run() -> i64` tool).
    Run(RunArgs),
    /// Generate a new Ed25519 issuer key: create a 64-hex seed file and print its public key.
    Keygen(KeygenArgs),
    /// Mint a signed decision certificate for one module, action and integer argument.
    MintCert(MintCertArgs),
    /// Print the capability request hash bound by a certificate for a module/action/arg.
    RequestHash(RequestHashArgs),
}

#[derive(Args)]
struct RunArgs {
    /// Module file (.wasm, or .wat text) to execute.
    #[arg(long, value_name = "FILE")]
    wasm: PathBuf,
    /// Decision certificate JSON. Omit to run with no certificate (gated capabilities deny).
    #[arg(long, value_name = "FILE")]
    cert: Option<PathBuf>,
    /// Pinned Ed25519 issuer public key as 64 hex characters, or a file containing it.
    /// Without it, every gated capability is denied.
    #[arg(long, value_name = "HEX_OR_FILE")]
    issuer_key: Option<String>,
    /// Wasmtime fuel budget for instantiation + call.
    #[arg(long, default_value_t = 50_000_000)]
    fuel: u64,
    /// Wall-clock timeout in milliseconds.
    #[arg(long, default_value_t = 5_000)]
    timeout_ms: u64,
    /// Maximum linear memory in bytes.
    #[arg(long, default_value_t = 64 * 1024 * 1024)]
    max_memory_bytes: usize,
    /// Maximum table elements.
    #[arg(long, default_value_t = 100_000)]
    max_table_elements: usize,
}

#[derive(Args)]
struct KeygenArgs {
    /// File to create with the 64-hex Ed25519 seed. Existing files are never overwritten.
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
}

#[derive(Args)]
struct MintCertArgs {
    /// 64-hex Ed25519 seed file produced by `qat-exec keygen`.
    #[arg(long, value_name = "FILE")]
    key: PathBuf,
    /// Module the certificate is bound to (its SHA-256 enters the request hash).
    #[arg(long, value_name = "FILE")]
    wasm: PathBuf,
    /// Capability action the request hash is computed for (e.g. `constant`, `now`).
    #[arg(long)]
    action: String,
    /// Integer argument bound into the request hash.
    #[arg(long, default_value_t = 0)]
    arg: i64,
    /// Action scope entry (repeatable). Defaults to the single `--action` value.
    #[arg(long = "allow", value_name = "ACTION")]
    allow: Vec<String>,
    /// Certificate lifetime in seconds (must be > 0).
    #[arg(long, default_value_t = 60)]
    ttl_secs: i64,
    /// Certificate identifier (default: `cert-<now_us>`).
    #[arg(long)]
    cert_id: Option<String>,
    /// Where to write the certificate JSON.
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
}

#[derive(Args)]
struct RequestHashArgs {
    /// Module file the request hash is bound to.
    #[arg(long, value_name = "FILE")]
    wasm: PathBuf,
    /// Capability action name.
    #[arg(long)]
    action: String,
    /// Integer argument bound into the request hash.
    #[arg(long, default_value_t = 0)]
    arg: i64,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Run(args) => run_command(args),
        Command::Keygen(args) => keygen_command(args).map(|()| 0),
        Command::MintCert(args) => mint_cert_command(args).map(|()| 0),
        Command::RequestHash(args) => request_hash_command(args).map(|()| 0),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(ExecError::Trap(message)) => {
            eprintln!("qat-exec: guest trapped: {message}");
            ExitCode::from(3)
        }
        Err(ExecError::Limit(message)) => {
            eprintln!("qat-exec: sandbox limit exceeded: {message}");
            ExitCode::from(3)
        }
        Err(error) => {
            eprintln!("qat-exec: error: {error}");
            ExitCode::from(1)
        }
    }
}

fn read_bytes(path: &Path, what: &str) -> Result<Vec<u8>, ExecError> {
    fs::read(path).map_err(|error| {
        ExecError::Io(std::io::Error::new(
            error.kind(),
            format!("cannot read {what} {}: {error}", path.display()),
        ))
    })
}

fn run_command(args: RunArgs) -> Result<u8, ExecError> {
    let wasm = read_bytes(&args.wasm, "module")?;
    let cert = match &args.cert {
        Some(path) => Some(read_bytes(path, "certificate")?),
        None => None,
    };
    let issuer = match &args.issuer_key {
        Some(value) => Some(load_issuer_key(value)?),
        None => None,
    };
    let limits = ExecLimits {
        fuel: args.fuel,
        wall_timeout_ms: args.timeout_ms,
        max_memory_bytes: args.max_memory_bytes,
        max_table_elements: args.max_table_elements,
    };
    let report = execute(&wasm, cert.as_deref(), issuer.as_deref(), &limits)?;
    // Machine-readable report on stdout; diagnostics on stderr.
    println!("{}", serde_json::to_string(&report)?);
    if args.cert.is_some() && report.certificate != "valid" {
        eprintln!(
            "qat-exec: decision certificate is not usable: {}",
            report.certificate
        );
    }
    Ok(match report.outcome {
        RunOutcome::Return { .. } => 0,
        RunOutcome::Exit { code } => code.clamp(0, 255) as u8,
    })
}

fn load_issuer_key(value: &str) -> Result<String, ExecError> {
    let trimmed = value.trim();
    if parse_verifying_key_hex(trimmed).is_ok() {
        return Ok(trimmed.to_string());
    }
    let path = Path::new(trimmed);
    if path.is_file() {
        let text = fs::read_to_string(path).map_err(|error| {
            ExecError::Io(std::io::Error::new(
                error.kind(),
                format!("cannot read issuer key file {}: {error}", path.display()),
            ))
        })?;
        parse_verifying_key_hex(text.trim()).map_err(|error| {
            ExecError::InvalidArgument(format!("--issuer-key file {}: {error}", path.display()))
        })?;
        return Ok(text.trim().to_string());
    }
    Err(ExecError::InvalidArgument(
        "--issuer-key must be 64 hex characters or a file that contains an Ed25519 public key"
            .to_string(),
    ))
}

fn keygen_command(args: KeygenArgs) -> Result<(), ExecError> {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let public_key = hex::encode(signing_key.verifying_key().to_bytes());

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&args.out).map_err(|error| {
        ExecError::Io(std::io::Error::new(
            error.kind(),
            format!(
                "cannot create issuer seed file {} (existing files are never overwritten): {error}",
                args.out.display()
            ),
        ))
    })?;
    writeln!(file, "{}", hex::encode(seed))?;
    file.sync_all()?;
    println!(
        "{}",
        serde_json::json!({
            "seed_file": args.out.display().to_string(),
            "public_key": public_key,
        })
    );
    Ok(())
}

fn mint_cert_command(args: MintCertArgs) -> Result<(), ExecError> {
    if args.ttl_secs <= 0 {
        return Err(ExecError::InvalidArgument(
            "--ttl-secs must be greater than zero".to_string(),
        ));
    }
    let seed_text = fs::read_to_string(&args.key).map_err(|error| {
        ExecError::Io(std::io::Error::new(
            error.kind(),
            format!(
                "cannot read issuer seed file {}: {error}",
                args.key.display()
            ),
        ))
    })?;
    let signing_key = parse_signing_key_hex(&seed_text)?;
    let wasm = read_bytes(&args.wasm, "module")?;
    let module_sha256 = module_sha256_hex(&wasm);
    let request_hash = capability_request_hash(&module_sha256, &args.action, args.arg)?;
    let now_us = now_unix_us();
    let not_before_us = now_us.saturating_sub(5_000_000);
    let expires_at_us = now_us.saturating_add(args.ttl_secs.saturating_mul(1_000_000));
    let allowed_actions = if args.allow.is_empty() {
        vec![args.action.clone()]
    } else {
        args.allow.clone()
    };
    let cert_id = args.cert_id.unwrap_or_else(|| format!("cert-{now_us}"));
    let certificate = DecisionCertificate::sign(
        &signing_key,
        cert_id,
        request_hash,
        allowed_actions,
        not_before_us,
        expires_at_us,
    )?;
    let mut json = serde_json::to_string_pretty(&certificate)?;
    json.push('\n');
    fs::write(&args.out, json).map_err(|error| {
        ExecError::Io(std::io::Error::new(
            error.kind(),
            format!("cannot write certificate {}: {error}", args.out.display()),
        ))
    })?;
    println!("{}", serde_json::to_string(&certificate)?);
    eprintln!(
        "qat-exec: wrote certificate {} for action {:?} on module sha256 {} (expires_at_us {})",
        args.out.display(),
        args.action,
        module_sha256,
        expires_at_us
    );
    Ok(())
}

fn request_hash_command(args: RequestHashArgs) -> Result<(), ExecError> {
    let wasm = read_bytes(&args.wasm, "module")?;
    let module_sha256 = module_sha256_hex(&wasm);
    let hash = capability_request_hash(&module_sha256, &args.action, args.arg)?;
    println!("{hash}");
    Ok(())
}
