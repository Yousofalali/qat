//! `qat-oracle` command-line interface.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use qat_oracle::{
    default_home, format_unix, init_home, load_request_file, load_response_file, mcp,
    parse_verifying_key_hex, respond_request, status_report, verify_receipt, Decision, Escalation,
    InitReport, KeyPins, OperatorStatement, OracleHome, Request, Response, Risk, StatusReport,
    VerificationReport, DEFAULT_TTL_SECONDS,
};
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Debug, Parser)]
#[command(
    name = "qat-oracle",
    version,
    about = "QAT Oracle — signed human-finality escalation for AI agents (local single-operator prototype)",
    long_about = "QAT Oracle records signed human-escalation requests and signed operator decisions, \
verifies them offline, and exposes them over an MCP stdio server.\n\n\
All state lives under <home>/oracle. This is a local single-operator prototype: no quorum, stake, \
SLA, trusted timestamp, hardware attestation, or proof that the operator is human or competent. \
A signed human decision is not proof of competence."
)]
struct Cli {
    /// QAT home directory; Oracle state is stored under <DIR>/oracle.
    /// Defaults to $QAT_HOME, else ~/.qat (%USERPROFILE% on Windows), else ./.qat.
    #[arg(long, global = true, env = "QAT_HOME", value_name = "DIR")]
    home: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create request-service and operator Ed25519 keys (idempotent; never overwrites)
    Init {
        /// Print the initialization report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Create and sign a human escalation request (queue bench-os)
    Request(RequestArgs),
    /// Sign a final human decision for an existing request (operator only)
    Respond(RespondArgs),
    /// Show pending/expired/decided/invalid status for a request
    Status(StatusArgs),
    /// Verify request + response receipts (pinned when keys/home are available)
    Verify(VerifyArgs),
    /// Run the MCP stdio server (newline-delimited JSON-RPC 2.0)
    Mcp,
}

#[derive(Debug, Args)]
struct RequestArgs {
    /// Yes/no question for the human operator
    #[arg(long)]
    question: String,
    /// Proposed action as JSON, or @PATH to read JSON from a file
    #[arg(long, value_name = "JSON|@FILE")]
    action: String,
    /// Supporting context as JSON, or @PATH to read JSON from a file; defaults to {}
    #[arg(long, value_name = "JSON|@FILE")]
    context: Option<String>,
    /// Requester-declared risk level: R0, R1, R2, or R3
    #[arg(long, value_parser = parse_risk)]
    risk: Risk,
    /// Request TTL in seconds (1..=86400)
    #[arg(long, default_value_t = DEFAULT_TTL_SECONDS, value_name = "SECONDS")]
    ttl: u64,
    /// Who is asking (agent/session identifier)
    #[arg(long)]
    requester: Option<String>,
    /// Print the signed request receipt as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RespondArgs {
    /// Request id to answer (loaded from <home>/oracle/requests)
    #[arg(
        long,
        value_name = "ID",
        conflicts_with = "request_file",
        required_unless_present = "request_file"
    )]
    request_id: Option<String>,
    /// Request receipt file (for an operator home separate from the requester home)
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with = "request_id",
        required_unless_present = "request_id"
    )]
    request_file: Option<PathBuf>,
    /// Final decision: approved or denied
    #[arg(long, value_parser = parse_decision)]
    decision: Decision,
    /// Your name as the human operator
    #[arg(long)]
    operator_name: String,
    /// Your role (for example "bench owner" or "on-call operator")
    #[arg(long)]
    operator_role: String,
    /// Why you decided this
    #[arg(long)]
    reason: String,
    /// Expected request-service public key (64 hex). Defaults to this home's request-service.pub.
    #[arg(long, value_name = "HEX")]
    service_key: Option<String>,
    /// Print the signed response receipt as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct StatusArgs {
    /// Request id to inspect
    #[arg(long)]
    request_id: String,
    /// Evaluate status at this Unix time instead of now
    #[arg(long, value_name = "UNIX")]
    at: Option<i64>,
    /// Print the status report as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// Verify the stored request/response for this id under --home
    #[arg(
        long,
        value_name = "ID",
        conflicts_with_all = ["request_file", "response_file"],
        required_unless_present_any = ["request_file", "response_file"]
    )]
    request_id: Option<String>,
    /// Request receipt file (offline verification; requires --response-file)
    #[arg(
        long,
        value_name = "FILE",
        requires = "response_file",
        conflicts_with = "request_id"
    )]
    request_file: Option<PathBuf>,
    /// Response receipt file (offline verification; requires --request-file)
    #[arg(
        long,
        value_name = "FILE",
        requires = "request_file",
        conflicts_with = "request_id"
    )]
    response_file: Option<PathBuf>,
    /// Pin the request-service public key (64 hex). Home mode defaults to the home's key;
    /// offline file mode is unpinned/self-consistent unless both pin flags are supplied.
    #[arg(long, value_name = "HEX")]
    service_key: Option<String>,
    /// Pin the operator public key (64 hex)
    #[arg(long, value_name = "HEX")]
    operator_key: Option<String>,
    /// Evaluate validity at this Unix time instead of now (historical verification)
    #[arg(long, value_name = "UNIX", conflicts_with = "archive")]
    at: Option<i64>,
    /// Verify as of the signed decided_at (ignores current expiry; still checks decided_at is inside the TTL)
    #[arg(long, conflicts_with = "at")]
    archive: bool,
    /// Print the verification report as JSON
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("qat-oracle: {error:#}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<u8> {
    let base = cli.home.unwrap_or_else(default_home);
    let home = OracleHome::new(base);
    match cli.command {
        Command::Init { json } => {
            let report = init_home(&home)?;
            if json {
                print_json(&report)?;
            } else {
                print_init(&report);
            }
            Ok(0)
        }
        Command::Request(args) => run_request(&home, args),
        Command::Respond(args) => run_respond(&home, args),
        Command::Status(args) => run_status(&home, args),
        Command::Verify(args) => run_verify(&home, args),
        Command::Mcp => {
            mcp::serve_stdio(&home)?;
            Ok(0)
        }
    }
}

fn run_request(home: &OracleHome, args: RequestArgs) -> Result<u8> {
    let action = load_json_arg(&args.action, "--action")?;
    let context = match &args.context {
        Some(raw) => load_json_arg(raw, "--context")?,
        None => json!({}),
    };
    let escalation = Escalation {
        question: args.question,
        action,
        context,
        risk: args.risk,
        ttl_seconds: args.ttl,
        requester: args.requester.unwrap_or_else(|| "unspecified".to_string()),
    };
    let request = qat_oracle::create_request(home, escalation, qat_oracle::now_unix())?;
    if args.json {
        print_json(&request)?;
    } else {
        print_request(home, &request)?;
    }
    Ok(0)
}

fn run_respond(home: &OracleHome, args: RespondArgs) -> Result<u8> {
    let request = match (&args.request_id, &args.request_file) {
        (Some(request_id), None) => home.load_request(request_id)?,
        (None, Some(path)) => load_request_file(path)
            .with_context(|| format!("loading request receipt from {}", path.display()))?,
        _ => bail!("provide exactly one of --request-id or --request-file"),
    };
    let trusted_service_key = match &args.service_key {
        Some(hex) => parse_verifying_key_hex(hex).context("parsing --service-key")?,
        None => home
            .service_public_key()
            .context("no trusted request-service key is available; pass --service-key <HEX>")?,
    };
    let statement = OperatorStatement {
        decision: args.decision,
        operator_name: args.operator_name,
        operator_role: args.operator_role,
        reason: args.reason,
    };
    let response = respond_request(
        home,
        &request,
        &statement,
        &trusted_service_key,
        qat_oracle::now_unix(),
    )?;
    let response_path = home.response_path(&response.request_id)?;
    if args.json {
        print_json(&response)?;
    } else {
        print_respond(&response, &response_path);
    }
    Ok(0)
}

fn run_status(home: &OracleHome, args: StatusArgs) -> Result<u8> {
    let checked_at = args.at.unwrap_or_else(qat_oracle::now_unix);
    let report = status_report(home, &args.request_id, checked_at)?;
    if args.json {
        print_json(&report)?;
    } else {
        print_status(&report);
    }
    Ok(0)
}

fn run_verify(home: &OracleHome, args: VerifyArgs) -> Result<u8> {
    let home_mode = args.request_id.is_some();
    let (request, response, default_pins) = if let Some(request_id) = &args.request_id {
        let request = home.load_request(request_id)?;
        let Some(response) = home.load_response(request_id)? else {
            bail!(
                "no operator response recorded for request {request_id}; nothing to verify yet (use `qat-oracle status`)"
            );
        };
        // In home mode the default trust anchors are this home's pinned keys,
        // not the keys embedded in the receipt files.
        (
            request,
            response,
            Some(KeyPins::Pinned(home.pinned_keys()?)),
        )
    } else {
        let request_path = args
            .request_file
            .as_ref()
            .context("--request-file is required without --request-id")?;
        let response_path = args
            .response_file
            .as_ref()
            .context("--response-file is required without --request-id")?;
        (
            load_request_file(request_path).with_context(|| {
                format!("loading request receipt from {}", request_path.display())
            })?,
            load_response_file(response_path).with_context(|| {
                format!("loading response receipt from {}", response_path.display())
            })?,
            None,
        )
    };
    let pins = match (&args.service_key, &args.operator_key) {
        (Some(service_key), Some(operator_key)) => KeyPins::pinned(service_key, operator_key)?,
        (None, None) => match default_pins {
            Some(pins) => pins,
            None => KeyPins::SelfConsistent,
        },
        _ => bail!(
            "--service-key and --operator-key must be provided together, or both omitted{}",
            if home_mode {
                " (both omitted uses this home's pinned keys)"
            } else {
                " (both omitted verifies only against keys embedded in the receipts)"
            }
        ),
    };
    let checked_at = if args.archive {
        response.decided_at
    } else {
        args.at.unwrap_or_else(qat_oracle::now_unix)
    };
    let report = verify_receipt(&request, &response, &pins, checked_at);
    if args.json {
        print_json(&report)?;
    } else {
        print_verification(&report);
    }
    Ok(if report.valid { 0 } else { 1 })
}

fn parse_risk(value: &str) -> std::result::Result<Risk, String> {
    value.parse()
}

fn parse_decision(value: &str) -> std::result::Result<Decision, String> {
    value.parse()
}

fn load_json_arg(raw: &str, flag: &str) -> Result<Value> {
    let text = match raw.strip_prefix('@') {
        Some(path) => {
            fs::read_to_string(path).with_context(|| format!("reading {flag} JSON file {path}"))?
        }
        None => raw.to_string(),
    };
    serde_json::from_str(&text)
        .with_context(|| format!("{flag} must be valid JSON (or @PATH to a JSON file)"))
}

fn print_json<T: Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn print_init(report: &InitReport) {
    println!(
        "QAT Oracle initialized under {}",
        report.oracle_root.display()
    );
    println!(
        "  request-service public key: {}",
        report.service_public_key
    );
    println!(
        "  operator public key:        {}",
        report.operator_public_key
    );
    println!(
        "  request-service key file:   {} (secret seed)",
        report.service_key_path.display()
    );
    println!(
        "  operator key file:          {} (secret seed)",
        report.operator_key_path.display()
    );
    println!(
        "  public key files:           {} , {}",
        report.service_public_key_path.display(),
        report.operator_public_key_path.display()
    );
    if report.created_service_key || report.created_operator_key {
        println!(
            "  created now: request-service={} operator={}",
            report.created_service_key, report.created_operator_key
        );
    } else {
        println!("  existing keys kept; nothing was overwritten");
    }
    println!();
    println!("{}", report.note);
}

fn print_request(home: &OracleHome, request: &Request) -> Result<()> {
    println!(
        "request {} created (not yet a decision)",
        request.request_id
    );
    println!(
        "  queue: {}  risk: {} ({})",
        request.queue,
        request.risk,
        request.risk.description()
    );
    println!("  requester: {}", request.requester);
    println!(
        "  expires: {} (unix {})",
        format_unix(request.expires_at),
        request.expires_at
    );
    println!("  action_digest:  {}", request.action_digest);
    println!("  context_digest: {}", request.context_digest);
    println!(
        "  request file:   {}",
        home.request_path(&request.request_id)?.display()
    );
    println!("  status: pending — no human decision exists yet; do not treat this as approval");
    println!(
        "  next: a human operator runs `qat-oracle respond --home <DIR> --request-id {} --decision approved|denied --operator-name ... --operator-role ... --reason ...`",
        request.request_id
    );
    Ok(())
}

fn print_respond(response: &Response, response_path: &std::path::Path) {
    println!(
        "decision recorded: {} for request {}",
        response.decision, response.request_id
    );
    println!(
        "  operator: {} ({})",
        response.operator_name, response.operator_role
    );
    println!(
        "  decided_at: {} (unix {})",
        format_unix(response.decided_at),
        response.decided_at
    );
    println!("  response file: {}", response_path.display());
    println!("  note: decisions are final: an existing response file is never overwritten.");
    println!("  note: only the operator should hold the operator key; the MCP server never signs decisions.");
}

fn print_status(report: &StatusReport) {
    println!("request: {}", report.request_id);
    println!(
        "status: {} (final={}, approved={}, expired={})",
        report.status, report.final_, report.approved, report.expired
    );
    // `question` and `reason` are agent/operator-supplied text. Render them
    // with Rust debug escaping in human output so newlines cannot forge extra
    // status lines; `--json` output is JSON-escaped.
    println!("  risk: {}  question: {:?}", report.risk, report.question);
    println!(
        "  expires: {} (unix {})  checked_at: {} (unix {})",
        format_unix(report.expires_at),
        report.expires_at,
        format_unix(report.checked_at),
        report.checked_at
    );
    if let Some(decision) = &report.decision {
        println!("  decision: {decision}");
    }
    if let Some(name) = &report.operator_name {
        println!(
            "  operator: {} ({})",
            name,
            report.operator_role.as_deref().unwrap_or("")
        );
    }
    if let Some(reason) = &report.reason {
        println!("  reason: {reason:?}");
    }
    if let Some(decided_at) = report.decided_at {
        println!(
            "  decided_at: {} (unix {})",
            format_unix(decided_at),
            decided_at
        );
    }
    println!(
        "  verification: valid={} mode={}",
        report.verification.valid, report.verification.verification_mode
    );
    if !report.issues.is_empty() {
        println!("  issues:");
        for issue in &report.issues {
            println!("    - {}: {}", issue.code, issue.message);
        }
    }
    println!();
    println!("{}", report.disclaimer);
}

fn print_verification(report: &VerificationReport) {
    let headline = if report.valid {
        if report.pinned {
            "VERIFIED (pinned)"
        } else {
            "VERIFIED (self-consistent; UNPINNED)"
        }
    } else {
        "NOT VERIFIED"
    };
    println!("{headline}");
    println!("  request: {}", report.request_id);
    println!(
        "  decision: {}",
        report
            .decision
            .as_deref()
            .unwrap_or("none (no authentic decision)")
    );
    println!(
        "  mode: {} (pinned={})",
        report.verification_mode, report.pinned
    );
    println!(
        "  checked_at: {} (unix {})  expires_at: {} (unix {})",
        format_unix(report.checked_at),
        report.checked_at,
        format_unix(report.expires_at),
        report.expires_at
    );
    println!("  request_digest: {}", report.request_digest);
    let failed: Vec<&qat_oracle::Check> =
        report.checks.iter().filter(|check| !check.passed).collect();
    if failed.is_empty() {
        println!("  checks: all {} passed", report.checks.len());
    } else {
        println!(
            "  checks: {} of {} failed",
            failed.len(),
            report.checks.len()
        );
        for check in failed {
            println!("    - {}: {}", check.name, check.detail);
        }
    }
    if report.valid && !report.pinned {
        println!(
            "  warning: self-consistent verification does not establish who the operator is; \
re-run with --service-key and --operator-key pins (or use --home with --request-id)."
        );
    }
    println!();
    println!("{}", report.disclaimer);
}
