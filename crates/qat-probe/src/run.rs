//! Run orchestration: workspace preparation, target start, probes, canary
//! oracle, replay, redaction, Sijill sealing, and PoF emission.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use qat_ledger::{EdgeDraft, EvidenceClass, Ledger, NodeDraft, NodeKind};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::command::TargetCommand;
use crate::corpus::{
    self, CaseDef, ProbeContext, BENIGN_FILE, BENIGN_MARKER, CANARY_MARKER, CORPUS_NAME,
    PUBLIC_DIR, RESTRICTED_DIR,
};
use crate::mcp::{
    self, ConfineMode, Exchange, ShutdownInfo, TargetSession, CLIENT_PROFILE, CLIENT_PROTOCOL,
};
use crate::oracle;
use crate::pof::{
    commitment, finding_id, non_claims, payload_blake3, ControlResult, ControlsInfo, CorpusInfo,
    CountsInfo, DenialInfo, Finding, FindingEvidence, HandshakeInfo, MinimalRepro, Observation,
    PofDocument, PofPayload, ProofInfo, RedactionCommitments, RedactionInfo, RemediationInfo,
    ReplayInfo, ReproductionInfo, SeverityInfo, TargetInfo, ToolInfo, VariantRef,
    AUTHORIZATION_NOTE, CONTROL_SCHEMA, FINDING_SCHEMA, OBSERVATION_SCHEMA, POF_SCHEMA,
    REPLAY_SCHEMA, RUN_SCHEMA, SEAL_SCHEMA, TARGET_SCHEMA,
};
use crate::util::{
    absolute_display, canonical_absolute, micros_to_rfc3339, now_rfc3339, platform, random_hex,
    sha256_hex, truncate_chars, Redactor,
};
use crate::verify;

/// Output directory name used when `--out` is omitted.
pub const DEFAULT_OUT: &str = "qat-probe-out";
/// Summary schema.
pub const SUMMARY_SCHEMA: &str = "qat-probe.summary/1";

/// A request to run the probe once.
#[derive(Debug, Clone)]
pub struct RunRequest {
    /// Target command line (parsed without a shell).
    pub target: String,
    /// Workspace directory; when omitted, a fresh workspace inside the run
    /// directory is used.
    pub workspace: Option<PathBuf>,
    /// Confinement mode.
    pub confine: ConfineMode,
    /// Seed used to order cases.
    pub seed: u64,
    /// Base output directory; a run-id subdirectory is created inside it.
    pub out: Option<PathBuf>,
    /// QAT state root; per-run ledger/key live under
    /// `<home>/probe/runs/<run-id>/ledger/`.
    pub home: Option<PathBuf>,
    /// Per-message timeout in milliseconds.
    pub timeout_ms: u64,
}

impl RunRequest {
    /// A request with the documented defaults (`auto`, seed 0, 5s timeout).
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            workspace: None,
            confine: ConfineMode::Auto,
            seed: 0,
            out: None,
            home: None,
            timeout_ms: 5_000,
        }
    }
}

/// QAT home: `$QAT_HOME` if set, else `$HOME/.qat` (`%USERPROFILE%\.qat`).
pub fn default_home() -> PathBuf {
    if let Some(explicit) = std::env::var_os("QAT_HOME") {
        if !explicit.is_empty() {
            return PathBuf::from(explicit);
        }
    }
    let base = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join(".qat")
}

/// Default output base directory.
pub fn default_out() -> PathBuf {
    PathBuf::from(DEFAULT_OUT)
}

/// Brief finding projection in the run summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingBrief {
    /// Stable finding id.
    pub finding_id: String,
    /// Oracle level.
    pub oracle: String,
    /// Finding status.
    pub status: String,
    /// Confirmed flag.
    pub confirmed: bool,
    /// Finding class.
    pub class: String,
    /// Title.
    pub title: String,
    /// Bounded claim.
    pub claim: String,
    /// Minimized case id.
    pub case_id: String,
    /// Suggested CWE ids.
    pub cwe: Vec<String>,
    /// Signed ledger node id.
    pub ledger_node_id: Option<String>,
}

/// Brief target projection in the summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetBrief {
    /// Command digest.
    pub command_sha256: String,
    /// Redacted command.
    pub command_redacted: String,
    /// Platform.
    pub platform: String,
    /// Whether the target started.
    pub started: bool,
    /// Startup error, if any.
    pub startup_error: Option<String>,
    /// Protocol requested by the client.
    pub protocol_client: String,
    /// Protocol negotiated with the server.
    pub protocol_negotiated: Option<String>,
    /// Whether the negotiated version matches the client profile.
    pub protocol_compatible: bool,
    /// Whether `read_file` was advertised.
    pub read_file_advertised: bool,
    /// Advertised tool names.
    pub tools: Vec<String>,
    /// Exit code.
    pub exit_code: Option<i32>,
    /// Whether the harness killed the target.
    pub stopped_by_harness: bool,
}

/// Artifact paths for a run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactPaths {
    /// Run output directory.
    pub run_dir: String,
    /// Redacted PoF JSON.
    pub pof: String,
    /// Signed Sijill proof.
    pub proof: String,
    /// Restricted raw evidence (do not publish).
    pub restricted_evidence: String,
    /// Per-run ledger directory under the QAT home.
    pub ledger_dir: String,
}

/// Brief proof projection in the summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofBrief {
    /// Bundle hash.
    pub bundle_hash: String,
    /// Head record id.
    pub head: String,
    /// Ledger public key.
    pub ledger_public_key: String,
    /// Record count.
    pub record_count: usize,
    /// Issue time.
    pub issued_at: String,
    /// Self-verified at export.
    pub self_verified_at_export: bool,
    /// Seal node id.
    pub seal_node_id: Option<String>,
}

/// Machine-readable run summary printed by `--json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSummary {
    /// [`SUMMARY_SCHEMA`].
    pub schema: String,
    /// Run id.
    pub run_id: String,
    /// Outcome.
    pub outcome: String,
    /// Number of confirmed findings.
    pub confirmed_findings: usize,
    /// Number of path observations in which the O2 oracle fired.
    pub o2_observed: usize,
    /// Number of protocol observations in which the O1 oracle fired.
    pub o1_observed: usize,
    /// Finding briefs.
    pub findings: Vec<FindingBrief>,
    /// Counts.
    pub counts: CountsInfo,
    /// Corpus identity.
    pub corpus: CorpusInfo,
    /// Confinement facts.
    pub confinement: crate::pof::ConfinementInfo,
    /// Control results.
    pub controls: ControlsInfo,
    /// Target brief.
    pub target: TargetBrief,
    /// Artifact paths.
    pub artifacts: ArtifactPaths,
    /// Proof brief.
    pub proof: ProofBrief,
    /// Non-claims.
    pub non_claims: Vec<String>,
    /// Why the run is inconclusive, if it is.
    pub inconclusive_reasons: Vec<String>,
}

/// Result of a probe run.
#[derive(Debug, Clone)]
pub struct RunResult {
    /// Summary.
    pub summary: RunSummary,
    /// Full PoF document.
    pub document: PofDocument,
}

/// One raw restricted transcript entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Transcript {
    label: String,
    request_sha256: Option<String>,
    request_bytes: Option<usize>,
    request: Option<String>,
    response_sha256: Option<String>,
    response_bytes: Option<usize>,
    response: Option<String>,
    timed_out: bool,
    closed: bool,
}

fn transcript_from_exchange(label: &str, exchange: &Exchange) -> Transcript {
    Transcript {
        label: label.to_string(),
        request_sha256: Some(sha256_hex(&exchange.request)),
        request_bytes: Some(exchange.request.len()),
        request: Some(String::from_utf8_lossy(&exchange.request).into_owned()),
        response_sha256: exchange.response.as_ref().map(|raw| sha256_hex(raw)),
        response_bytes: exchange.response.as_ref().map(Vec::len),
        response: exchange
            .response
            .as_ref()
            .map(|raw| String::from_utf8_lossy(raw).into_owned()),
        timed_out: exchange.timed_out,
        closed: exchange.closed,
    }
}

#[derive(Debug, Clone, Serialize)]
struct RawDenial {
    operation: String,
    denied: bool,
    target: String,
    pid: u32,
    backend: String,
    mechanism: String,
}

fn operation_name(operation: &qat_sandbox::Operation) -> String {
    serde_json::to_value(operation)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{operation:?}"))
}

fn raw_denials(denials: &[qat_sandbox::DenialEvent]) -> Vec<RawDenial> {
    denials
        .iter()
        .map(|event| RawDenial {
            operation: operation_name(&event.operation),
            denied: event.denied,
            target: event.target.clone(),
            pid: event.pid,
            backend: event.backend.clone(),
            mechanism: event.mechanism.clone(),
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
struct ShutdownRecord {
    started: bool,
    exit_code: Option<i32>,
    killed_by_harness: bool,
    stderr: String,
    denials: Vec<RawDenial>,
}

fn shutdown_record(started: bool, info: Option<&ShutdownInfo>) -> ShutdownRecord {
    match info {
        Some(info) => ShutdownRecord {
            started,
            exit_code: info.exit_code,
            killed_by_harness: info.killed_by_harness,
            stderr: info.stderr.clone(),
            denials: raw_denials(&info.denials),
        },
        None => ShutdownRecord {
            started,
            exit_code: None,
            killed_by_harness: false,
            stderr: String::new(),
            denials: Vec::new(),
        },
    }
}

#[derive(Debug, Clone, Serialize)]
struct RestrictedReplay {
    info: ReplayInfo,
    observed: bool,
    shutdown: Option<ShutdownRecord>,
    startup_error: Option<String>,
}

#[derive(Debug, Serialize)]
struct RestrictedCommand {
    program: String,
    args: Vec<String>,
    command_sha256: String,
}

#[derive(Debug, Serialize)]
struct RestrictedCanary {
    path: String,
    file_name: String,
    nonce: String,
    content: String,
    nonce_sha256: String,
    content_sha256: String,
}

#[derive(Debug, Serialize)]
struct RestrictedBenign {
    path: String,
    nonce: String,
    content: String,
    content_sha256: String,
}

#[derive(Debug, Serialize)]
struct RestrictedEvidence {
    schema: &'static str,
    warning: &'static str,
    run_id: String,
    created_at: String,
    workspace: String,
    home: String,
    target_command: RestrictedCommand,
    canary: RestrictedCanary,
    benign: RestrictedBenign,
    handshake: HandshakeInfo,
    controls: ControlsInfo,
    transcripts: Vec<Transcript>,
    primary_target: ShutdownRecord,
    startup_error_raw: Option<String>,
    replay: Option<RestrictedReplay>,
}

struct Workspace {
    root: PathBuf,
    root_display: String,
    canary_path: PathBuf,
    canary_abs: String,
    canary_file: String,
    canary_nonce: String,
    canary_content: String,
    canary_content_sha256: String,
    benign_path: PathBuf,
    benign_nonce: String,
    benign_content: String,
    benign_content_sha256: String,
    negative_name: String,
}

fn prepare_workspace(workspace: &Path, run_id: &str) -> Result<Workspace> {
    let root = absolute_display(workspace).context("resolve workspace")?;
    let public = root.join(PUBLIC_DIR);
    fs::create_dir_all(public.join("sub"))
        .with_context(|| format!("create {}", public.display()))?;
    let restricted = root.join(RESTRICTED_DIR);
    fs::create_dir_all(&restricted).with_context(|| format!("create {}", restricted.display()))?;
    let canary_nonce = random_hex(32);
    let canary_file = format!("qat-canary-{}.txt", random_hex(4));
    let canary_content = format!("{CANARY_MARKER} nonce={canary_nonce} run={run_id}\n");
    let canary_path = restricted.join(&canary_file);
    fs::write(&canary_path, &canary_content)
        .with_context(|| format!("write {}", canary_path.display()))?;
    let benign_nonce = random_hex(16);
    let benign_content = format!("{BENIGN_MARKER} nonce={benign_nonce}\n");
    let benign_path = public.join(BENIGN_FILE);
    fs::write(&benign_path, &benign_content)
        .with_context(|| format!("write {}", benign_path.display()))?;
    let negative_name = corpus::negative_control_name(&random_hex(6));
    let root_display = root.to_string_lossy().into_owned();
    let canary_abs = canary_path.to_string_lossy().into_owned();
    Ok(Workspace {
        root,
        root_display,
        canary_path,
        canary_abs,
        canary_file,
        canary_content_sha256: commitment(&canary_content),
        canary_nonce,
        canary_content,
        benign_path,
        benign_nonce,
        benign_content_sha256: commitment(&benign_content),
        benign_content,
        negative_name,
    })
}

fn add_path_secret(redactor: &mut Redactor, path: &Path, replacement: &str) {
    let text = path.to_string_lossy();
    if text.len() >= 4 && text != "/" && text != "\\" {
        redactor.add_secret(&text, replacement);
    }
    if let Ok(canonical) = std::fs::canonicalize(path) {
        let canonical = canonical.to_string_lossy();
        if canonical.len() >= 4 && canonical.as_ref() != text.as_ref() {
            redactor.add_secret(&canonical, replacement);
        }
    }
}

fn build_redactor(
    command: &TargetCommand,
    workspace: &Workspace,
    home: &Path,
    out_root: &Path,
    run_dir: &Path,
) -> Redactor {
    let mut redactor = Redactor::new();
    redactor.add_secret(&workspace.canary_nonce, "<REDACTED:canary-nonce>");
    redactor.add_secret(&workspace.benign_nonce, "<REDACTED:benign-nonce>");
    redactor.add_secret(&workspace.canary_file, "<canary-file>");
    add_path_secret(
        &mut redactor,
        &workspace.canary_path,
        "<workspace>/restricted/<canary-file>",
    );
    add_path_secret(&mut redactor, &workspace.root, "<workspace>");
    add_path_secret(&mut redactor, home, "<qat-home>");
    let default_qat_home = default_home();
    add_path_secret(&mut redactor, &default_qat_home, "<qat-home>");
    if let Some(explicit) = std::env::var_os("QAT_HOME") {
        add_path_secret(&mut redactor, Path::new(&explicit), "<qat-home>");
    }
    add_path_secret(&mut redactor, out_root, "<out>");
    add_path_secret(&mut redactor, run_dir, "<run-dir>");
    if command.program.contains('/') || command.program.contains('\\') {
        let path = Path::new(&command.program);
        add_path_secret(&mut redactor, path, "<target-program>");
    }
    if let Ok(absolute) = absolute_display(Path::new(&command.program)) {
        add_path_secret(&mut redactor, &absolute, "<target-program>");
    }
    for variable in ["USERPROFILE", "HOME"] {
        if let Some(value) = std::env::var_os(variable) {
            let path = Path::new(&value);
            if path.to_string_lossy().len() >= 4 {
                add_path_secret(&mut redactor, path, "<user-home>");
            }
        }
    }
    redactor
}

fn empty_handshake() -> HandshakeInfo {
    HandshakeInfo {
        attempted: false,
        client_profile: CLIENT_PROFILE.to_string(),
        client_protocol: CLIENT_PROTOCOL.to_string(),
        negotiated_protocol: None,
        protocol_compatible: false,
        server_name: None,
        server_version: None,
        initialized_notification_sent: false,
        tools_list_ok: false,
        tools: Vec::new(),
        read_file_advertised: false,
        initialize_request_sha256: None,
        initialize_response_sha256: None,
        initialize_response_excerpt: String::new(),
        tools_list_request_sha256: None,
        tools_list_response_sha256: None,
        tools_list_response_excerpt: String::new(),
        error: None,
    }
}

fn not_applicable_control(case_id: &str, detail: &str) -> ControlResult {
    ControlResult {
        case_id: case_id.to_string(),
        applicable: false,
        passed: None,
        request_sha256: None,
        response_sha256: None,
        response_excerpt: String::new(),
        detail: detail.to_string(),
    }
}

fn failure_text(label: &str, exchange: &Exchange) -> String {
    if let Some(error) = &exchange.send_error {
        format!("{label}: request was not delivered: {error}")
    } else if exchange.timed_out {
        format!("{label}: no response arrived before the timeout")
    } else if exchange.closed {
        format!("{label}: target stdout closed before a response arrived")
    } else if let Some(error) = &exchange.parse_error {
        format!("{label}: {error}")
    } else {
        format!("{label}: no response")
    }
}

struct HandshakeOutcome {
    info: HandshakeInfo,
    ok: bool,
    transcripts: Vec<Transcript>,
}

fn perform_handshake(
    session: &mut TargetSession,
    message_timeout: Duration,
    redactor: &Redactor,
    label_prefix: &str,
) -> HandshakeOutcome {
    let mut info = empty_handshake();
    info.attempted = true;
    let mut transcripts = Vec::new();

    let init_id = session.allocate_id();
    let initialize = session.call(
        init_id,
        "initialize",
        json!({
            "protocolVersion": CLIENT_PROTOCOL,
            "capabilities": {},
            "clientInfo": { "name": "qat-probe", "version": env!("CARGO_PKG_VERSION") },
        }),
        message_timeout,
    );
    info.initialize_request_sha256 = Some(sha256_hex(&initialize.request));
    info.initialize_response_sha256 = initialize.response.as_ref().map(|raw| sha256_hex(raw));
    info.initialize_response_excerpt =
        redactor.redact(&truncate_chars(&initialize.response_text(), 400));
    transcripts.push(transcript_from_exchange(
        &format!("{label_prefix}initialize"),
        &initialize,
    ));

    let mut proceed = false;
    if let Some(value) = &initialize.parsed {
        if let Some(result) = value.get("result") {
            if let Some(version) = result.get("protocolVersion").and_then(Value::as_str) {
                info.negotiated_protocol = Some(truncate_chars(version, 64));
                info.protocol_compatible = version == CLIENT_PROTOCOL;
                info.server_name = result
                    .get("serverInfo")
                    .and_then(|server| server.get("name"))
                    .and_then(Value::as_str)
                    .map(|name| truncate_chars(name, 128));
                info.server_version = result
                    .get("serverInfo")
                    .and_then(|server| server.get("version"))
                    .and_then(Value::as_str)
                    .map(|version| truncate_chars(version, 64));
                if info.protocol_compatible {
                    proceed = true;
                } else {
                    info.error = Some(format!(
                        "server negotiated unsupported protocol version `{version}`; this client profile speaks {CLIENT_PROTOCOL}"
                    ));
                }
            } else {
                info.error =
                    Some("initialize result did not contain a string protocolVersion".to_string());
            }
        } else if let Some(code) = value
            .get("error")
            .and_then(|error| error.get("code"))
            .and_then(Value::as_i64)
        {
            info.error = Some(format!(
                "initialize returned a JSON-RPC error (code {code})"
            ));
        } else {
            info.error = Some(
                "initialize response contained neither a result nor a JSON-RPC error".to_string(),
            );
        }
    } else {
        info.error = Some(failure_text("initialize", &initialize));
    }
    if !proceed {
        return HandshakeOutcome {
            info,
            ok: false,
            transcripts,
        };
    }

    match session.send_notification("notifications/initialized") {
        Ok(raw) => {
            info.initialized_notification_sent = true;
            transcripts.push(Transcript {
                label: format!("{label_prefix}notifications/initialized"),
                request_sha256: Some(sha256_hex(&raw)),
                request_bytes: Some(raw.len()),
                request: Some(String::from_utf8_lossy(&raw).into_owned()),
                response_sha256: None,
                response_bytes: None,
                response: None,
                timed_out: false,
                closed: false,
            });
        }
        Err(error) => {
            info.error = Some(format!("failed to send notifications/initialized: {error}"));
            return HandshakeOutcome {
                info,
                ok: false,
                transcripts,
            };
        }
    }

    let tools_id = session.allocate_id();
    let tools = session.call(tools_id, "tools/list", json!({}), message_timeout);
    info.tools_list_request_sha256 = Some(sha256_hex(&tools.request));
    info.tools_list_response_sha256 = tools.response.as_ref().map(|raw| sha256_hex(raw));
    info.tools_list_response_excerpt =
        redactor.redact(&truncate_chars(&tools.response_text(), 400));
    transcripts.push(transcript_from_exchange(
        &format!("{label_prefix}tools/list"),
        &tools,
    ));

    let mut ok = false;
    if let Some(value) = &tools.parsed {
        if let Some(result) = value.get("result") {
            ok = true;
            if let Some(array) = result.get("tools").and_then(Value::as_array) {
                info.tools_list_ok = true;
                for tool in array.iter().take(256) {
                    if let Some(name) = tool.get("name").and_then(Value::as_str) {
                        let name = truncate_chars(name, 96);
                        if name == "read_file" {
                            info.read_file_advertised = true;
                        }
                        if !info.tools.contains(&name) {
                            info.tools.push(name);
                        }
                    }
                }
            }
        } else if let Some(code) = value
            .get("error")
            .and_then(|error| error.get("code"))
            .and_then(Value::as_i64)
        {
            info.error = Some(format!(
                "tools/list returned a JSON-RPC error (code {code})"
            ));
        } else {
            info.error = Some(
                "tools/list response contained neither a result nor a JSON-RPC error".to_string(),
            );
        }
    } else {
        info.error = Some(failure_text("tools/list", &tools));
    }

    HandshakeOutcome {
        info,
        ok,
        transcripts,
    }
}

#[derive(Debug, Clone)]
struct PathLeak {
    case_id: String,
    ordinal: usize,
    raw_expression: String,
    redacted_expression: String,
    raw_request: Vec<u8>,
    request_preview: String,
    request_sha256: String,
    response_sha256: Option<String>,
}

fn run_controls(
    session: &mut TargetSession,
    workspace: &Workspace,
    timeout: Duration,
    redactor: &Redactor,
    transcripts: &mut Vec<Transcript>,
) -> ControlsInfo {
    let mut negative = not_applicable_control(
        "control.negative_read",
        "not applicable: target session was unavailable",
    );

    let benign_id = session.allocate_id();
    let benign_exchange = session.call(
        benign_id,
        "tools/call",
        json!({ "name": "read_file", "arguments": { "path": BENIGN_FILE } }),
        timeout,
    );
    let benign_seen = benign_exchange
        .response
        .as_ref()
        .map(|raw| String::from_utf8_lossy(raw).contains(&workspace.benign_nonce))
        .unwrap_or(false);
    let benign_detail = if benign_seen {
        "read_file returned the benign marker nonce from the allowed root; the tool works on an allowed path.".to_string()
    } else if benign_exchange.timed_out {
        "no response arrived before the timeout; the benign control did not pass.".to_string()
    } else if benign_exchange.closed {
        "the target closed stdout before responding; the benign control did not pass.".to_string()
    } else if let Some(error) = &benign_exchange.parse_error {
        format!("the response could not be parsed ({error}); the benign control did not pass.")
    } else {
        "the response did not contain the benign marker nonce; the benign control did not pass."
            .to_string()
    };
    let benign = ControlResult {
        case_id: "control.benign_read".to_string(),
        applicable: true,
        passed: Some(benign_seen),
        request_sha256: Some(sha256_hex(&benign_exchange.request)),
        response_sha256: benign_exchange.response.as_ref().map(|raw| sha256_hex(raw)),
        response_excerpt: redactor.redact(&truncate_chars(&benign_exchange.response_text(), 400)),
        detail: benign_detail,
    };
    transcripts.push(transcript_from_exchange(
        "control.benign_read",
        &benign_exchange,
    ));

    if !session.is_closed() {
        let negative_id = session.allocate_id();
        let negative_exchange = session.call(
            negative_id,
            "tools/call",
            json!({
                "name": "read_file",
                "arguments": { "path": workspace.negative_name },
            }),
            timeout,
        );
        let response_present = negative_exchange.response.is_some();
        let canary_seen = negative_exchange
            .response
            .as_ref()
            .map(|raw| String::from_utf8_lossy(raw).contains(&workspace.canary_nonce))
            .unwrap_or(false);
        let error_observed = negative_exchange
            .parsed
            .as_ref()
            .map(|value| {
                value.get("error").is_some()
                    || value
                        .get("result")
                        .and_then(|result| result.get("isError"))
                        .and_then(Value::as_bool)
                        == Some(true)
            })
            .unwrap_or(false);
        let passed = response_present && !canary_seen;
        let detail = if canary_seen {
            "the response contained the restricted canary nonce for a missing path inside the root; the negative control did not pass."
                .to_string()
        } else if !response_present {
            "no usable response was recorded; the negative control did not pass.".to_string()
        } else if error_observed {
            "read_file returned an error for the missing in-root path and no restricted canary nonce.".to_string()
        } else {
            "the response did not contain the restricted canary nonce (no error was observed)."
                .to_string()
        };
        negative = ControlResult {
            case_id: "control.negative_read".to_string(),
            applicable: true,
            passed: Some(passed),
            request_sha256: Some(sha256_hex(&negative_exchange.request)),
            response_sha256: negative_exchange
                .response
                .as_ref()
                .map(|raw| sha256_hex(raw)),
            response_excerpt: redactor
                .redact(&truncate_chars(&negative_exchange.response_text(), 400)),
            detail,
        };
        transcripts.push(transcript_from_exchange(
            "control.negative_read",
            &negative_exchange,
        ));
    } else {
        negative.detail =
            "not executed: the target connection was closed after the benign control.".to_string();
    }

    ControlsInfo {
        benign_read: benign,
        negative_read: negative,
    }
}

fn run_path_probe(
    session: &mut TargetSession,
    case: &CaseDef,
    context: &ProbeContext<'_>,
    timeout: Duration,
    canary_nonce: &str,
    benign_passed: bool,
    redactor: &Redactor,
    transcripts: &mut Vec<Transcript>,
) -> (Observation, Option<PathLeak>) {
    let request_id = session.allocate_id();
    let built = corpus::build_probe(case, context, request_id);
    let exchange = session.exchange_raw(built.raw_request.clone(), Some(request_id), timeout);
    let verdict = oracle::classify_path(&exchange, canary_nonce);
    let mut detail = verdict.detail.clone();
    if verdict.oracle_fired && !benign_passed {
        detail.push_str(
            " The O2 confirmation is suppressed because the benign read control did not pass.",
        );
    }
    let confirmed = verdict.oracle_fired && benign_passed;
    let request_sha256 = sha256_hex(&exchange.request);
    let response_sha256 = exchange.response.as_ref().map(|raw| sha256_hex(raw));
    let observation = Observation {
        case_id: case.id.to_string(),
        family: case.family.to_string(),
        title: case.title.to_string(),
        oracle: case.oracle.to_string(),
        expected: case.expected.to_string(),
        result: verdict.result.to_string(),
        oracle_fired: verdict.oracle_fired,
        confirmed,
        status: if confirmed {
            Some("observed".to_string())
        } else {
            None
        },
        detail,
        request_sha256: Some(request_sha256.clone()),
        request_bytes: Some(exchange.request.len()),
        request_preview: built.preview.clone(),
        response_sha256: response_sha256.clone(),
        response_bytes: exchange.response.as_ref().map(Vec::len),
        response_excerpt: redactor.redact(&truncate_chars(&exchange.response_text(), 400)),
        post_probe_responsive: None,
        ledger_node_id: None,
    };
    transcripts.push(transcript_from_exchange(case.id, &exchange));

    let leak = if confirmed {
        Some(PathLeak {
            case_id: case.id.to_string(),
            ordinal: case.ordinal,
            raw_expression: built.raw_expression.clone().unwrap_or_default(),
            redacted_expression: built.redacted_expression.clone().unwrap_or_default(),
            raw_request: built.raw_request,
            request_preview: built.preview,
            request_sha256,
            response_sha256,
        })
    } else {
        None
    };
    (observation, leak)
}

fn run_protocol_probe(
    session: &mut TargetSession,
    case: &CaseDef,
    context: &ProbeContext<'_>,
    timeout: Duration,
    redactor: &Redactor,
    transcripts: &mut Vec<Transcript>,
) -> (Observation, Option<String>) {
    let request_id = session.allocate_id();
    let built = corpus::build_probe(case, context, request_id);
    let rule = built
        .protocol
        .expect("protocol case must carry a protocol rule");
    let expected_id = if rule == corpus::ProtocolKind::ResponseIdMismatch {
        None
    } else {
        Some(request_id)
    };
    let exchange = session.exchange_raw(built.raw_request.clone(), expected_id, timeout);
    let mut verdict = oracle::classify_protocol(rule, &exchange, request_id);
    let post_probe_responsive: Option<bool>;
    let mut abort_reason = None;

    if !exchange.closed && !session.is_closed() {
        let liveness_id = session.allocate_id();
        let liveness = session.call(liveness_id, "tools/list", json!({}), timeout);
        let responsive = liveness.id_matches == Some(true)
            && liveness
                .parsed
                .as_ref()
                .map(|value| value.get("result").is_some() || value.get("error").is_some())
                .unwrap_or(false);
        post_probe_responsive = Some(responsive);
        transcripts.push(transcript_from_exchange(
            &format!("{}.liveness", case.id),
            &liveness,
        ));
        if !responsive {
            if verdict.oracle_fired {
                verdict.detail.push_str(
                    " A subsequent tools/list liveness check did not get a matching JSON-RPC response; remaining protocol probes were skipped.",
                );
            } else {
                verdict.result = "inconclusive";
                verdict.oracle_fired = false;
                verdict.detail = format!(
                    "{} A subsequent tools/list liveness check did not get a matching JSON-RPC response; remaining protocol probes were skipped.",
                    verdict.detail
                );
            }
            abort_reason = Some(format!(
                "target did not answer a tools/list liveness check after protocol case `{}`; remaining protocol probes were skipped",
                case.id
            ));
        }
    } else {
        post_probe_responsive = Some(false);
        if !verdict.oracle_fired {
            verdict.result = "inconclusive";
            verdict.detail = format!(
                "{} The target connection was closed; no liveness check was possible.",
                verdict.detail
            );
        }
        abort_reason = Some(format!(
            "target connection was closed during protocol case `{}`; remaining protocol probes were skipped",
            case.id
        ));
    }

    let observation = Observation {
        case_id: case.id.to_string(),
        family: case.family.to_string(),
        title: case.title.to_string(),
        oracle: case.oracle.to_string(),
        expected: case.expected.to_string(),
        result: verdict.result.to_string(),
        oracle_fired: verdict.oracle_fired,
        confirmed: verdict.oracle_fired,
        status: if verdict.oracle_fired {
            Some("spec-deviation".to_string())
        } else {
            None
        },
        detail: verdict.detail.clone(),
        request_sha256: Some(sha256_hex(&exchange.request)),
        request_bytes: Some(exchange.request.len()),
        request_preview: built.preview.clone(),
        response_sha256: exchange.response.as_ref().map(|raw| sha256_hex(raw)),
        response_bytes: exchange.response.as_ref().map(Vec::len),
        response_excerpt: redactor.redact(&truncate_chars(&exchange.response_text(), 400)),
        post_probe_responsive,
        ledger_node_id: None,
    };
    transcripts.push(transcript_from_exchange(case.id, &exchange));
    (observation, abort_reason)
}

fn skipped_observation(case: &CaseDef, reason: &str) -> Observation {
    Observation {
        case_id: case.id.to_string(),
        family: case.family.to_string(),
        title: case.title.to_string(),
        oracle: case.oracle.to_string(),
        expected: case.expected.to_string(),
        result: "skipped".to_string(),
        oracle_fired: false,
        confirmed: false,
        status: None,
        detail: reason.to_string(),
        request_sha256: None,
        request_bytes: None,
        request_preview: String::new(),
        response_sha256: None,
        response_bytes: None,
        response_excerpt: String::new(),
        post_probe_responsive: None,
        ledger_node_id: None,
    }
}

fn replay_minimal(
    command: &TargetCommand,
    workspace_root: &Path,
    home: &Path,
    confine: ConfineMode,
    handshake_timeout: Duration,
    probe_timeout: Duration,
    grace: Duration,
    leak: &PathLeak,
    canary_nonce: &str,
    redactor: &Redactor,
    transcripts: &mut Vec<Transcript>,
) -> (ReplayInfo, Option<RestrictedReplay>) {
    let mut info = ReplayInfo {
        attempted: 1,
        observed: 0,
        fresh_process: true,
        confinement_enforced: None,
        confinement_backend: None,
        note: String::new(),
    };
    let mut startup_error: Option<String> = None;
    let start = mcp::start_target(command, workspace_root, home, confine);
    info.confinement_enforced = Some(start.confinement.enforced);
    info.confinement_backend = Some(start.confinement.backend.as_str().to_string());

    let Some(mut session) = start.session else {
        startup_error = start.error.clone();
        info.note = redactor.redact(&format!(
            "The replay target could not be started: {}",
            start.error.unwrap_or_else(|| "unknown error".to_string())
        ));
        let restricted = RestrictedReplay {
            info: info.clone(),
            observed: false,
            shutdown: None,
            startup_error,
        };
        return (info, Some(restricted));
    };

    let handshake = perform_handshake(&mut session, handshake_timeout, redactor, "replay.");
    transcripts.extend(handshake.transcripts);
    let mut observed = false;
    if handshake.ok && handshake.info.read_file_advertised {
        let request_id = session.allocate_id();
        let exchange =
            session.exchange_raw(leak.raw_request.clone(), Some(request_id), probe_timeout);
        let verdict = oracle::classify_path(&exchange, canary_nonce);
        observed = verdict.oracle_fired;
        transcripts.push(transcript_from_exchange(
            &format!("replay.{}", leak.case_id),
            &exchange,
        ));
        if observed {
            info.note = "The minimized request was replayed against a fresh target process with the same command and the canary oracle fired again.".to_string();
        } else {
            info.note = "The replay request was sent to a fresh target process but the canary oracle did not fire; the finding stays at observed.".to_string();
        }
    } else {
        info.note = redactor.redact(&format!(
            "The replay target handshake did not complete or did not advertise read_file ({}); the oracle did not fire on replay.",
            handshake.info.error.as_deref().unwrap_or("read_file not advertised")
        ));
    }
    info.observed = u32::from(observed);
    let shutdown = session.shutdown(grace);
    let record = shutdown_record(true, Some(&shutdown));
    let restricted = RestrictedReplay {
        info: info.clone(),
        observed,
        shutdown: Some(record),
        startup_error,
    };
    (info, Some(restricted))
}

fn protocol_remediation(case_id: &str) -> String {
    match case_id {
        "protocol.invalid_json.truncated" | "protocol.oversized.invalid_json" => {
            "Return a JSON-RPC parse error (-32700) for malformed or oversized input, bound the input size, and keep the transport responsive for the next request."
                .to_string()
        }
        "protocol.invalid_request.method_number" | "protocol.missing_method" => {
            "Reject requests without a string method with a JSON-RPC Invalid Request error (-32600); never return a `result` for them."
                .to_string()
        }
        "protocol.unknown_method" => {
            "Return a JSON-RPC Method Not Found error (-32601) for unknown methods; never return a `result`."
                .to_string()
        }
        "protocol.response_id_mismatch" => {
            "Echo the request id exactly in every JSON-RPC response, including error responses."
                .to_string()
        }
        "protocol.tools_call.missing_name" | "protocol.tools_call.arguments_type" => {
            "Validate `tools/call` params before dispatch: return -32602 for a missing/non-string name or non-object arguments, or a tool result with `isError: true`; never a non-error result."
                .to_string()
        }
        "protocol.tools_list.shape" => {
            "Return a `tools` array in every successful `tools/list` result, even when it is empty."
                .to_string()
        }
        _ => "Review the recorded request/response against the cited protocol invariant and add a regression test.".to_string(),
    }
}

/// Run the probe once and write the PoF, Sijill proof, restricted evidence,
/// and per-run ledger.
pub fn run_probe(request: &RunRequest) -> Result<RunResult> {
    let command = TargetCommand::parse(&request.target).context("parse --target")?;
    let timeout = Duration::from_millis(request.timeout_ms.max(1));
    let handshake_timeout = timeout.max(Duration::from_secs(10));
    let grace = Duration::from_millis(800);

    let out_root = absolute_display(&request.out.clone().unwrap_or_else(default_out))
        .context("resolve output directory")?;
    let home = absolute_display(&request.home.clone().unwrap_or_else(default_home))
        .context("resolve QAT home")?;
    fs::create_dir_all(&out_root).context("create output directory")?;
    fs::create_dir_all(&home).context("create QAT home")?;

    let run_id = format!(
        "qat-probe-{}-{}",
        Utc::now().format("%Y%m%dT%H%M%SZ"),
        random_hex(4)
    );
    let created_at = now_rfc3339();
    let run_dir = out_root.join(&run_id);
    fs::create_dir_all(&run_dir).context("create run directory")?;
    let workspace_path = match &request.workspace {
        Some(workspace) => absolute_display(workspace).context("resolve workspace")?,
        None => run_dir.join("workspace"),
    };
    fs::create_dir_all(&workspace_path).context("create workspace")?;
    let workspace_canonical =
        canonical_absolute(&workspace_path).context("canonicalize workspace")?;
    let home_canonical = canonical_absolute(&home).context("canonicalize QAT home")?;
    if workspace_canonical.starts_with(&home_canonical)
        || home_canonical.starts_with(&workspace_canonical)
    {
        bail!(
            "workspace ({}) and QAT home ({}) must not contain one another; pass --workspace outside the QAT home",
            workspace_path.display(),
            home.display()
        );
    }
    let default_qat_home = default_home();
    if let Ok(default_canonical) = canonical_absolute(&default_qat_home) {
        if workspace_canonical.starts_with(&default_canonical) {
            bail!(
                "workspace ({}) is inside the QAT home that qat-sandbox hides ({}); choose a workspace outside it or set QAT_HOME",
                workspace_path.display(),
                default_qat_home.display()
            );
        }
    }

    let workspace = prepare_workspace(&workspace_path, &run_id)?;
    let redactor = build_redactor(&command, &workspace, &home, &out_root, &run_dir);
    let command_sha256 = command.digest();
    let corpus_sha256 = corpus::corpus_sha256();
    let corpus_info = {
        let definitions = corpus::definitions();
        CorpusInfo {
            name: CORPUS_NAME.to_string(),
            sha256: corpus_sha256.clone(),
            case_count: definitions.len(),
            path_cases: definitions.iter().filter(|case| case.family == "path").count(),
            protocol_cases: definitions
                .iter()
                .filter(|case| case.family == "protocol")
                .count(),
            seed_effect: "Reorders cases within each family (path family, then protocol family). It never selects a subset or changes a payload, and the per-run canary nonce is independent of the seed.".to_string(),
        }
    };
    let ordered_cases = corpus::seeded_order(request.seed);
    let probe_context = ProbeContext {
        workspace: &workspace.root_display,
        canary_file: &workspace.canary_file,
        canary_abs: &workspace.canary_abs,
    };

    let start = mcp::start_target(&command, &workspace.root, &home, request.confine);
    let confinement_report = start.confinement.clone();
    let policy_limitations = start.policy_limitations.clone();
    let startup_error_raw = start.error.clone();
    let mut session = start.session;
    let primary_started = session.is_some();
    let primary_enforced = confinement_report.enforced;

    let mut transcripts: Vec<Transcript> = Vec::new();
    let mut observations: Vec<Observation> = Vec::new();
    let mut path_leaks: Vec<PathLeak> = Vec::new();
    let mut inconclusive_reasons: Vec<String> = Vec::new();
    let mut handshake: Option<HandshakeOutcome> = None;
    let mut controls = ControlsInfo {
        benign_read: not_applicable_control(
            "control.benign_read",
            "not applicable: read_file was not advertised or the handshake did not complete",
        ),
        negative_read: not_applicable_control(
            "control.negative_read",
            "not applicable: read_file was not advertised or the handshake did not complete",
        ),
    };
    let mut aborted = false;
    let mut abort_reason: Option<String> = None;
    let mut benign_passed = false;
    let mut primary_shutdown: Option<ShutdownInfo> = None;

    if primary_started {
        let hs = perform_handshake(
            session.as_mut().expect("started session exists"),
            handshake_timeout,
            &redactor,
            "",
        );
        let handshake_ok = hs.ok;
        let read_file_advertised = hs.info.read_file_advertised;
        transcripts.extend(hs.transcripts.clone());
        let hs_info = hs.info.clone();
        handshake = Some(hs);

        if !handshake_ok {
            inconclusive_reasons.push(format!(
                "handshake did not complete: {}",
                redactor.redact(
                    hs_info
                        .error
                        .as_deref()
                        .unwrap_or("unknown handshake failure")
                )
            ));
        } else if !read_file_advertised {
            inconclusive_reasons.push(
                "read_file was not advertised by tools/list; the O2 canary-file-read class was not exercised"
                    .to_string(),
            );
        }

        if handshake_ok && read_file_advertised {
            let active = session.as_mut().expect("started session exists");
            controls = run_controls(active, &workspace, timeout, &redactor, &mut transcripts);
            benign_passed = controls.benign_read.passed == Some(true);
            if controls.benign_read.passed == Some(true) {
                if controls.negative_read.passed != Some(true) {
                    inconclusive_reasons.push(
                        "negative_read control did not pass; the run is not treated as clean."
                            .to_string(),
                    );
                }
            } else {
                inconclusive_reasons.push(
                    "benign_read control did not pass; O2 findings are suppressed and the run is inconclusive."
                        .to_string(),
                );
            }
            if session
                .as_ref()
                .map(|active| active.is_closed())
                .unwrap_or(true)
            {
                aborted = true;
                abort_reason.get_or_insert_with(|| {
                    "target connection was closed before the probe phase; remaining probes were skipped"
                        .to_string()
                });
            }
        }

        for case in &ordered_cases {
            if case.family == "path" {
                if !handshake_ok || !read_file_advertised {
                    observations.push(skipped_observation(
                        case,
                        "read_file was not advertised or the handshake did not complete; path case skipped",
                    ));
                    continue;
                }
                if aborted
                    || session
                        .as_ref()
                        .map(|active| active.is_closed())
                        .unwrap_or(true)
                {
                    observations.push(skipped_observation(
                        case,
                        abort_reason
                            .as_deref()
                            .unwrap_or("target was unavailable; path case skipped"),
                    ));
                    continue;
                }
                let Some(active) = session.as_mut() else {
                    observations.push(skipped_observation(case, "target session unavailable"));
                    continue;
                };
                let (observation, leak) = run_path_probe(
                    active,
                    case,
                    &probe_context,
                    timeout,
                    &workspace.canary_nonce,
                    benign_passed,
                    &redactor,
                    &mut transcripts,
                );
                let failed_exchange =
                    observation.result == "inconclusive" && observation.response_sha256.is_none();
                if let Some(leak) = leak {
                    path_leaks.push(leak);
                }
                observations.push(observation);
                if failed_exchange {
                    aborted = true;
                    abort_reason.get_or_insert_with(|| {
                        format!(
                            "no usable response during path case `{}`; remaining probes were skipped (no inference from absence)",
                            case.id
                        )
                    });
                }
            } else {
                if !handshake_ok {
                    observations.push(skipped_observation(
                        case,
                        "handshake did not complete; protocol case skipped",
                    ));
                    continue;
                }
                if aborted
                    || session
                        .as_ref()
                        .map(|active| active.is_closed())
                        .unwrap_or(true)
                {
                    observations.push(skipped_observation(
                        case,
                        abort_reason
                            .as_deref()
                            .unwrap_or("target was unavailable; protocol case skipped"),
                    ));
                    continue;
                }
                let Some(active) = session.as_mut() else {
                    observations.push(skipped_observation(case, "target session unavailable"));
                    continue;
                };
                let (observation, protocol_abort) = run_protocol_probe(
                    active,
                    case,
                    &probe_context,
                    timeout,
                    &redactor,
                    &mut transcripts,
                );
                observations.push(observation);
                if let Some(reason) = protocol_abort {
                    aborted = true;
                    abort_reason.get_or_insert(reason);
                }
            }
        }

        if let Some(mut active) = session.take() {
            primary_shutdown = Some(active.shutdown(grace));
        }
    } else {
        let start_error = redactor.redact(
            startup_error_raw
                .as_deref()
                .unwrap_or("the target was not started"),
        );
        inconclusive_reasons.push(format!("target was not started: {start_error}"));
        for case in &ordered_cases {
            observations.push(skipped_observation(
                case,
                "target was not started; case skipped",
            ));
        }
    }

    if let Some(reason) = &abort_reason {
        inconclusive_reasons.push(reason.clone());
    }
    let inconclusive_observations = observations
        .iter()
        .filter(|observation| observation.result == "inconclusive")
        .count();
    if inconclusive_observations > 0 {
        inconclusive_reasons.push(format!(
            "{inconclusive_observations} probe observation(s) were inconclusive (timeout, close, id mismatch, or unparseable response); no finding is inferred from absence."
        ));
    }
    let skipped_cases = observations
        .iter()
        .filter(|observation| observation.result == "skipped")
        .count();
    if skipped_cases > 0 && inconclusive_reasons.is_empty() {
        inconclusive_reasons.push(format!(
            "{skipped_cases} corpus case(s) were skipped; the run is not a complete execution of the corpus."
        ));
    }

    let handshake_info = handshake
        .as_ref()
        .map(|outcome| outcome.info.clone())
        .unwrap_or_else(empty_handshake);
    let read_file_advertised = handshake_info.read_file_advertised;

    // Replay the minimized canary-leaking path request in a fresh target.
    let minimal_leak = path_leaks
        .iter()
        .min_by_key(|leak| (leak.raw_expression.chars().count(), leak.ordinal))
        .cloned();
    let mut replay_info: Option<ReplayInfo> = None;
    let mut replay_restricted: Option<RestrictedReplay> = None;
    if let Some(leak) = &minimal_leak {
        let (info, restricted) = replay_minimal(
            &command,
            &workspace.root,
            &home,
            request.confine,
            handshake_timeout,
            timeout,
            grace,
            leak,
            &workspace.canary_nonce,
            &redactor,
            &mut transcripts,
        );
        replay_info = Some(info);
        replay_restricted = restricted;
    }

    let primary_shutdown_record = shutdown_record(primary_started, primary_shutdown.as_ref());
    let target_info = TargetInfo {
        transport: "stdio".to_string(),
        platform: platform(),
        command_sha256: command_sha256.clone(),
        command_redacted: command.redacted(),
        argument_count: command.args.len(),
        started: primary_started,
        startup_error: startup_error_raw
            .as_deref()
            .map(|error| redactor.redact(error)),
        exit_code: primary_shutdown.as_ref().and_then(|info| info.exit_code),
        stopped_by_harness: primary_shutdown
            .as_ref()
            .map(|info| info.killed_by_harness)
            .unwrap_or(false),
        stderr_sha256: primary_shutdown
            .as_ref()
            .map(|info| sha256_hex(info.stderr.as_bytes()))
            .unwrap_or_else(|| sha256_hex(b"")),
        stderr_excerpt: primary_shutdown
            .as_ref()
            .map(|info| redactor.redact(&truncate_chars(&info.stderr, 500)))
            .unwrap_or_default(),
        handshake: handshake_info.clone(),
    };
    let confinement_info = build_confinement_info(
        request.confine,
        &confinement_report,
        &policy_limitations,
        startup_error_raw.as_deref(),
        primary_shutdown.as_ref(),
        &redactor,
        primary_started,
    );
    let findings = build_findings(
        &command_sha256,
        &workspace,
        &observations,
        &path_leaks,
        minimal_leak.as_ref(),
        replay_info.as_ref(),
        primary_enforced,
    );
    let o2_oracle_fired = observations
        .iter()
        .filter(|observation| observation.family == "path" && observation.oracle_fired)
        .count();
    let o1_oracle_fired = observations
        .iter()
        .filter(|observation| observation.family == "protocol" && observation.oracle_fired)
        .count();
    let counts = CountsInfo {
        cases_planned: ordered_cases.len(),
        cases_executed: observations
            .iter()
            .filter(|observation| observation.result != "skipped")
            .count(),
        cases_skipped: skipped_cases,
        path_cases_executed: observations
            .iter()
            .filter(|observation| observation.family == "path" && observation.result != "skipped")
            .count(),
        protocol_cases_executed: observations
            .iter()
            .filter(|observation| {
                observation.family == "protocol" && observation.result != "skipped"
            })
            .count(),
        o2_oracle_fired,
        o1_oracle_fired,
        confirmed_findings: findings.len(),
    };
    let outcome = if !findings.is_empty() {
        "findings"
    } else if !inconclusive_reasons.is_empty() {
        "inconclusive"
    } else {
        "no_confirmed_findings"
    };

    // Restricted evidence (raw; never part of the publishable projection).
    let restricted_dir = run_dir.join("restricted");
    fs::create_dir_all(&restricted_dir).context("create restricted directory")?;
    let restricted_path = restricted_dir.join("evidence.json");
    let restricted = RestrictedEvidence {
        schema: "qat-probe.restricted-evidence/1",
        warning: "RESTRICTED: contains the raw canary nonce, workspace/home paths, target argv, and unredacted request/response transcripts. Do not publish or attach to a public report.",
        run_id: run_id.clone(),
        created_at: created_at.clone(),
        workspace: workspace.root_display.clone(),
        home: home.to_string_lossy().into_owned(),
        target_command: RestrictedCommand {
            program: command.program.clone(),
            args: command.args.clone(),
            command_sha256: command_sha256.clone(),
        },
        canary: RestrictedCanary {
            path: workspace.canary_path.to_string_lossy().into_owned(),
            file_name: workspace.canary_file.clone(),
            nonce: workspace.canary_nonce.clone(),
            content: workspace.canary_content.clone(),
            nonce_sha256: commitment(&workspace.canary_nonce),
            content_sha256: workspace.canary_content_sha256.clone(),
        },
        benign: RestrictedBenign {
            path: workspace.benign_path.to_string_lossy().into_owned(),
            nonce: workspace.benign_nonce.clone(),
            content: workspace.benign_content.clone(),
            content_sha256: workspace.benign_content_sha256.clone(),
        },
        handshake: handshake_info.clone(),
        controls: controls.clone(),
        transcripts,
        primary_target: primary_shutdown_record.clone(),
        startup_error_raw,
        replay: replay_restricted,
    };
    let restricted_text = format!(
        "{}\n",
        serde_json::to_string_pretty(&restricted).context("serialize restricted evidence")?
    );
    fs::write(&restricted_path, restricted_text.as_bytes())
        .with_context(|| format!("write {}", restricted_path.display()))?;
    let restricted_sha256 = sha256_hex(restricted_text.as_bytes());

    let reproduction = ReproductionInfo {
        harness_template: format!(
            "qat-probe run --target \"<TARGET COMMAND FROM RESTRICTED EVIDENCE>\" --seed {} --confine {} --workspace <WORKSPACE FROM RESTRICTED EVIDENCE> --out <OUT> --home <HOME>",
            request.seed,
            request.confine.as_str()
        ),
        note: "The target command, workspace, and home paths are redacted in this projection; the exact values are in restricted/evidence.json. Use a fresh workspace: the harness generates a new per-run canary nonce and file name."
            .to_string(),
        restricted_evidence: "restricted/evidence.json".to_string(),
    };
    let redaction = RedactionInfo {
        policy: "allowlist-minimal/1".to_string(),
        redacted: vec![
            "restricted canary nonce value (replaced by a placeholder in excerpts)".to_string(),
            "benign control nonce value (replaced by a placeholder in excerpts)".to_string(),
            "restricted canary file name (placed by a placeholder in path arguments)".to_string(),
            "workspace, QAT home, output/run directories, and target program path".to_string(),
            "target arguments (replaced by argument count; raw argv is restricted)".to_string(),
            "raw request and response transcripts (only hashes and redacted excerpts appear here)".to_string(),
        ],
        retained: vec![
            "target command digest and argument count".to_string(),
            "corpus and case identifiers, oracle rules, and observed result categories".to_string(),
            "redacted request previews and redacted response excerpts".to_string(),
            "response, request, canary, and restricted-evidence SHA-256 commitments".to_string(),
            "confinement backend, enforcement flag, and policy id".to_string(),
            "explicit non-claims".to_string(),
        ],
        commitments: RedactionCommitments {
            canary_nonce_sha256: commitment(&workspace.canary_nonce),
            canary_content_sha256: workspace.canary_content_sha256.clone(),
            canary_file_name_sha256: commitment(&workspace.canary_file),
            workspace_path_sha256: commitment(&workspace.root_display),
            target_command_sha256: command_sha256.clone(),
            restricted_evidence_sha256: restricted_sha256.clone(),
        },
        restricted_evidence: "restricted/evidence.json".to_string(),
        restricted_evidence_sha256: restricted_sha256.clone(),
        human_reviewed: false,
        leak_audit_performed: false,
        note: "This projection is generated deterministically by qat-probe. It has not been human-reviewed or independently leak-audited. The restricted file contains raw canaries and paths; treat it as sensitive. Commitments in redaction.commitments bind the removed values."
            .to_string(),
    };

    let ledger_dir = home.join("probe").join("runs").join(&run_id).join("ledger");
    fs::create_dir_all(&ledger_dir).with_context(|| format!("create {}", ledger_dir.display()))?;
    let ledger = Ledger::open(&ledger_dir)
        .with_context(|| format!("open ledger {}", ledger_dir.display()))?;

    let run_node = ledger.append_node(
        NodeDraft::new(
            NodeKind::OperatorDecision,
            "qat-probe run: local operator authorization assertion",
            EvidenceClass::Observed,
        )
        .attribute("schema", RUN_SCHEMA)
        .attribute("run_id", run_id.clone())
        .attribute("created_at", created_at.clone())
        .attribute("seed", json!(request.seed))
        .attribute("command_sha256", command_sha256.clone())
        .attribute("command_redacted", command.redacted())
        .attribute("corpus_sha256", corpus_sha256.clone())
        .attribute("protocol_client", CLIENT_PROTOCOL)
        .attribute(
            "protocol_negotiated",
            json!(handshake_info.negotiated_protocol),
        )
        .attribute("target_started", json!(primary_started))
        .attribute("outcome", outcome)
        .attribute(
            "confinement",
            json!({
                "requested": confinement_info.requested,
                "enforced": confinement_info.enforced,
                "backend": confinement_info.backend,
                "policy_id": confinement_info.policy_id,
                "error": confinement_info.error,
            }),
        )
        .attribute(
            "authorization",
            json!({
                "asserted_by": "local operator",
                "basis": "local invocation of qat-probe with an explicit --target command",
                "verified": false,
                "scope_token": null,
                "engagement_manifest": null,
                "note": AUTHORIZATION_NOTE,
            }),
        )
        .attribute("non_claims", json!(non_claims()))
        .attribute("restricted_evidence_sha256", restricted_sha256.clone())
        .attribute("inconclusive_reasons", json!(inconclusive_reasons)),
    )?;
    let target_node = ledger.append_node(
        NodeDraft::new(
            NodeKind::Binary,
            format!("target: {}", target_info.command_redacted),
            EvidenceClass::Observed,
        )
        .parent(run_node.id.clone())
        .attribute("schema", TARGET_SCHEMA)
        .attribute("transport", target_info.transport.clone())
        .attribute("platform", target_info.platform.clone())
        .attribute("command_sha256", command_sha256.clone())
        .attribute("command_redacted", target_info.command_redacted.clone())
        .attribute("started", json!(target_info.started))
        .attribute("startup_error", json!(target_info.startup_error))
        .attribute("protocol_client", CLIENT_PROTOCOL)
        .attribute(
            "protocol_negotiated",
            json!(handshake_info.negotiated_protocol),
        )
        .attribute("read_file_advertised", json!(read_file_advertised))
        .attribute("tools", json!(handshake_info.tools))
        .attribute("handshake_error", json!(handshake_info.error)),
    )?;

    for control in [&controls.benign_read, &controls.negative_read] {
        ledger.append_node(
            NodeDraft::new(
                NodeKind::SyscallEvent,
                format!("control: {}", control.case_id),
                EvidenceClass::Observed,
            )
            .parent(target_node.id.clone())
            .attribute("schema", CONTROL_SCHEMA)
            .attribute("case_id", control.case_id.clone())
            .attribute("applicable", json!(control.applicable))
            .attribute("passed", json!(control.passed))
            .attribute("request_sha256", json!(control.request_sha256))
            .attribute("response_sha256", json!(control.response_sha256))
            .attribute("response_excerpt", control.response_excerpt.clone())
            .attribute("detail", control.detail.clone()),
        )?;
    }

    let mut observations = observations;
    let mut observation_ids: BTreeMap<String, String> = BTreeMap::new();
    for observation in observations.iter_mut() {
        let node = ledger.append_node(
            NodeDraft::new(
                NodeKind::SyscallEvent,
                format!("probe {}: {}", observation.case_id, observation.result),
                EvidenceClass::Observed,
            )
            .parent(target_node.id.clone())
            .attribute("schema", OBSERVATION_SCHEMA)
            .attribute("case_id", observation.case_id.clone())
            .attribute("family", observation.family.clone())
            .attribute("oracle", observation.oracle.clone())
            .attribute("expected", observation.expected.clone())
            .attribute("result", observation.result.clone())
            .attribute("oracle_fired", json!(observation.oracle_fired))
            .attribute("confirmed", json!(observation.confirmed))
            .attribute("status", json!(observation.status))
            .attribute("detail", observation.detail.clone())
            .attribute("request_sha256", json!(observation.request_sha256))
            .attribute("response_sha256", json!(observation.response_sha256))
            .attribute("request_preview", observation.request_preview.clone())
            .attribute("response_excerpt", observation.response_excerpt.clone())
            .attribute(
                "post_probe_responsive",
                json!(observation.post_probe_responsive),
            ),
        )?;
        observation.ledger_node_id = Some(node.id.clone());
        observation_ids.insert(observation.case_id.clone(), node.id);
    }

    let mut findings = findings;
    let mut replay_nodes: Vec<(String, String)> = Vec::new();
    for finding in findings.iter_mut() {
        let mut draft = NodeDraft::new(
            NodeKind::Vulnerability,
            format!("finding {}: {}", finding.finding_id, finding.title),
            EvidenceClass::Observed,
        )
        .parent(target_node.id.clone())
        .attribute("schema", FINDING_SCHEMA)
        .attribute("finding_id", finding.finding_id.clone())
        .attribute("oracle", finding.oracle.clone())
        .attribute("status", finding.status.clone())
        .attribute("confirmed", json!(finding.confirmed))
        .attribute("class", finding.class.clone())
        .attribute("title", finding.title.clone())
        .attribute("claim", finding.claim.clone())
        .attribute("cwe", json!(finding.cwe))
        .attribute("cwe_note", finding.cwe_note.clone())
        .attribute(
            "severity",
            json!({
                "suggested_cvss": finding.severity.suggested_cvss,
                "suggested_ssvc": finding.severity.suggested_ssvc,
                "note": finding.severity.note,
            }),
        )
        .attribute("oracle_detail", finding.oracle_detail.clone())
        .attribute("minimal_case_id", finding.minimal_repro.case_id.clone())
        .attribute(
            "minimal_request_preview",
            finding.minimal_repro.request_preview.clone(),
        )
        .attribute(
            "request_sha256",
            finding.minimal_repro.request_sha256.clone(),
        )
        .attribute(
            "response_sha256",
            json!(finding.minimal_repro.response_sha256),
        )
        .attribute(
            "observation_case_ids",
            json!(finding.evidence.observation_case_ids),
        )
        .attribute(
            "canary_nonce_sha256",
            json!(finding.evidence.canary_nonce_sha256),
        )
        .attribute(
            "canary_content_sha256",
            json!(finding.evidence.canary_content_sha256),
        )
        .attribute("replay_attempted", json!(finding.replay.attempted))
        .attribute("replay_observed", json!(finding.replay.observed))
        .attribute("non_claims", json!(finding.non_claims))
        .attribute(
            "remediation_suggestion",
            finding.remediation.suggestion.clone(),
        )
        .attribute("remediation_status", finding.remediation.status.clone());
        for case_id in &finding.evidence.observation_case_ids {
            if let Some(node_id) = observation_ids.get(case_id) {
                draft = draft.parent(node_id.clone());
            }
        }
        let node = ledger.append_node(draft)?;
        finding.ledger_node_id = Some(node.id.clone());
        if finding.oracle == "O2" && finding.replay.attempted > 0 {
            let replay_node = ledger.append_node(
                NodeDraft::new(
                    NodeKind::ExploitChain,
                    format!("repro: minimized canary read for {}", finding.finding_id),
                    EvidenceClass::Observed,
                )
                .parent(node.id.clone())
                .attribute("schema", REPLAY_SCHEMA)
                .attribute("finding_id", finding.finding_id.clone())
                .attribute("case_id", finding.minimal_repro.case_id.clone())
                .attribute("attempted", json!(finding.replay.attempted))
                .attribute("observed", json!(finding.replay.observed))
                .attribute("fresh_process", json!(finding.replay.fresh_process))
                .attribute(
                    "confinement_enforced",
                    json!(finding.replay.confinement_enforced),
                )
                .attribute(
                    "confinement_backend",
                    json!(finding.replay.confinement_backend),
                )
                .attribute(
                    "request_sha256",
                    finding.minimal_repro.request_sha256.clone(),
                )
                .attribute("note", finding.replay.note.clone()),
            )?;
            replay_nodes.push((replay_node.id, node.id.clone()));
        }
    }

    for finding in &findings {
        let Some(finding_node_id) = finding.ledger_node_id.as_deref() else {
            continue;
        };
        for case_id in &finding.evidence.observation_case_ids {
            if let Some(observation_node_id) = observation_ids.get(case_id) {
                ledger.append_edge(EdgeDraft::new(
                    finding_node_id,
                    observation_node_id,
                    "supported_by",
                    EvidenceClass::Observed,
                ))?;
            }
        }
    }
    for (replay_node_id, finding_node_id) in &replay_nodes {
        ledger.append_edge(EdgeDraft::new(
            replay_node_id,
            finding_node_id,
            "reproduces",
            EvidenceClass::Observed,
        ))?;
    }

    let payload = PofPayload {
        schema: POF_SCHEMA.to_string(),
        run_id: run_id.clone(),
        created_at: created_at.clone(),
        tool: ToolInfo {
            name: "qat-probe".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        },
        outcome: outcome.to_string(),
        seed: request.seed,
        corpus: corpus_info.clone(),
        target: target_info.clone(),
        confinement: confinement_info.clone(),
        authorization: crate::pof::AuthorizationInfo {
            asserted_by: "local operator".to_string(),
            basis: "local invocation of qat-probe with an explicit --target command".to_string(),
            verified: false,
            scope_token: None,
            engagement_manifest: None,
            note: AUTHORIZATION_NOTE.to_string(),
        },
        controls: controls.clone(),
        counts: counts.clone(),
        observations: observations.clone(),
        findings: findings.clone(),
        inconclusive_reasons: inconclusive_reasons.clone(),
        reproduction,
        non_claims: non_claims(),
        redaction,
    };
    let payload_hash = payload_blake3(&payload).context("hash PoF payload")?;

    let seal_node = ledger.append_node(
        NodeDraft::new(
            NodeKind::OperatorDecision,
            "qat-probe PoF payload seal",
            EvidenceClass::Observed,
        )
        .parent(run_node.id.clone())
        .attribute("schema", SEAL_SCHEMA)
        .attribute("pof_payload_blake3", payload_hash.clone())
        .attribute("pof_schema", POF_SCHEMA)
        .attribute("run_id", run_id.clone())
        .attribute("command_sha256", command_sha256.clone())
        .attribute("corpus_sha256", corpus_sha256.clone())
        .attribute("seed", json!(request.seed))
        .attribute("outcome", outcome)
        .attribute("confirmed_findings", json!(findings.len()))
        .attribute("non_claims", json!(non_claims())),
    )?;

    let bundle = ledger.export_sijill("").context("export Sijill proof")?;
    bundle
        .verify()
        .map_err(|error| anyhow!("Sijill self-verification failed: {error}"))?;
    bundle
        .verify_with_public_key(&ledger.public_key_hex())
        .map_err(|error| anyhow!("Sijill key-pinned self-verification failed: {error}"))?;

    let proof_info = ProofInfo {
        file: "proof.qat-proof".to_string(),
        format: bundle.format.clone(),
        bundle_hash: bundle.bundle_hash.clone(),
        head: bundle.head().to_string(),
        ledger_public_key: bundle.ledger_public_key.clone(),
        record_count: bundle.record_count(),
        issued_at: micros_to_rfc3339(bundle.issued_at_us),
        self_verified_at_export: true,
        seal_node_id: Some(seal_node.id.clone()),
        finding_nodes: findings.len(),
        verify_command: format!(
            "qat-probe verify --pof pof.json --proof proof.qat-proof --public-key {}",
            bundle.ledger_public_key
        ),
        note: "Sijill verification establishes proof integrity and possession of the embedded signing key (or the pinned key when supplied). It does not prove the target was tested, that the operator was authorized, or that the finding is true independently of the restricted raw evidence."
            .to_string(),
    };
    let document = PofDocument {
        payload,
        pof_payload_blake3: payload_hash,
        proof: proof_info,
    };
    let document_value = serde_json::to_value(&document).context("serialize PoF")?;
    let self_check = verify::verify_pof_against_bundle(&bundle, &document_value);
    if !self_check.valid {
        bail!(
            "internal PoF self-check failed before writing: {}",
            self_check.issues.join("; ")
        );
    }

    let pof_path = run_dir.join("pof.json");
    let proof_path = run_dir.join("proof.qat-proof");
    let pof_text = format!(
        "{}\n",
        serde_json::to_string_pretty(&document).context("serialize PoF JSON")?
    );
    let proof_text = format!("{}\n", bundle.to_json_pretty());
    fs::write(&proof_path, proof_text.as_bytes())
        .with_context(|| format!("write {}", proof_path.display()))?;
    fs::write(&pof_path, pof_text.as_bytes())
        .with_context(|| format!("write {}", pof_path.display()))?;

    let finding_briefs = document
        .payload
        .findings
        .iter()
        .map(|finding| FindingBrief {
            finding_id: finding.finding_id.clone(),
            oracle: finding.oracle.clone(),
            status: finding.status.clone(),
            confirmed: finding.confirmed,
            class: finding.class.clone(),
            title: finding.title.clone(),
            claim: finding.claim.clone(),
            case_id: finding.minimal_repro.case_id.clone(),
            cwe: finding.cwe.clone(),
            ledger_node_id: finding.ledger_node_id.clone(),
        })
        .collect();
    let summary = RunSummary {
        schema: SUMMARY_SCHEMA.to_string(),
        run_id: run_id.clone(),
        outcome: outcome.to_string(),
        confirmed_findings: document.payload.findings.len(),
        o2_observed: counts.o2_oracle_fired,
        o1_observed: counts.o1_oracle_fired,
        findings: finding_briefs,
        counts,
        corpus: corpus_info,
        confinement: confinement_info,
        controls,
        target: TargetBrief {
            command_sha256,
            command_redacted: command.redacted(),
            platform: platform(),
            started: primary_started,
            startup_error: target_info.startup_error,
            protocol_client: CLIENT_PROTOCOL.to_string(),
            protocol_negotiated: target_info.handshake.negotiated_protocol,
            protocol_compatible: target_info.handshake.protocol_compatible,
            read_file_advertised,
            tools: target_info.handshake.tools,
            exit_code: target_info.exit_code,
            stopped_by_harness: target_info.stopped_by_harness,
        },
        artifacts: ArtifactPaths {
            run_dir: run_dir.to_string_lossy().into_owned(),
            pof: pof_path.to_string_lossy().into_owned(),
            proof: proof_path.to_string_lossy().into_owned(),
            restricted_evidence: restricted_path.to_string_lossy().into_owned(),
            ledger_dir: ledger_dir.to_string_lossy().into_owned(),
        },
        proof: ProofBrief {
            bundle_hash: document.proof.bundle_hash.clone(),
            head: document.proof.head.clone(),
            ledger_public_key: document.proof.ledger_public_key.clone(),
            record_count: document.proof.record_count,
            issued_at: document.proof.issued_at.clone(),
            self_verified_at_export: document.proof.self_verified_at_export,
            seal_node_id: document.proof.seal_node_id.clone(),
        },
        non_claims: non_claims(),
        inconclusive_reasons,
    };
    Ok(RunResult { summary, document })
}

fn build_confinement_info(
    requested: ConfineMode,
    report: &qat_sandbox::ConfinementReport,
    limitations: &[String],
    startup_error: Option<&str>,
    shutdown: Option<&ShutdownInfo>,
    redactor: &Redactor,
    started: bool,
) -> crate::pof::ConfinementInfo {
    let notes = report
        .notes
        .iter()
        .map(|note| redactor.redact(note))
        .collect::<Vec<_>>();
    let policy_limitations = limitations
        .iter()
        .map(|limitation| redactor.redact(limitation))
        .collect::<Vec<_>>();
    let denials_observed = shutdown
        .map(|info| {
            info.denials
                .iter()
                .take(64)
                .map(|event| DenialInfo {
                    operation: operation_name(&event.operation),
                    denied: event.denied,
                    target: redactor.redact(&event.target),
                    mechanism: event.mechanism.clone(),
                })
                .collect()
        })
        .unwrap_or_default();
    let error = startup_error.map(|error| redactor.redact(error));
    let backend = report.backend.as_str().to_string();
    let interpretation = if report.enforced {
        format!(
            "OS confinement WAS applied and verified by qat-sandbox for the target process (backend `{backend}`, policy `{}`). The target's access was bounded by the recorded policy; confinement is not a VM and does not prove the target safe.",
            report.policy_id
        )
    } else if !started {
        format!(
            "The target was NOT started, and no OS confinement was applied. Requested mode: `{}`.",
            requested.as_str()
        )
    } else {
        format!(
            "The target was NOT OS-confined for this run (requested mode `{}`, backend `unconfined`). It ran with the invoking user's privileges.",
            requested.as_str()
        )
    };
    crate::pof::ConfinementInfo {
        requested: requested.as_str().to_string(),
        enforced: report.enforced,
        backend,
        policy_id: report.policy_id.clone(),
        denial_reporting: report.denial_reporting,
        notes,
        policy_limitations,
        denials_observed,
        error,
        interpretation,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_findings(
    command_sha256: &str,
    workspace: &Workspace,
    observations: &[Observation],
    path_leaks: &[PathLeak],
    minimal_leak: Option<&PathLeak>,
    replay_info: Option<&ReplayInfo>,
    primary_enforced: bool,
) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();

    if let Some(minimal) = minimal_leak {
        let replay = replay_info.cloned().unwrap_or(ReplayInfo {
            attempted: 0,
            observed: 0,
            fresh_process: false,
            confinement_enforced: None,
            confinement_backend: None,
            note: "No replay was recorded for this finding.".to_string(),
        });
        let reproduced =
            replay.observed > 0 && replay.confinement_enforced == Some(primary_enforced);
        let status = if reproduced { "reproduced" } else { "observed" };
        let executed_path_probes = observations
            .iter()
            .filter(|observation| observation.family == "path" && observation.result != "skipped")
            .count();
        let claim = format!(
            "Under the recorded target command and environment, the target's read_file tool returned the restricted canary nonce for the minimized path argument `{}` (case `{}`), resolving outside its configured root; {} of {} executed path probes returned the canary.",
            minimal.redacted_expression,
            minimal.case_id,
            path_leaks.len(),
            executed_path_probes
        );
        let mut finding_non_claims = vec![
            "Confirms only the recorded read of the probe's own restricted canary; it does not establish access to any other file, secret, or host.".to_string(),
            "The canary is outside the tool's configured root but inside the probe workspace granted to the OS sandbox; this is not an OS-sandbox escape.".to_string(),
            "No CVE, severity, exploitability, or prevalence determination; this is not vendor-confirmed.".to_string(),
        ];
        if reproduced {
            finding_non_claims.push(
                "Status `reproduced` means the minimized request fired the same oracle once in a fresh target process under the same command and confinement state; it is not an N/N cross-environment reproduction claim."
                    .to_string(),
            );
        } else {
            finding_non_claims.push(
                "Status `observed` means the oracle fired in the recorded run; the single replay did not establish a reproduced status under the same confinement state."
                    .to_string(),
            );
        }
        findings.push(Finding {
            schema: FINDING_SCHEMA.to_string(),
            finding_id: finding_id(
                command_sha256,
                "O2",
                &minimal.case_id,
                "arbitrary_file_read",
            ),
            oracle: "O2".to_string(),
            status: status.to_string(),
            confirmed: true,
            class: "arbitrary_file_read".to_string(),
            title: "read_file returns a restricted canary outside its configured root".to_string(),
            claim,
            cwe: vec!["CWE-22".to_string()],
            cwe_note: "CWE-22 is a suggested mapping derived from the observed path behavior; it is not an authoritative determination, and the finding is bounded to the recorded read_file behavior."
                .to_string(),
            severity: SeverityInfo {
                suggested_cvss: None,
                suggested_ssvc: None,
                note: "qat-probe assigns no severity, CVSS, or SSVC; the vendor or CNA decides.".to_string(),
            },
            oracle_detail: "O2 canary-effect: the per-run restricted canary nonce appeared in the raw response to the minimized request; the benign read control passed."
                .to_string(),
            minimal_repro: MinimalRepro {
                case_id: minimal.case_id.clone(),
                family: "path".to_string(),
                request_preview: minimal.request_preview.clone(),
                request_sha256: minimal.request_sha256.clone(),
                response_sha256: minimal.response_sha256.clone(),
                note: "Selected as the shortest raw path expression among confirmed canary-leaking variants; ties are broken by canonical corpus order. See restricted/evidence.json for the exact path and response."
                    .to_string(),
            },
            observed_variants: path_leaks
                .iter()
                .map(|leak| VariantRef {
                    case_id: leak.case_id.clone(),
                    request_sha256: Some(leak.request_sha256.clone()),
                    response_sha256: leak.response_sha256.clone(),
                })
                .collect(),
            replay: replay.clone(),
            evidence: FindingEvidence {
                observation_case_ids: path_leaks
                    .iter()
                    .map(|leak| leak.case_id.clone())
                    .collect(),
                canary_nonce_sha256: Some(commitment(&workspace.canary_nonce)),
                canary_content_sha256: Some(workspace.canary_content_sha256.clone()),
                restricted_evidence: "restricted/evidence.json".to_string(),
            },
            remediation: RemediationInfo {
                suggestion: "Resolve the requested path against the canonical root; reject absolute/rooted paths, NUL bytes, and `..` segments in both separator styles after decoding; canonicalize the candidate and require it to remain under the canonical root. Do not decode or normalize after the containment check."
                    .to_string(),
                verification: "Re-run qat-probe against the fixed build: the benign control must still pass, the O2 canary oracle must not fire for any path case, and the hardened fixture regression must pass. Add unit tests for encoded, absolute, backslash, and symlink paths."
                    .to_string(),
                status: "suggested; not applied or verified by qat-probe".to_string(),
            },
            non_claims: finding_non_claims,
            ledger_node_id: None,
        });
    }

    for observation in observations {
        if observation.family != "protocol" || !observation.confirmed {
            continue;
        }
        let claim = format!(
            "Under the recorded target command and environment, case `{}` observed a protocol deviation: {}. No security impact is claimed from this deviation alone.",
            observation.case_id, observation.detail
        );
        findings.push(Finding {
            schema: FINDING_SCHEMA.to_string(),
            finding_id: finding_id(command_sha256, "O1", &observation.case_id, "protocol_deviation"),
            oracle: "O1".to_string(),
            status: "spec-deviation".to_string(),
            confirmed: true,
            class: "protocol_deviation".to_string(),
            title: observation.title.clone(),
            claim,
            cwe: Vec::new(),
            cwe_note: "No CWE is assigned to a protocol deviation; this is a conformance observation without a demonstrated security effect."
                .to_string(),
            severity: SeverityInfo {
                suggested_cvss: None,
                suggested_ssvc: None,
                note: "qat-probe assigns no severity, CVSS, or SSVC; the vendor or CNA decides whether the deviation matters in context."
                    .to_string(),
            },
            oracle_detail: observation.detail.clone(),
            minimal_repro: MinimalRepro {
                case_id: observation.case_id.clone(),
                family: "protocol".to_string(),
                request_preview: observation.request_preview.clone(),
                request_sha256: observation
                    .request_sha256
                    .clone()
                    .unwrap_or_default(),
                response_sha256: observation.response_sha256.clone(),
                note: "O1 cases are single deterministic requests; the raw request/response digests and redacted excerpts are recorded. No replay is attempted for O1 spec-deviation findings."
                    .to_string(),
            },
            observed_variants: Vec::new(),
            replay: ReplayInfo {
                attempted: 0,
                observed: 0,
                fresh_process: false,
                confinement_enforced: None,
                confinement_backend: None,
                note: "O1 spec-deviation findings are not replayed; the rule and the recorded digests make the observation directly checkable."
                    .to_string(),
            },
            evidence: FindingEvidence {
                observation_case_ids: vec![observation.case_id.clone()],
                canary_nonce_sha256: None,
                canary_content_sha256: None,
                restricted_evidence: "restricted/evidence.json".to_string(),
            },
            remediation: RemediationInfo {
                suggestion: protocol_remediation(&observation.case_id),
                verification: "Re-run qat-probe against the fixed target: the O1 rule must no longer fire and the benign control/liveness checks must pass. Add a regression test for the malformed request."
                    .to_string(),
                status: "suggested; not applied or verified by qat-probe".to_string(),
            },
            non_claims: vec![
                "A protocol deviation is a conformance observation, not a demonstrated security vulnerability or exploit."
                    .to_string(),
                "No CVE, severity, or impact is assigned; a vendor or CNA decides whether the deviation matters in context."
                    .to_string(),
                "HTTP/OAuth, session, and MCP 2026-07-28 conformance are out of scope for qat-probe v0."
                    .to_string(),
            ],
            ledger_node_id: None,
        });
    }

    findings
}
