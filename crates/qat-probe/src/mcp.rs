//! Minimal newline-delimited JSON-RPC/MCP client over stdio.
//!
//! The client is deliberately a raw wire client: it does not use an MCP SDK
//! that might normalise malformed messages, and it never lets the target see
//! a shell. Frames are read on a background thread under a hard byte bound so
//! a hostile or broken target cannot block the harness indefinitely.

use std::ffi::OsString;
use std::io::{BufReader, Read, Write};
use std::path::Path;
use std::process::{ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use qat_sandbox::{
    ConfinementReport, DenialEvent, GrantScope, Requirement, SandboxPolicy, SpawnSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::command::TargetCommand;
use crate::util::read_line_limited;

/// MCP protocol revision spoken by the client profile.
pub const CLIENT_PROTOCOL: &str = "2025-06-18";
/// Client profile name recorded in the PoF.
pub const CLIENT_PROFILE: &str = "mcp-stdio-initialize/1";
/// Maximum response frame the client will keep in memory.
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum stderr bytes kept in restricted evidence.
pub const MAX_STDERR_BYTES: u64 = 1_048_576;

/// How `--confine` was requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfineMode {
    /// Apply OS confinement when the host supports it; otherwise run
    /// unconfined and report that fact.
    Auto,
    /// Refuse to start the target unless a confinement backend is applied.
    Required,
    /// Run without OS confinement.
    Off,
}

impl ConfineMode {
    /// Stable lowercase name used in the PoF and CLI.
    pub const fn as_str(self) -> &'static str {
        match self {
            ConfineMode::Auto => "auto",
            ConfineMode::Required => "required",
            ConfineMode::Off => "off",
        }
    }
}

enum Frame {
    Line { bytes: Vec<u8>, overflow: bool },
    Closed,
    Error(String),
}

enum ChildKind {
    Plain(std::process::Child),
    Confined(qat_sandbox::SandboxedChild),
}

impl ChildKind {
    fn kill(&mut self) -> std::io::Result<()> {
        match self {
            ChildKind::Plain(child) => child.kill(),
            ChildKind::Confined(child) => child.kill(),
        }
    }

    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        match self {
            ChildKind::Plain(child) => child.try_wait(),
            ChildKind::Confined(child) => child.try_wait(),
        }
    }

    fn wait(&mut self) -> std::io::Result<ExitStatus> {
        match self {
            ChildKind::Plain(child) => child.wait(),
            ChildKind::Confined(child) => child.wait(),
        }
    }

    fn drain_denials(&mut self) -> Vec<DenialEvent> {
        match self {
            ChildKind::Plain(_) => Vec::new(),
            ChildKind::Confined(child) => child.drain_events(),
        }
    }
}

/// One request/response exchange, with raw wire bytes retained for restricted
/// evidence and hashing.
#[derive(Debug, Clone)]
pub struct Exchange {
    /// Exact bytes written to the target's stdin (including `\n`).
    pub request: Vec<u8>,
    /// Exact response bytes read (including `\n`), when one was read.
    pub response: Option<Vec<u8>>,
    /// Parsed JSON response, when it parsed.
    pub parsed: Option<Value>,
    /// Response `id`, when present.
    pub response_id: Option<Value>,
    /// Whether the response id matched the expected request id (when known).
    pub id_matches: Option<bool>,
    /// Parse/reader/send error text.
    pub parse_error: Option<String>,
    /// Request send failed before a response could be read.
    pub send_error: Option<String>,
    /// No response arrived before the timeout.
    pub timed_out: bool,
    /// The target's stdout closed before a response arrived.
    pub closed: bool,
    /// Wall-clock duration of the exchange in milliseconds.
    pub elapsed_ms: u64,
}

impl Exchange {
    /// The response rendered as lossy UTF-8 (restricted evidence only).
    pub fn response_text(&self) -> String {
        self.response
            .as_deref()
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .unwrap_or_default()
    }

    /// True when the client received any response frame.
    pub fn has_response(&self) -> bool {
        self.response.is_some()
    }
}

/// What the harness learned about starting/confining the target.
pub struct TargetStart {
    /// Live session, or `None` when the target never started.
    pub session: Option<TargetSession>,
    /// Requested confinement mode.
    pub requested: ConfineMode,
    /// What qat-sandbox reported (or an honest unconfined report).
    pub confinement: ConfinementReport,
    /// Policy limitations reported by qat-sandbox.
    pub policy_limitations: Vec<String>,
    /// Error text when the target did not start.
    pub error: Option<String>,
}

/// Shutdown facts for the primary or replay target process.
#[derive(Debug, Clone, Default)]
pub struct ShutdownInfo {
    /// Exit code, when the process exited normally.
    pub exit_code: Option<i32>,
    /// True when the harness had to kill the process after the grace period.
    pub killed_by_harness: bool,
    /// Captured stderr (restricted; may contain sensitive data).
    pub stderr: String,
    /// Denial/allow events reported by the confinement backend.
    pub denials: Vec<DenialEvent>,
}

/// A running target with framed stdio.
pub struct TargetSession {
    child: ChildKind,
    stdin: Option<ChildStdin>,
    frames: Receiver<Frame>,
    stderr: Arc<Mutex<Vec<u8>>>,
    stderr_thread: Option<JoinHandle<()>>,
    next_id: u64,
    closed: bool,
    confinement: ConfinementReport,
    requested: ConfineMode,
}

impl TargetSession {
    /// Allocate the next deterministic JSON-RPC id.
    pub fn allocate_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// True when stdout has closed or stdin is unusable.
    pub fn is_closed(&self) -> bool {
        self.closed || self.stdin.is_none()
    }

    /// The confinement report for this child.
    pub fn confinement(&self) -> &ConfinementReport {
        &self.confinement
    }

    /// The requested confinement mode for this child.
    pub fn requested(&self) -> ConfineMode {
        self.requested
    }

    /// Build and send a JSON-RPC request, then wait for a response.
    pub fn call(&mut self, id: u64, method: &str, params: Value, timeout: Duration) -> Exchange {
        let value = if params.is_null() {
            json!({ "jsonrpc": "2.0", "id": id, "method": method })
        } else {
            json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
        };
        let mut raw = serde_json::to_vec(&value).expect("request is serialisable");
        raw.push(b'\n');
        self.exchange_raw(raw, Some(id), timeout)
    }

    /// Send a raw frame (a newline is appended when missing) and read one
    /// response. `expected_id = None` returns the first response-shaped frame
    /// regardless of id (used by the id-echo probe).
    pub fn exchange_raw(
        &mut self,
        mut request: Vec<u8>,
        expected_id: Option<u64>,
        timeout: Duration,
    ) -> Exchange {
        if !request.ends_with(b"\n") {
            request.push(b'\n');
        }
        let started = Instant::now();
        let send_error = match self.stdin.as_mut() {
            Some(stdin) => match stdin.write_all(&request).and_then(|_| stdin.flush()) {
                Ok(()) => None,
                Err(error) => {
                    self.closed = true;
                    Some(format!("send failed: {error}"))
                }
            },
            None => {
                self.closed = true;
                Some("target stdin is closed".to_string())
            }
        };
        if let Some(error) = send_error {
            return Exchange {
                request,
                response: None,
                parsed: None,
                response_id: None,
                id_matches: None,
                parse_error: Some(error.clone()),
                send_error: Some(error),
                timed_out: false,
                closed: true,
                elapsed_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
            };
        }

        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Exchange {
                    request,
                    response: None,
                    parsed: None,
                    response_id: None,
                    id_matches: None,
                    parse_error: None,
                    send_error: None,
                    timed_out: true,
                    closed: self.closed,
                    elapsed_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
                };
            }
            match self.frames.recv_timeout(remaining) {
                Ok(Frame::Line { bytes, overflow }) => {
                    let elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
                    if overflow {
                        return Exchange {
                            request,
                            response: Some(bytes),
                            parsed: None,
                            response_id: None,
                            id_matches: None,
                            parse_error: Some(format!(
                                "response frame exceeded {MAX_RESPONSE_BYTES} bytes"
                            )),
                            send_error: None,
                            timed_out: false,
                            closed: false,
                            elapsed_ms,
                        };
                    }
                    let trimmed = trim_frame(&bytes);
                    let parsed: Result<Value, _> = serde_json::from_slice(trimmed);
                    match parsed {
                        Err(error) => {
                            return Exchange {
                                request,
                                response: Some(bytes),
                                parsed: None,
                                response_id: None,
                                id_matches: None,
                                parse_error: Some(format!("response was not valid JSON: {error}")),
                                send_error: None,
                                timed_out: false,
                                closed: false,
                                elapsed_ms,
                            };
                        }
                        Ok(value) => {
                            let is_notification = value.get("method").is_some()
                                && value.get("id").is_none()
                                && value.get("result").is_none()
                                && value.get("error").is_none();
                            let looks_like_response = value.get("result").is_some()
                                || value.get("error").is_some()
                                || (value.is_object() && value.get("method").is_none());
                            if is_notification || !looks_like_response {
                                // Server-initiated notification or malformed
                                // notification: skip and keep waiting for the
                                // response to our request.
                                continue;
                            }
                            let response_id = value.get("id").cloned();
                            let id_matches = expected_id.map(|expected| {
                                response_id.as_ref().and_then(Value::as_u64) == Some(expected)
                            });
                            return Exchange {
                                request,
                                response: Some(bytes),
                                parsed: Some(value),
                                response_id,
                                id_matches,
                                parse_error: None,
                                send_error: None,
                                timed_out: false,
                                closed: false,
                                elapsed_ms,
                            };
                        }
                    }
                }
                Ok(Frame::Closed) => {
                    self.closed = true;
                    return Exchange {
                        request,
                        response: None,
                        parsed: None,
                        response_id: None,
                        id_matches: None,
                        parse_error: None,
                        send_error: None,
                        timed_out: false,
                        closed: true,
                        elapsed_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
                    };
                }
                Ok(Frame::Error(error)) => {
                    return Exchange {
                        request,
                        response: None,
                        parsed: None,
                        response_id: None,
                        id_matches: None,
                        parse_error: Some(format!("stdout reader failed: {error}")),
                        send_error: None,
                        timed_out: false,
                        closed: false,
                        elapsed_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
                    };
                }
                Err(RecvTimeoutError::Timeout) => {
                    return Exchange {
                        request,
                        response: None,
                        parsed: None,
                        response_id: None,
                        id_matches: None,
                        parse_error: None,
                        send_error: None,
                        timed_out: true,
                        closed: self.closed,
                        elapsed_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
                    };
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.closed = true;
                    return Exchange {
                        request,
                        response: None,
                        parsed: None,
                        response_id: None,
                        id_matches: None,
                        parse_error: None,
                        send_error: None,
                        timed_out: false,
                        closed: true,
                        elapsed_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
                    };
                }
            }
        }
    }

    /// Send a JSON-RPC notification (no id, no response expected) and return
    /// the exact bytes written. Used for `notifications/initialized`.
    pub fn send_notification(&mut self, method: &str) -> Result<Vec<u8>, String> {
        let value = json!({ "jsonrpc": "2.0", "method": method });
        let mut raw = serde_json::to_vec(&value).expect("notification is serialisable");
        raw.push(b'\n');
        match self.stdin.as_mut() {
            Some(stdin) => stdin
                .write_all(&raw)
                .and_then(|_| stdin.flush())
                .map_err(|error| format!("send failed: {error}"))?,
            None => return Err("target stdin is closed".to_string()),
        }
        Ok(raw)
    }

    /// Close stdin, give the target a short grace period, then kill if needed.
    pub fn shutdown(&mut self, grace: Duration) -> ShutdownInfo {
        self.stdin.take();
        let started = Instant::now();
        let mut status: Option<ExitStatus> = None;
        loop {
            match self.child.try_wait() {
                Ok(Some(exit)) => {
                    status = Some(exit);
                    break;
                }
                Ok(None) => {
                    if started.elapsed() >= grace {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        let mut killed_by_harness = false;
        if status.is_none() {
            let _ = self.child.kill();
            status = self.child.wait().ok();
            killed_by_harness = true;
        }
        let stderr = match self.stderr_thread.take() {
            Some(handle) => {
                let _ = handle.join();
                self.stderr
                    .lock()
                    .map(|guard| guard.clone())
                    .unwrap_or_default()
            }
            None => Vec::new(),
        };
        let denials = self.child.drain_denials();
        ShutdownInfo {
            exit_code: status.and_then(|exit| exit.code()),
            killed_by_harness,
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            denials,
        }
    }
}

impl Drop for TargetSession {
    fn drop(&mut self) {
        self.stdin.take();
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

fn trim_frame(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    &bytes[..end]
}

fn spawn_reader(stdout: ChildStdout) -> Receiver<Frame> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            match read_line_limited(&mut reader, MAX_RESPONSE_BYTES) {
                Ok(Some((bytes, overflow))) => {
                    if sender.send(Frame::Line { bytes, overflow }).is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = sender.send(Frame::Closed);
                    break;
                }
                Err(error) => {
                    let _ = sender.send(Frame::Error(error.to_string()));
                    break;
                }
            }
        }
    });
    receiver
}

fn spawn_stderr(stderr: ChildStderr) -> (Arc<Mutex<Vec<u8>>>, JoinHandle<()>) {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let clone = Arc::clone(&buffer);
    let handle = thread::spawn(move || {
        let mut limited = stderr.take(MAX_STDERR_BYTES);
        let mut collected = Vec::new();
        let _ = limited.read_to_end(&mut collected);
        if let Ok(mut guard) = clone.lock() {
            *guard = collected;
        }
    });
    (buffer, handle)
}

fn build_session(
    child: ChildKind,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    confinement: ConfinementReport,
    requested: ConfineMode,
) -> Result<TargetSession, String> {
    let (Some(stdin), Some(stdout), Some(stderr)) = (stdin, stdout, stderr) else {
        return Err("target started but its stdio pipes were unavailable".to_string());
    };
    let frames = spawn_reader(stdout);
    let (stderr, stderr_thread) = spawn_stderr(stderr);
    Ok(TargetSession {
        child,
        stdin: Some(stdin),
        frames,
        stderr,
        stderr_thread: Some(stderr_thread),
        next_id: 0,
        closed: false,
        confinement,
        requested,
    })
}

/// Start the target, applying qat-sandbox confinement when requested and
/// available. Never panics and never silently upgrades an unconfined run to a
/// confined claim: the returned [`ConfinementReport`] is what qat-sandbox
/// reported for this child.
pub fn start_target(
    command: &TargetCommand,
    workspace: &Path,
    home: &Path,
    confine: ConfineMode,
) -> TargetStart {
    if confine == ConfineMode::Off {
        let report = ConfinementReport::unconfined(
            "confine-off",
            "OS confinement was explicitly disabled by --confine off; the target runs with the invoking user's privileges.",
        );
        let limitations = vec![
            "No OS confinement was applied. The target runs with the invoking user's privileges and can access anything that user can access."
                .to_string(),
        ];
        let mut process = Command::new(&command.program);
        process
            .args(&command.args)
            .current_dir(workspace)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_remove("QAT_HOME");
        match process.spawn() {
            Ok(mut child) => {
                let stdin = child.stdin.take();
                let stdout = child.stdout.take();
                let stderr = child.stderr.take();
                match build_session(
                    ChildKind::Plain(child),
                    stdin,
                    stdout,
                    stderr,
                    report.clone(),
                    confine,
                ) {
                    Ok(session) => TargetStart {
                        session: Some(session),
                        requested: confine,
                        confinement: report,
                        policy_limitations: limitations,
                        error: None,
                    },
                    Err(error) => TargetStart {
                        session: None,
                        requested: confine,
                        confinement: report,
                        policy_limitations: limitations,
                        error: Some(error),
                    },
                }
            }
            Err(error) => TargetStart {
                session: None,
                requested: confine,
                confinement: report,
                policy_limitations: limitations,
                error: Some(format!(
                    "failed to start target `{}`: {error}",
                    command.redacted()
                )),
            },
        }
    } else {
        let scope = GrantScope {
            allowed_operations: vec!["read".to_string(), "list".to_string()],
            allowed_domains: Vec::new(),
            allowed_cidrs: Vec::new(),
        };
        let program: OsString = OsString::from(command.program.clone());
        let args: Vec<OsString> = command.args.iter().map(OsString::from).collect();
        let mut policy = match SandboxPolicy::derive(workspace, Some(&scope), &program, &args) {
            Ok(policy) => policy,
            Err(error) => {
                let report = ConfinementReport::unconfined(
                    "policy-error",
                    format!("could not derive a sandbox policy: {error}"),
                );
                return TargetStart {
                    session: None,
                    requested: confine,
                    confinement: report,
                    policy_limitations: vec![
                        "No OS confinement was applied because the policy could not be derived."
                            .to_string(),
                    ],
                    error: Some(format!("sandbox policy error: {error}")),
                };
            }
        };
        if let Ok(home_canonical) = std::fs::canonicalize(home) {
            if !policy
                .hidden_paths
                .iter()
                .any(|path| path == &home_canonical)
            {
                policy.hidden_paths.push(home_canonical);
            }
        }
        let limitations = policy.limitations.clone();
        let policy_id = policy.policy_id();
        let mut spec = SpawnSpec::new(program, &args, policy);
        spec.cwd = Some(workspace.to_path_buf());
        spec.requirement = if confine == ConfineMode::Required {
            Requirement::Required
        } else {
            Requirement::BestEffort
        };
        spec.prefer_bpf = false;
        match qat_sandbox::spawn(&spec) {
            Ok(mut child) => {
                let report = child.report().clone();
                let stdin = child.take_stdin();
                let stdout = child.take_stdout();
                let stderr = child.take_stderr();
                match build_session(
                    ChildKind::Confined(child),
                    stdin,
                    stdout,
                    stderr,
                    report.clone(),
                    confine,
                ) {
                    Ok(session) => TargetStart {
                        session: Some(session),
                        requested: confine,
                        confinement: report,
                        policy_limitations: limitations,
                        error: None,
                    },
                    Err(error) => TargetStart {
                        session: None,
                        requested: confine,
                        confinement: report,
                        policy_limitations: limitations,
                        error: Some(error),
                    },
                }
            }
            Err(error) => {
                let report = ConfinementReport::unconfined(
                    &policy_id,
                    format!(
                        "{} confinement was requested but could not be applied; the target was not started: {error}",
                        confine.as_str()
                    ),
                );
                TargetStart {
                    session: None,
                    requested: confine,
                    confinement: report,
                    policy_limitations: limitations,
                    error: Some(format!(
                        "{} confinement could not be applied; target not started: {error}",
                        confine.as_str()
                    )),
                }
            }
        }
    }
}
