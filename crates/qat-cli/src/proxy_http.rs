//! `qat proxy-http` — the same MCP `tools/call` gate as `qat proxy`, in front
//! of a server reached over HTTP.
//!
//! The agent still speaks newline-delimited JSON-RPC on this process's stdio.
//! Each message is screened with [`crate::proxy::screen_message`]. Allowed
//! messages are POSTed to the upstream MCP endpoint. Blocked `tools/call`
//! requests never leave this process. Decisions and tool results are appended
//! through the same ledger helpers the stdio proxy uses, and `--proof-out`
//! writes the same offline-verifiable proof.
//!
//! Transport behaviour follows the MCP Streamable HTTP binding:
//!
//! * Protocol revision 2026-07-28: POST each JSON-RPC request or notification
//!   to one endpoint; accept `application/json` or a request-scoped
//!   `text/event-stream` response; send `MCP-Protocol-Version`, `Mcp-Method`
//!   and, for `tools/call`, `Mcp-Name`. This revision has no GET stream and
//!   no `Mcp-Session-Id`.
//! * Revisions 2025-03-26 through 2025-11-25: the same POST endpoint, plus an
//!   optional `Mcp-Session-Id` assigned by the server, an optional GET stream
//!   for server messages, and HTTP DELETE to end the session. A GET that
//!   returns 405 is treated as "no standalone stream".
//!
//! What this command does not do:
//!
//! * It does not listen as an HTTP server. A client that can only be
//!   configured with a URL is not wrapped by this command.
//! * It does not implement the deprecated 2024-11-05 HTTP+SSE transport.
//! * It does not perform OAuth. Static `--header` values are forwarded.
//! * It does not open a GET stream for protocol version 2026-07-28.
//! * Server-initiated JSON-RPC requests on a legacy GET or SSE stream are
//!   relayed to the agent and are not judged by the `tools/call` gate. The
//!   agent's JSON-RPC reply is POSTed back upstream. The gate judges client
//!   `tools/call` requests.
//! * On protocol 2026-07-28, `tools/call` mirrors `x-mcp-header` arguments
//!   into `Mcp-Param-*` headers. A tool whose annotation is invalid is
//!   removed from the `tools/list` result this process relays.
//! * Ledger records reuse [`crate::proxy::append_decision_record`], whose
//!   intercept label is still the stdio gate's label. The decision itself is
//!   the same gate.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use clap::Args;
use qat_core_lib::QatRuntime;
use reqwest::blocking::Client;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, CONTENT_TYPE};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::proxy::{
    append_decision_record, append_tool_result_record, load_scope_grant, screen_message,
    write_and_verify_proof, Gate, ProxyReport, Screen,
};

/// Protocol version this command speaks when the client has not named one.
pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-11-25";

/// Arguments for `qat proxy-http`.
#[derive(Debug, Args, Clone)]
pub struct ProxyHttpArgs {
    /// Upstream MCP endpoint, for example `http://127.0.0.1:3000/mcp`.
    #[arg(long, value_name = "URL")]
    pub url: String,
    /// Build the in-memory workspace policy (read/list/recon, localhost only).
    #[arg(long)]
    pub auto_scope: bool,
    /// Workspace root for file-path containment (default: current directory).
    #[arg(long, value_name = "DIR")]
    pub workspace: Option<PathBuf>,
    /// QAT home for the signed ledger, keys and proofs (default: QAT_HOME or ~/.qat).
    #[arg(long, value_name = "DIR", env = "QAT_HOME")]
    pub home: Option<PathBuf>,
    /// Write a signed `.qat-proof` for this session to FILE at exit.
    #[arg(long, value_name = "FILE")]
    pub proof_out: Option<PathBuf>,
    /// Inline qat-brain scope grant JSON. Overrides `--auto-scope`.
    #[arg(long, value_name = "FILE")]
    pub scope_grant: Option<PathBuf>,
    /// Extra request header, `Name: Value`. Repeatable. Not written to the ledger.
    #[arg(long = "header", value_name = "HEADER")]
    pub headers: Vec<String>,
    /// Protocol version sent when a request does not already carry one.
    #[arg(long, value_name = "VERSION", default_value = DEFAULT_PROTOCOL_VERSION)]
    pub protocol_version: String,
}

/// Run the HTTP MCP gate until the agent closes stdin.
pub fn run_proxy_http(args: &ProxyHttpArgs) -> Result<ProxyReport> {
    if !(args.url.starts_with("https://") || args.url.starts_with("http://")) {
        bail!("--url must be an http:// or https:// MCP endpoint");
    }
    let workspace = match &args.workspace {
        Some(path) => path.clone(),
        None => std::env::current_dir().context("resolving the current directory as workspace")?,
    };
    let home = args.home.clone().unwrap_or_else(qat_core_lib::data_dir);
    let gate = if let Some(path) = &args.scope_grant {
        Gate::with_scope(&workspace, load_scope_grant(path)?)?
    } else if args.auto_scope {
        Gate::auto(&workspace)?
    } else {
        Gate::deny_all(&workspace)?
    };
    let runtime = QatRuntime::open(&home)
        .map_err(|error| anyhow!("opening QAT home {}: {error}", home.display()))?;
    let session_id = Uuid::new_v4().to_string();
    let client = Client::builder()
        .timeout(Duration::from_secs(120))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("building the HTTP client")?;
    let extra_headers = parse_headers(&args.headers)?;

    let mut upstream = Upstream {
        client,
        url: args.url.clone(),
        extra_headers,
        protocol_version: args.protocol_version.clone(),
        session_id: None,
        modern: args.protocol_version.as_str() >= "2026-07-28",
        tool_headers: HashMap::new(),
    };

    let stop = Arc::new(AtomicBool::new(false));
    let session_slot = Arc::new(Mutex::new(None::<String>));
    let mut get_thread = None;

    let mut decisions = 0usize;
    let mut allowed = 0usize;
    let mut blocked = 0usize;
    let mut other_blocked = 0usize;
    let mut ledger_index = 0usize;
    let mut result_records = 0usize;
    let mut last_node: Option<String> = None;
    let mut fatal: Option<anyhow::Error> = None;

    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) => {
                fatal = Some(anyhow!("reading agent stdin: {error}"));
                break;
            }
        }
        if line.trim().is_empty() {
            continue;
        }
        let parsed: Value = match serde_json::from_str(line.trim()) {
            Ok(value) => value,
            Err(error) => {
                let response = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("QAT blocked: malformed JSON-RPC line — {error}")
                    }
                });
                write_json_line(&response);
                continue;
            }
        };

        if is_client_response(&parsed) {
            match upstream.post(&parsed) {
                Ok(_) => {
                    if let Ok(mut slot) = session_slot.lock() {
                        *slot = upstream.session_id.clone();
                    }
                }
                Err(error) => {
                    eprintln!("qat proxy-http: upstream response POST failed — {error:#}");
                    if fatal.is_none() {
                        fatal = Some(error);
                    }
                    break;
                }
            }
            continue;
        }

        match screen_message(&gate, &parsed) {
            Screen::Blocked {
                outcome,
                response,
                note,
            } => {
                ledger_index += 1;
                let is_tool_call = parsed
                    .get("method")
                    .and_then(Value::as_str)
                    .is_some_and(|method| method.trim().eq_ignore_ascii_case("tools/call"));
                match append_decision_record(
                    &runtime,
                    &session_id,
                    ledger_index,
                    &outcome,
                    last_node.as_deref(),
                    None,
                ) {
                    Ok(node) => last_node = Some(node.id),
                    Err(error) => {
                        write_json_line(
                            &outcome.rpc_error(&parsed.get("id").cloned().unwrap_or(Value::Null)),
                        );
                        fatal = Some(error);
                        break;
                    }
                }
                if is_tool_call {
                    decisions += 1;
                    blocked += 1;
                } else {
                    other_blocked += 1;
                }
                write_json_line(&response);
                eprintln!("qat proxy-http: {note}");
            }
            Screen::Forward(outcome) => {
                if let Some(outcome) = outcome.as_ref() {
                    ledger_index += 1;
                    decisions += 1;
                    match append_decision_record(
                        &runtime,
                        &session_id,
                        ledger_index,
                        outcome,
                        last_node.as_deref(),
                        None,
                    ) {
                        Ok(node) => last_node = Some(node.id),
                        Err(error) => {
                            write_json_line(
                                &outcome
                                    .rpc_error(&parsed.get("id").cloned().unwrap_or(Value::Null)),
                            );
                            fatal = Some(error);
                            break;
                        }
                    }
                    allowed += 1;
                }
                match upstream.post(&parsed) {
                    Ok(messages) => {
                        if let Ok(mut slot) = session_slot.lock() {
                            *slot = upstream.session_id.clone();
                        }
                        if get_thread.is_none() && !upstream.modern {
                            get_thread = Some(spawn_legacy_get_stream(
                                upstream.clone_for_thread(),
                                Arc::clone(&session_slot),
                                Arc::clone(&stop),
                            ));
                        }
                        let mut messages = messages;
                        if parsed.get("method").and_then(Value::as_str) == Some("tools/list") {
                            for message in &mut messages {
                                upstream.remember_tools(message);
                            }
                        }
                        for message in messages {
                            if let Some(outcome) = outcome.as_ref() {
                                if message.get("id") == parsed.get("id")
                                    && message.get("method").is_none()
                                {
                                    let raw = serde_json::to_vec(&message).unwrap_or_default();
                                    match append_tool_result_record(
                                        &runtime,
                                        &session_id,
                                        ledger_index,
                                        &outcome.tool,
                                        parsed.get("id").unwrap_or(&Value::Null),
                                        &raw,
                                        &outcome.decision.decision_hash,
                                        last_node.as_deref(),
                                    ) {
                                        Ok(node) => {
                                            result_records += 1;
                                            last_node = Some(node.id);
                                        }
                                        Err(error) => {
                                            eprintln!(
                                                "qat proxy-http: recording tool_result failed — {error:#}"
                                            );
                                            if fatal.is_none() {
                                                fatal = Some(error);
                                            }
                                        }
                                    }
                                }
                            }
                            write_json_line(&message);
                        }
                    }
                    Err(error) => {
                        let id = parsed.get("id").cloned().unwrap_or(Value::Null);
                        if !id.is_null() {
                            write_json_line(&json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {
                                    "code": -32002,
                                    "message": format!("QAT proxy-http: upstream request failed — {error:#}")
                                }
                            }));
                        }
                        eprintln!("qat proxy-http: upstream request failed — {error:#}");
                        if fatal.is_none() {
                            fatal = Some(error);
                        }
                        break;
                    }
                }
            }
        }
    }

    stop.store(true, Ordering::SeqCst);
    if !upstream.modern {
        let _ = upstream.delete_session();
    }
    if let Some(handle) = get_thread {
        join_with_timeout(handle, Duration::from_secs(2));
    }

    let mut proof = None;
    if let Some(path) = &args.proof_out {
        match write_and_verify_proof(&runtime, path) {
            Ok(written) => {
                eprintln!(
                    "qat proxy-http: signed proof {} — head {}, records {}, verified=true",
                    written.path.display(),
                    written.head,
                    written.records
                );
                proof = Some(written);
            }
            Err(error) => {
                eprintln!("qat proxy-http: proof export FAILED — {error:#}");
                if fatal.is_none() {
                    fatal = Some(error);
                }
            }
        }
    }

    let ledger_records = runtime.ledger.len().unwrap_or(0);
    let ledger_head = runtime.ledger.head().ok().flatten();
    eprintln!(
        "qat proxy-http: session {session_id} — {decisions} tools/call decision(s): {allowed} allowed, {blocked} blocked"
    );
    if other_blocked > 0 {
        eprintln!(
            "qat proxy-http: {other_blocked} non-tools/call MCP method or malformed frame(s) denied"
        );
    }

    if let Some(error) = fatal {
        return Err(error);
    }
    Ok(ProxyReport {
        session_id,
        exit_code: 0,
        decisions,
        allowed,
        blocked,
        proof,
        ledger_records,
        ledger_head,
        child_stderr_bytes: 0,
        result_records,
        other_blocked,
    })
}

#[derive(Clone)]
struct Upstream {
    client: Client,
    url: String,
    extra_headers: HeaderMap,
    protocol_version: String,
    session_id: Option<String>,
    modern: bool,
    tool_headers: HashMap<String, Vec<ParamHeader>>,
}

#[derive(Clone, Debug)]
struct ParamHeader {
    header: String,
    path: Vec<String>,
}

impl Upstream {
    fn clone_for_thread(&self) -> Self {
        self.clone()
    }

    fn post(&mut self, message: &Value) -> Result<Vec<Value>> {
        if let Some(version) = protocol_version_of(message) {
            self.protocol_version = version;
            self.modern = self.protocol_version.as_str() >= "2026-07-28";
        }
        let mut headers = self.extra_headers.clone();
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            HeaderName::from_static("mcp-protocol-version"),
            HeaderValue::from_str(&self.protocol_version)
                .context("protocol version is not a valid header value")?,
        );
        if let Some(method) = message.get("method").and_then(Value::as_str) {
            headers.insert(
                HeaderName::from_static("mcp-method"),
                HeaderValue::from_str(method)
                    .unwrap_or_else(|_| HeaderValue::from_static("invalid")),
            );
            if let Some(name) = mirrored_name(message) {
                headers.insert(
                    HeaderName::from_static("mcp-name"),
                    encode_header_value(&name)?,
                );
            }
            if self.modern && method == "tools/call" {
                self.ensure_tool_headers(message)?;
                for (name, value) in self.param_headers(message) {
                    headers.insert(
                        HeaderName::from_bytes(name.as_bytes())
                            .context("Mcp-Param header name is invalid")?,
                        encode_header_value(&value)?,
                    );
                }
            }
        }
        if !self.modern {
            if let Some(session) = &self.session_id {
                headers.insert(
                    HeaderName::from_static("mcp-session-id"),
                    HeaderValue::from_str(session).context("session id is not a valid header")?,
                );
            }
        }
        let response = self
            .client
            .post(&self.url)
            .headers(headers)
            .json(message)
            .send()
            .with_context(|| format!("POST {}", self.url))?;
        if !self.modern {
            if let Some(session) = response.headers().get("mcp-session-id") {
                if let Ok(session) = session.to_str() {
                    self.session_id = Some(session.to_string());
                }
            }
        }
        let status = response.status();
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if status.as_u16() == 202 {
            // Drain the body so a keep-alive connection can be reused.
            let _ = response.bytes();
            return Ok(Vec::new());
        }
        let body = response
            .text()
            .context("reading the upstream MCP response")?;
        if !status.is_success() {
            if let Ok(value) = serde_json::from_str::<Value>(&body) {
                if value.get("jsonrpc").is_some() {
                    return Ok(vec![value]);
                }
            }
            bail!("upstream MCP endpoint returned HTTP {status}: {body}");
        }
        if content_type.starts_with("text/event-stream") {
            return Ok(parse_sse_json(&body));
        }
        if body.trim().is_empty() {
            return Ok(Vec::new());
        }
        let value: Value = serde_json::from_str(&body)
            .with_context(|| format!("upstream MCP response was not JSON: {body}"))?;
        Ok(vec![value])
    }

    fn delete_session(&self) -> Result<()> {
        let Some(session) = &self.session_id else {
            return Ok(());
        };
        let mut headers = self.extra_headers.clone();
        headers.insert(
            HeaderName::from_static("mcp-session-id"),
            HeaderValue::from_str(session).context("session id is not a valid header")?,
        );
        headers.insert(
            HeaderName::from_static("mcp-protocol-version"),
            HeaderValue::from_str(&self.protocol_version)
                .context("protocol version is not a valid header value")?,
        );
        let _ = self.client.delete(&self.url).headers(headers).send();
        Ok(())
    }

    fn remember_tools(&mut self, message: &mut Value) {
        let Some(tools) = message
            .pointer_mut("/result/tools")
            .and_then(Value::as_array_mut)
        else {
            return;
        };
        let mut kept = Vec::new();
        for tool in tools.drain(..) {
            let Some(name) = tool.get("name").and_then(Value::as_str) else {
                kept.push(tool);
                continue;
            };
            let schema = tool.get("inputSchema").cloned().unwrap_or(Value::Null);
            match param_headers_from_schema(&schema) {
                Ok(headers) => {
                    self.tool_headers.insert(name.to_string(), headers);
                    kept.push(tool);
                }
                Err(reason) => {
                    eprintln!("qat proxy-http: dropped tool {name} from tools/list — {reason}");
                }
            }
        }
        *tools = kept;
    }

    fn ensure_tool_headers(&mut self, message: &Value) -> Result<()> {
        let Some(name) = message.pointer("/params/name").and_then(Value::as_str) else {
            return Ok(());
        };
        if self.tool_headers.contains_key(name) {
            return Ok(());
        }
        let list = json!({
            "jsonrpc": "2.0",
            "id": "qat-proxy-http-tools-list",
            "method": "tools/list",
            "params": {}
        });
        let replies = self.post(&list)?;
        for mut reply in replies {
            self.remember_tools(&mut reply);
        }
        Ok(())
    }

    fn param_headers(&self, message: &Value) -> Vec<(String, String)> {
        let Some(name) = message.pointer("/params/name").and_then(Value::as_str) else {
            return Vec::new();
        };
        let Some(headers) = self.tool_headers.get(name) else {
            return Vec::new();
        };
        let arguments = message
            .pointer("/params/arguments")
            .cloned()
            .unwrap_or(Value::Null);
        let mut out = Vec::new();
        for header in headers {
            let mut current = &arguments;
            let mut found = true;
            for step in &header.path {
                match current.get(step) {
                    Some(next) => current = next,
                    None => {
                        found = false;
                        break;
                    }
                }
            }
            if !found {
                continue;
            }
            if let Some(value) = primitive_header_value(current) {
                out.push((format!("mcp-param-{}", header.header), value));
            }
        }
        out
    }
}

fn spawn_legacy_get_stream(
    upstream: Upstream,
    session_slot: Arc<Mutex<Option<String>>>,
    stop: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let session = session_slot.lock().ok().and_then(|slot| slot.clone());
        let mut headers = upstream.extra_headers.clone();
        headers.insert(ACCEPT, HeaderValue::from_static("text/event-stream"));
        if let Ok(value) = HeaderValue::from_str(&upstream.protocol_version) {
            headers.insert(HeaderName::from_static("mcp-protocol-version"), value);
        }
        if let Some(session) = session {
            if let Ok(value) = HeaderValue::from_str(&session) {
                headers.insert(HeaderName::from_static("mcp-session-id"), value);
            }
        }
        let Ok(response) = upstream
            .client
            .get(&upstream.url)
            .headers(headers)
            .timeout(Duration::from_secs(60 * 60 * 12))
            .send()
        else {
            return;
        };
        if response.status().as_u16() == 405 || !response.status().is_success() {
            return;
        }
        let stdout = Arc::new(Mutex::new(()));
        let mut reader = BufReader::new(response);
        let mut data = String::new();
        let mut line = String::new();
        loop {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => break,
            }
            if let Some(rest) = line.strip_prefix("data:") {
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(rest.trim());
            } else if line.trim().is_empty() && !data.is_empty() {
                if let Ok(value) = serde_json::from_str::<Value>(&data) {
                    let _guard = stdout.lock();
                    write_json_line(&value);
                }
                data.clear();
            }
        }
    })
}

fn is_client_response(message: &Value) -> bool {
    message.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
        && message.get("method").is_none()
        && message.get("id").is_some()
        && (message.get("result").is_some() || message.get("error").is_some())
}

fn primitive_header_value(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Bool(flag) => Some(if *flag { "true" } else { "false" }.to_string()),
        Value::Number(number) => number.as_i64().map(|n| n.to_string()),
        _ => None,
    }
}

fn param_headers_from_schema(schema: &Value) -> Result<Vec<ParamHeader>, String> {
    let mut headers = Vec::new();
    collect_param_headers(schema, &mut Vec::new(), true, &mut headers)?;
    let mut seen = Vec::new();
    for header in &headers {
        let key = header.header.to_ascii_lowercase();
        if seen.iter().any(|item| item == &key) {
            return Err(format!("x-mcp-header `{}` is not unique", header.header));
        }
        seen.push(key);
    }
    Ok(headers)
}

fn collect_param_headers(
    schema: &Value,
    path: &mut Vec<String>,
    reachable: bool,
    out: &mut Vec<ParamHeader>,
) -> Result<(), String> {
    if let Some(name) = schema.get("x-mcp-header") {
        if !reachable || path.is_empty() {
            return Err("x-mcp-header is not on a statically reachable property".to_string());
        }
        let Some(name) = name.as_str() else {
            return Err("x-mcp-header must be a string".to_string());
        };
        if !valid_header_token(name) {
            return Err(format!("x-mcp-header `{name}` is not a valid header token"));
        }
        let kind = schema.get("type").and_then(Value::as_str).unwrap_or("");
        if !matches!(kind, "string" | "integer" | "boolean") {
            return Err(format!(
                "x-mcp-header `{name}` is not on a string, integer, or boolean"
            ));
        }
        out.push(ParamHeader {
            header: name.to_string(),
            path: path.clone(),
        });
    }
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        for (key, child) in properties {
            path.push(key.clone());
            collect_param_headers(child, path, reachable, out)?;
            path.pop();
        }
    }
    for key in [
        "items", "oneOf", "anyOf", "allOf", "not", "if", "then", "else", "$ref",
    ] {
        if let Some(child) = schema.get(key) {
            reject_unreachable_annotations(child)?;
        }
    }
    Ok(())
}

fn reject_unreachable_annotations(value: &Value) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            if map.contains_key("x-mcp-header") {
                return Err("x-mcp-header is not on a statically reachable property".to_string());
            }
            for child in map.values() {
                reject_unreachable_annotations(child)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for child in items {
                reject_unreachable_annotations(child)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn valid_header_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn protocol_version_of(message: &Value) -> Option<String> {
    message
        .pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion")
        .and_then(Value::as_str)
        .or_else(|| {
            message
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
        })
        .map(ToOwned::to_owned)
}

fn mirrored_name(message: &Value) -> Option<String> {
    let method = message.get("method").and_then(Value::as_str)?;
    let params = message.get("params")?;
    match method {
        "tools/call" | "prompts/get" => params
            .get("name")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        "resources/read" => params
            .get("uri")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        _ => None,
    }
}

fn encode_header_value(value: &str) -> Result<HeaderValue> {
    let safe = value
        .bytes()
        .all(|byte| byte == 0x09 || (0x20..=0x7e).contains(&byte))
        && !value.starts_with(' ')
        && !value.ends_with(' ')
        && !(value.starts_with("=?base64?") && value.ends_with("?="));
    let encoded = if safe {
        value.to_string()
    } else {
        format!(
            "=?base64?{}?=",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, value.as_bytes())
        )
    };
    HeaderValue::from_str(&encoded).context("encoded Mcp-Name is not a valid header value")
}

fn join_with_timeout(handle: thread::JoinHandle<()>, timeout: Duration) {
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = handle.join();
        let _ = tx.send(());
    });
    let _ = rx.recv_timeout(timeout);
}

/// Parse JSON-RPC messages out of a `text/event-stream` body.
pub fn parse_sse_json(body: &str) -> Vec<Value> {
    let mut messages = Vec::new();
    let mut data = String::new();
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            if !data.is_empty() {
                data.push('\n');
            }
            data.push_str(rest.trim_start());
        } else if line.is_empty() && !data.is_empty() {
            if let Ok(value) = serde_json::from_str::<Value>(&data) {
                messages.push(value);
            }
            data.clear();
        }
    }
    if !data.is_empty() {
        if let Ok(value) = serde_json::from_str::<Value>(&data) {
            messages.push(value);
        }
    }
    messages
}

fn parse_headers(raw: &[String]) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    for item in raw {
        let (name, value) = item
            .split_once(':')
            .ok_or_else(|| anyhow!("--header must be `Name: Value`, got `{item}`"))?;
        let name = HeaderName::from_bytes(name.trim().as_bytes())
            .with_context(|| format!("invalid header name in `{item}`"))?;
        let value = HeaderValue::from_str(value.trim())
            .with_context(|| format!("invalid header value in `{item}`"))?;
        headers.insert(name, value);
    }
    Ok(headers)
}

fn write_json_line(value: &Value) {
    let Ok(mut text) = serde_json::to_string(value) else {
        return;
    };
    text.push('\n');
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = lock.write_all(text.as_bytes());
    let _ = lock.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_parser_reads_json_events_and_ignores_comments() {
        let body = ": keep-alive\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n";
        let messages = parse_sse_json(body);
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0]["id"], 1);
        assert_eq!(messages[1]["method"], "notifications/progress");
    }

    #[test]
    fn annotated_tool_headers_follow_property_paths() {
        let schema = json!({
            "type": "object",
            "properties": {
                "region": {"type": "string", "x-mcp-header": "Region"}
            }
        });
        let headers = param_headers_from_schema(&schema).expect("schema");
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].header, "Region");
        assert_eq!(headers[0].path, vec!["region".to_string()]);
        let bad = json!({
            "type": "object",
            "properties": {
                "region": {"type": "number", "x-mcp-header": "Region"}
            }
        });
        assert!(param_headers_from_schema(&bad).is_err());
    }

    #[test]
    fn mcp_name_base64_encodes_non_ascii() {
        let encoded = encode_header_value("read_世界").expect("header");
        let text = encoded.to_str().unwrap();
        assert!(text.starts_with("=?base64?"), "{text}");
        assert!(text.ends_with("?="), "{text}");
    }
}
