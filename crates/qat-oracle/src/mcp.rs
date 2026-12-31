//! Minimal MCP stdio server for QAT Oracle.
//!
//! Transport: newline-delimited JSON-RPC 2.0 over stdio (no `Content-Length`
//! framing), as specified by the MCP stdio transport. Stdout carries protocol
//! messages only; diagnostics go to stderr.
//!
//! Implemented methods: `initialize`, `notifications/initialized`, `ping`,
//! `tools/list`, `tools/call`. The server exposes four tool names:
//!
//! * `human.escalate_signed` — canonical name; legal under MCP 2025-11-25
//!   tool-name rules (1–128 characters; A-Z a-z 0-9 `_` `-` `.`).
//! * `human_escalate_signed` — compatibility alias for model APIs/older
//!   clients that only accept `[A-Za-z0-9_-]`. Identical behavior.
//! * `human_get_decision`
//! * `human_verify_decision`
//!
//! The server intentionally has **no** tool that signs a decision. The human
//! operator must run the local `qat-oracle respond` CLI (or hold the operator
//! key) to create a response. It also has no tool to overwrite a decision.

use std::io::{self, BufRead, Write};

use serde_json::{json, Map, Value};

use crate::error::{OracleError, Result};
use crate::keys::public_key_hex;
use crate::model::{
    format_unix, now_unix, validate_request_id, validate_requester, Escalation, Risk,
    DEFAULT_TTL_SECONDS,
};
use crate::ops::{create_request, status_report_with_pins, verify_stored};
use crate::store::OracleHome;
use crate::verify::KeyPins;

/// MCP server name reported in `initialize`.
pub const MCP_SERVER_NAME: &str = "qat-oracle";
/// Latest MCP protocol revision this server implements.
pub const MCP_LATEST_PROTOCOL_VERSION: &str = "2025-11-25";
/// Protocol revisions accepted during `initialize` negotiation.
pub const MCP_PROTOCOL_VERSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];
/// Canonical dotted tool name for creating an escalation request.
pub const TOOL_ESCALATE: &str = "human.escalate_signed";
/// Underscore compatibility alias for [`TOOL_ESCALATE`].
pub const TOOL_ESCALATE_ALIAS: &str = "human_escalate_signed";
/// Tool name for reading the current decision/status.
pub const TOOL_GET_DECISION: &str = "human_get_decision";
/// Tool name for verifying stored receipts.
pub const TOOL_VERIFY_DECISION: &str = "human_verify_decision";
/// Maximum accepted JSON-RPC message size (1 MiB).
pub const MAX_MCP_MESSAGE_BYTES: usize = 1024 * 1024;

const INSTRUCTIONS: &str = "QAT Oracle is a local signed human-finality escalation layer. \
`human.escalate_signed` creates a signed request for a human operator in queue `bench-os`; it never \
approves an action. A human operator must separately sign a decision out of band with the local \
`qat-oracle respond` CLI. Poll `human_get_decision` and proceed only when the result has \
`final: true` and `approved: true`; pending, expired, invalid, or denied is not approval. \
`human_verify_decision` checks the stored receipts against this Oracle home's pinned keys. \
This is a local single-operator prototype: there is no quorum, stake, SLA, hardware attestation, \
trusted timestamp, or proof that the operator is human or competent. A signed human decision is \
not proof of competence.";

/// Event loop reading newline-delimited JSON-RPC from stdin and writing replies
/// to stdout. Returns `Ok(())` at EOF or when the client closes the pipe.
pub fn serve_stdio(home: &OracleHome) -> Result<()> {
    let mut server = Server::new(home.clone())?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());
    serve_loop(&mut server, &mut reader, &mut writer)
}

struct Server {
    home: OracleHome,
    pins: KeyPins,
    client_name: Option<String>,
}

impl Server {
    fn new(home: OracleHome) -> Result<Self> {
        let pinned = home.pinned_keys()?;
        let service_key = home.load_service_key()?;
        let derived_service_public = public_key_hex(&service_key);
        if pinned.service_key_hex() != derived_service_public {
            return Err(OracleError::InvalidKey(format!(
                "{} does not match the request-service private key; refusing to start MCP server",
                home.service_pub_path().display()
            )));
        }
        // A requester-only home may legitimately have no operator private key,
        // but if one exists it must agree with the operator pin used for
        // verification. Refuse to start with contradictory trust anchors.
        match home.load_operator_key() {
            Ok(operator_key) => {
                if operator_key.verifying_key().to_bytes() != pinned.operator_key().to_bytes() {
                    return Err(OracleError::InvalidKey(format!(
                        "{} does not match the operator private key; refusing to start MCP server",
                        home.operator_pub_path().display()
                    )));
                }
            }
            Err(OracleError::NotInitialized { .. }) => {}
            Err(error) => return Err(error),
        }
        Ok(Self {
            home,
            pins: KeyPins::Pinned(pinned),
            client_name: None,
        })
    }

    fn handle_message(&mut self, message: &Value) -> Option<Value> {
        let Some(object) = message.as_object() else {
            return Some(error_response(
                Value::Null,
                -32600,
                "Invalid Request: expected a JSON object",
                None,
            ));
        };
        let id_present = object.contains_key("id");
        let raw_id = object.get("id").cloned();
        let id_is_valid = match &raw_id {
            Some(Value::String(_)) | Some(Value::Number(_)) | Some(Value::Null) => true,
            None => true,
            Some(_) => false,
        };
        let id = if id_is_valid {
            raw_id.clone().unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        let jsonrpc_ok = object.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
        let method = object.get("method").and_then(Value::as_str);
        if !jsonrpc_ok || method.is_none() || !id_is_valid {
            return Some(error_response(
                id,
                -32600,
                "Invalid Request: expected jsonrpc \"2.0\", a string method, and a string/number/null id",
                None,
            ));
        }
        let method = method.expect("method presence checked");
        let params = object.get("params").cloned();

        // Notifications never receive a response, even when unknown.
        if !id_present {
            return None;
        }

        match self.dispatch(method, params) {
            Ok(result) => Some(json!({"jsonrpc": "2.0", "id": id, "result": result})),
            Err(error) => Some(error_response(id, error.code, error.message, error.data)),
        }
    }

    fn dispatch(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> std::result::Result<Value, RpcError> {
        match method {
            "initialize" => self.initialize(params),
            "ping" => Ok(json!({})),
            "tools/list" => {
                if let Some(params) = &params {
                    if !params.is_object() && !params.is_null() {
                        return Err(RpcError::invalid_params(
                            "tools/list params must be an object or omitted",
                        ));
                    }
                }
                Ok(json!({"tools": tool_definitions()}))
            }
            "tools/call" => self.call_tool(params),
            "notifications/initialized" => Ok(json!({})),
            other => Err(RpcError {
                code: -32601,
                message: format!("Method not found: {other}"),
                data: None,
            }),
        }
    }

    fn initialize(&mut self, params: Option<Value>) -> std::result::Result<Value, RpcError> {
        let params = match params {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(map)) => map,
            Some(_) => {
                return Err(RpcError::invalid_params(
                    "initialize params must be an object",
                ))
            }
        };
        let requested = params.get("protocolVersion").and_then(Value::as_str);
        let protocol_version = match requested {
            Some(requested) if MCP_PROTOCOL_VERSIONS.contains(&requested) => requested,
            _ => MCP_LATEST_PROTOCOL_VERSION,
        };
        if let Some(name) = params
            .get("clientInfo")
            .and_then(Value::as_object)
            .and_then(|client| client.get("name"))
            .and_then(Value::as_str)
        {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                self.client_name = Some(trimmed.chars().take(128).collect());
            }
        }
        Ok(json!({
            "protocolVersion": protocol_version,
            "capabilities": {"tools": {"listChanged": false}},
            "serverInfo": {"name": MCP_SERVER_NAME, "version": env!("CARGO_PKG_VERSION")},
            "instructions": INSTRUCTIONS,
        }))
    }

    fn call_tool(&mut self, params: Option<Value>) -> std::result::Result<Value, RpcError> {
        let Some(params) = params.and_then(|value| match value {
            Value::Object(map) => Some(map),
            _ => None,
        }) else {
            return Err(RpcError::invalid_params(
                "tools/call requires params as an object with `name` and `arguments`",
            ));
        };
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return Err(RpcError::invalid_params(
                "tools/call params.name must be a string",
            ));
        };
        let arguments = match params.get("arguments") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(map)) => map.clone(),
            Some(_) => {
                return Err(RpcError::invalid_params(
                    "tools/call params.arguments must be an object",
                ))
            }
        };
        let arguments = Value::Object(arguments);
        match name {
            TOOL_ESCALATE | TOOL_ESCALATE_ALIAS => Ok(self.call_escalate(&arguments)),
            TOOL_GET_DECISION => Ok(self.call_get_decision(&arguments)),
            TOOL_VERIFY_DECISION => Ok(self.call_verify_decision(&arguments)),
            other => Err(RpcError {
                code: -32602,
                message: format!("Unknown tool: {other}"),
                data: Some(json!({
                    "available_tools": [TOOL_ESCALATE, TOOL_ESCALATE_ALIAS, TOOL_GET_DECISION, TOOL_VERIFY_DECISION]
                })),
            }),
        }
    }

    fn default_requester(&self) -> String {
        let Some(name) = self.client_name.as_deref() else {
            return "mcp:client".to_string();
        };
        let candidate = format!("mcp:{name}");
        if validate_requester(&candidate).is_ok() {
            candidate
        } else {
            "mcp:client".to_string()
        }
    }

    fn call_escalate(&self, arguments: &Value) -> Value {
        match self.try_escalate(arguments) {
            Ok(payload) => tool_success(payload),
            Err(ToolFailure::Oracle(error)) => tool_error(error.code(), &error.to_string()),
            Err(ToolFailure::Arguments(message)) => tool_error("invalid_arguments", &message),
        }
    }

    fn try_escalate(&self, arguments: &Value) -> std::result::Result<Value, ToolFailure> {
        let arguments = arguments.as_object().expect("arguments are an object");
        ensure_allowed_arguments(
            arguments,
            &[
                "question",
                "action",
                "context",
                "risk",
                "ttl_seconds",
                "requester",
            ],
        )?;
        let question = required_string(arguments, "question")?;
        let action = arguments
            .get("action")
            .cloned()
            .ok_or_else(|| ToolFailure::Arguments("`action` is required".to_string()))?;
        let context = match arguments.get("context") {
            None | Some(Value::Null) => json!({}),
            Some(value) => value.clone(),
        };
        let risk_text = required_string(arguments, "risk")?;
        let risk: Risk = risk_text
            .parse()
            .map_err(|error: String| ToolFailure::Arguments(error))?;
        let ttl_seconds = match arguments.get("ttl_seconds") {
            None => DEFAULT_TTL_SECONDS,
            Some(value) => value.as_u64().ok_or_else(|| {
                ToolFailure::Arguments("`ttl_seconds` must be a non-negative integer".to_string())
            })?,
        };
        let requester = match arguments.get("requester") {
            None | Some(Value::Null) => self.default_requester(),
            Some(Value::String(value)) => value.clone(),
            Some(_) => {
                return Err(ToolFailure::Arguments(
                    "`requester` must be a string".to_string(),
                ))
            }
        };
        let escalation = Escalation {
            question,
            action,
            context,
            risk,
            ttl_seconds,
            requester,
        };
        let request =
            create_request(&self.home, escalation, now_unix()).map_err(ToolFailure::Oracle)?;
        Ok(json!({
            "status": "pending",
            "final": false,
            "approved": false,
            "request_id": request.request_id,
            "queue": request.queue,
            "risk": request.risk.as_str(),
            "requester": request.requester,
            "question": request.question,
            "action_digest": request.action_digest,
            "context_digest": request.context_digest,
            "created_at": request.created_at,
            "created_at_iso": format_unix(request.created_at),
            "ttl_seconds": request.ttl_seconds,
            "expires_at": request.expires_at,
            "expires_at_iso": format_unix(request.expires_at),
            "request_digest": request.digest(),
            "request": request,
            "note": "Request recorded in queue bench-os. No human decision exists yet: this call does not approve anything. A local human operator must sign a decision with `qat-oracle respond`; poll `human_get_decision` and proceed only when final=true and approved=true before expires_at."
        }))
    }

    fn call_get_decision(&self, arguments: &Value) -> Value {
        match self.try_get_decision(arguments) {
            Ok(report) => match serde_json::to_value(report) {
                Ok(value) => tool_success(value),
                Err(error) => tool_error("serialization_error", &error.to_string()),
            },
            Err(ToolFailure::Oracle(error)) => tool_error(error.code(), &error.to_string()),
            Err(ToolFailure::Arguments(message)) => tool_error("invalid_arguments", &message),
        }
    }

    fn try_get_decision(
        &self,
        arguments: &Value,
    ) -> std::result::Result<crate::ops::StatusReport, ToolFailure> {
        let arguments = arguments.as_object().expect("arguments are an object");
        ensure_allowed_arguments(arguments, &["request_id"])?;
        let request_id = required_string(arguments, "request_id")?;
        validate_request_id(&request_id).map_err(ToolFailure::Arguments)?;
        status_report_with_pins(&self.home, &request_id, &self.pins, now_unix())
            .map_err(ToolFailure::Oracle)
    }

    fn call_verify_decision(&self, arguments: &Value) -> Value {
        match self.try_verify_decision(arguments) {
            Ok(report) => match serde_json::to_value(report) {
                Ok(value) => tool_success(value),
                Err(error) => tool_error("serialization_error", &error.to_string()),
            },
            Err(ToolFailure::Oracle(error)) => tool_error(error.code(), &error.to_string()),
            Err(ToolFailure::Arguments(message)) => tool_error("invalid_arguments", &message),
        }
    }

    fn try_verify_decision(
        &self,
        arguments: &Value,
    ) -> std::result::Result<crate::verify::VerificationReport, ToolFailure> {
        let arguments = arguments.as_object().expect("arguments are an object");
        ensure_allowed_arguments(arguments, &["request_id", "at"])?;
        let request_id = required_string(arguments, "request_id")?;
        validate_request_id(&request_id).map_err(ToolFailure::Arguments)?;
        let checked_at = match arguments.get("at") {
            None | Some(Value::Null) => now_unix(),
            Some(value) => {
                let at = value.as_i64().ok_or_else(|| {
                    ToolFailure::Arguments("`at` must be an integer Unix timestamp".to_string())
                })?;
                if at < 0 {
                    return Err(ToolFailure::Arguments(
                        "`at` must be a non-negative Unix timestamp".to_string(),
                    ));
                }
                at
            }
        };
        verify_stored(&self.home, &request_id, &self.pins, checked_at).map_err(ToolFailure::Oracle)
    }
}

enum ToolFailure {
    Oracle(OracleError),
    Arguments(String),
}

impl From<String> for ToolFailure {
    fn from(message: String) -> Self {
        ToolFailure::Arguments(message)
    }
}

struct RpcError {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl RpcError {
    fn invalid_params(message: impl Into<String>) -> Self {
        Self {
            code: -32602,
            message: message.into(),
            data: None,
        }
    }
}

fn error_response(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Value {
    let mut error = Map::new();
    error.insert("code".to_string(), json!(code));
    error.insert("message".to_string(), json!(message.into()));
    if let Some(data) = data {
        error.insert("data".to_string(), data);
    }
    json!({"jsonrpc": "2.0", "id": id, "error": Value::Object(error)})
}

fn tool_success(payload: Value) -> Value {
    // Compact JSON keeps large request/action/context payloads from being
    // pretty-printed twice (text plus structuredContent) in one response.
    let text = payload.to_string();
    json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": payload,
        "isError": false
    })
}

fn tool_error(code: &str, message: &str) -> Value {
    let payload = json!({"error": {"code": code, "message": message}});
    json!({
        "content": [{"type": "text", "text": format!("QAT Oracle error [{code}]: {message}")}],
        "structuredContent": payload,
        "isError": true
    })
}

fn ensure_allowed_arguments(
    arguments: &Map<String, Value>,
    allowed: &[&str],
) -> std::result::Result<(), ToolFailure> {
    let mut unknown: Vec<&str> = arguments
        .keys()
        .filter(|key| !allowed.contains(&key.as_str()))
        .map(String::as_str)
        .collect();
    if unknown.is_empty() {
        Ok(())
    } else {
        unknown.sort_unstable();
        Err(ToolFailure::Arguments(format!(
            "unknown argument(s): {}",
            unknown.join(", ")
        )))
    }
}

fn required_string(
    arguments: &Map<String, Value>,
    name: &str,
) -> std::result::Result<String, ToolFailure> {
    match arguments.get(name) {
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(ToolFailure::Arguments(format!("`{name}` must be a string"))),
        None => Err(ToolFailure::Arguments(format!("`{name}` is required"))),
    }
}

fn escalate_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "question": {
                "type": "string",
                "minLength": 1,
                "maxLength": 16384,
                "description": "The yes/no question for the human operator. Ask about the exact action and state what is at stake. The enforced limit is 16384 UTF-8 bytes (stricter than maxLength for non-ASCII text)."
            },
            "action": {
                "type": ["object", "string", "array", "number", "boolean"],
                "description": "The exact proposed action as any non-null JSON value (typically an object or a short string). It is hashed as action_digest and covered by the signature; the operator approves or denies this value, not a paraphrase. Canonical JSON is limited to 262144 bytes. Do not put secrets here unless the local operator should see them."
            },
            "context": {
                "description": "Optional supporting context, any JSON value (null is treated as {}). Stored in the signed request and covered by context_digest. Canonical JSON is limited to 262144 bytes. Defaults to {}."
            },
            "risk": {
                "type": "string",
                "enum": ["R0", "R1", "R2", "R3"],
                "description": "Requester-declared risk level: R0 informational; R1 low/reversible; R2 consequential/production-affecting; R3 irreversible or high-impact. Labels are not verified and do not change the fact that a signed human decision is required."
            },
            "ttl_seconds": {
                "type": "integer",
                "minimum": 1,
                "maximum": 86400,
                "default": DEFAULT_TTL_SECONDS,
                "description": "Seconds within which the operator must sign a decision. Defaults to 600. A request whose window has closed cannot be answered and is not actionable."
            },
            "requester": {
                "type": "string",
                "maxLength": 128,
                "description": "Identifier of the requesting agent/session. The enforced limit is 128 UTF-8 bytes and it must be a single line. Defaults to mcp:<clientInfo.name> or mcp:client."
            }
        },
        "required": ["question", "action", "risk"],
        "additionalProperties": false
    })
}

fn get_decision_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "request_id": {
                "type": "string",
                "pattern": "^req-[0-9a-f]{32}$",
                "description": "The request_id returned by human.escalate_signed / human_escalate_signed."
            }
        },
        "required": ["request_id"],
        "additionalProperties": false
    })
}

fn verify_decision_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "request_id": {
                "type": "string",
                "pattern": "^req-[0-9a-f]{32}$",
                "description": "The request_id whose stored request and operator response should be verified."
            },
            "at": {
                "type": "integer",
                "minimum": 0,
                "description": "Optional Unix seconds at which to evaluate validity (default: now). Use a time inside the request window to verify an archived decision after expiry."
            }
        },
        "required": ["request_id"],
        "additionalProperties": false
    })
}

/// MCP `tools/list` entries. The canonical dotted name is listed alongside its
/// underscore compatibility alias; both invoke the same handler.
pub fn tool_definitions() -> Vec<Value> {
    let escalate_schema = escalate_input_schema();
    vec![
        json!({
            "name": TOOL_ESCALATE,
            "title": "Request a signed human decision",
            "description": "Create a signed human-escalation request in queue bench-os and return its request_id. This only asks a human operator; it does NOT approve anything. A human operator must separately sign a decision with the local `qat-oracle respond` CLI. Poll human_get_decision with the returned request_id and proceed only when it reports final=true and approved=true. The request TTL bounds when a decision may be signed.",
            "inputSchema": escalate_schema,
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            }
        }),
        json!({
            "name": TOOL_ESCALATE_ALIAS,
            "title": "Request a signed human decision (compatibility alias)",
            "description": "Compatibility alias for human.escalate_signed with identical inputs and behavior. MCP 2025-11-25 allows dots in tool names, but some model APIs and older clients only accept [A-Za-z0-9_-]; use this underscore name with those clients. It still only creates a request and never approves anything.",
            "inputSchema": escalate_input_schema(),
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            }
        }),
        json!({
            "name": TOOL_GET_DECISION,
            "title": "Get human decision",
            "description": "Read the current state of an escalation: pending, expired, decided, or invalid. Returns the signed request, any authentic signed operator response, and a verification report pinned to this Oracle home's keys. Proceed only when final=true and approved=true. Pending, expired, invalid, or denied is not approval. final is true only while the request's answer window is still open at the current time.",
            "inputSchema": get_decision_input_schema(),
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": TOOL_VERIFY_DECISION,
            "title": "Verify human decision",
            "description": "Verify the stored request and operator response for a request_id against this Oracle home's pinned request-service and operator keys. Returns valid, checks, and issues. Defaults to evaluating at the current time, so an expired request is invalid; pass `at` inside the request window to verify the historical receipt. This verifies Ed25519 signatures and bindings, not the operator's humanity, competence, or authority.",
            "inputSchema": verify_decision_input_schema(),
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
    ]
}

enum Frame {
    Eof,
    Line(Vec<u8>),
    Oversized,
}

fn read_frame<R: BufRead>(reader: &mut R) -> io::Result<Frame> {
    let mut line = Vec::new();
    let mut oversized = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(if oversized {
                Frame::Oversized
            } else if line.is_empty() {
                Frame::Eof
            } else {
                Frame::Line(line)
            });
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.unwrap_or(available.len());
        if !oversized {
            if line.len() + take > MAX_MCP_MESSAGE_BYTES {
                oversized = true;
                line.clear();
            } else {
                line.extend_from_slice(&available[..take]);
            }
        }
        let consume = newline
            .map(|position| position + 1)
            .unwrap_or(available.len());
        reader.consume(consume);
        if newline.is_some() {
            return Ok(if oversized {
                Frame::Oversized
            } else {
                Frame::Line(line)
            });
        }
    }
}

fn write_json_line<W: Write>(writer: &mut W, value: &Value) -> io::Result<()> {
    let text = serde_json::to_string(value)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    writer.write_all(text.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn serve_loop<R: BufRead, W: Write>(
    server: &mut Server,
    reader: &mut R,
    writer: &mut W,
) -> Result<()> {
    loop {
        let frame = read_frame(reader)
            .map_err(|error| OracleError::Mcp(format!("failed to read stdin: {error}")))?;
        let bytes = match frame {
            Frame::Eof => return Ok(()),
            Frame::Oversized => {
                let response = error_response(
                    Value::Null,
                    -32600,
                    format!("Invalid Request: message exceeds {MAX_MCP_MESSAGE_BYTES} bytes"),
                    None,
                );
                if write_json_line(writer, &response).is_err() {
                    return Ok(());
                }
                continue;
            }
            Frame::Line(mut bytes) => {
                if bytes.last() == Some(&b'\r') {
                    bytes.pop();
                }
                bytes
            }
        };
        let text = match std::str::from_utf8(&bytes) {
            Ok(text) => text,
            Err(_) => {
                let response = error_response(
                    Value::Null,
                    -32700,
                    "Parse error: message is not valid UTF-8",
                    None,
                );
                if write_json_line(writer, &response).is_err() {
                    return Ok(());
                }
                continue;
            }
        };
        if text.trim().is_empty() {
            continue;
        }
        let message: Value = match serde_json::from_str(text) {
            Ok(message) => message,
            Err(error) => {
                let response =
                    error_response(Value::Null, -32700, format!("Parse error: {error}"), None);
                if write_json_line(writer, &response).is_err() {
                    return Ok(());
                }
                continue;
            }
        };
        if let Some(response) = server.handle_message(&message) {
            if write_json_line(writer, &response).is_err() {
                // The client closed its read end; exit quietly.
                return Ok(());
            }
        }
    }
}

/// Names of the tools this server exposes, as listed by `tools/list`.
pub fn tool_names() -> Vec<&'static str> {
    vec![
        TOOL_ESCALATE,
        TOOL_ESCALATE_ALIAS,
        TOOL_GET_DECISION,
        TOOL_VERIFY_DECISION,
    ]
}

/// Validate the advertised names against the MCP 2025-11-25 tool-name rule
/// (1–128 chars; A-Z a-z 0-9 `_` `-` `.`). Exposed so tests and docs can pin
/// the legality claim.
pub fn mcp_tool_name_is_legal(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertised_tool_names_are_legal_mcp_names() {
        for name in tool_names() {
            assert!(mcp_tool_name_is_legal(name), "{name} must be MCP-legal");
            assert!(
                name.len() <= 64,
                "{name} should fit stricter 64-char limits"
            );
        }
        assert!(mcp_tool_name_is_legal(TOOL_ESCALATE));
        assert!(!mcp_tool_name_is_legal("human escalate"));
        assert!(!mcp_tool_name_is_legal(""));
    }

    #[test]
    fn compatibility_names_fit_strict_model_tool_name_rules() {
        fn strict(name: &str) -> bool {
            !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        }
        // The canonical dotted name is legal MCP, but not [A-Za-z0-9_-].
        assert!(!strict(TOOL_ESCALATE));
        // The alias and the two underscore tools work where dots are rejected.
        assert!(strict(TOOL_ESCALATE_ALIAS));
        assert!(strict(TOOL_GET_DECISION));
        assert!(strict(TOOL_VERIFY_DECISION));
        assert_eq!(TOOL_ESCALATE.len(), 21);
        assert_eq!(TOOL_ESCALATE_ALIAS.len(), 21);
    }

    #[test]
    fn tool_definitions_cover_all_names_once() {
        let definitions = tool_definitions();
        let names: Vec<&str> = definitions
            .iter()
            .filter_map(|definition| definition.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(names, tool_names());
        assert_eq!(names.len(), 4);
        for definition in &definitions {
            assert!(definition.get("inputSchema").is_some());
        }
    }
}
