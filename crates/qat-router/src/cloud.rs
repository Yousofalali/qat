//! OpenAI-compatible Chat Completions wire format: request building, response
//! parsing and validation.
//!
//! This module is pure (no I/O) so the wire contract can be exercised offline.
//! [`crate::HybridRouter::complete`] performs the real HTTP call with `reqwest`
//! and feeds the response body into [`parse_cloud_response`].

use serde_json::{json, Map, Value};

use crate::error::RouterError;
use crate::prefix::{sorted_tool_specs, tool_to_cloud_json};
use crate::types::{ChatMessage, ChatRequest, ChatResponse, RouteDecision, ToolCall, Usage};

/// The `finish_reason` used when a provider omits the field.
pub const DEFAULT_FINISH_REASON: &str = "stop";

/// Validate a chat request before it is routed or sent.
///
/// Rules:
/// - at least one message is present;
/// - every message has a non-empty role;
/// - at least one non-system message carries non-empty content (so the local
///   survival responder has something to work with);
/// - `temperature` is finite and non-negative, `max_tokens` is at least 1;
/// - tool names are non-empty and unique (exact duplicates are collapsed by
///   the canonical sorter, conflicting duplicates are rejected).
pub fn validate_chat_request(request: &ChatRequest) -> Result<(), RouterError> {
    if request.messages.is_empty() {
        return Err(RouterError::InvalidRequest(
            "messages must contain at least one message".to_string(),
        ));
    }
    for (index, message) in request.messages.iter().enumerate() {
        if message.role.trim().is_empty() {
            return Err(RouterError::InvalidRequest(format!(
                "message #{index} has an empty role"
            )));
        }
    }
    let has_usable_message = request
        .messages
        .iter()
        .any(|message| !message.is_system() && !message.content.trim().is_empty());
    if !has_usable_message {
        return Err(RouterError::InvalidRequest(
            "messages must contain at least one non-system message with non-empty content"
                .to_string(),
        ));
    }
    if let Some(temperature) = request.temperature {
        if !temperature.is_finite() || temperature < 0.0 {
            return Err(RouterError::InvalidRequest(format!(
                "temperature must be a finite non-negative number, got {temperature}"
            )));
        }
    }
    if matches!(request.max_tokens, Some(0)) {
        return Err(RouterError::InvalidRequest(
            "max_tokens must be greater than zero".to_string(),
        ));
    }
    let mut seen: std::collections::HashMap<&str, String> = std::collections::HashMap::new();
    for tool in &request.tools {
        if tool.name.trim().is_empty() {
            return Err(RouterError::InvalidRequest(
                "tool names must not be empty".to_string(),
            ));
        }
        let canonical = crate::prefix::canonical_json(&tool_to_cloud_json(tool));
        match seen.get(tool.name.as_str()) {
            Some(existing) if existing != &canonical => {
                return Err(RouterError::InvalidRequest(format!(
                    "duplicate tool name `{}` with conflicting declarations",
                    tool.name
                )));
            }
            Some(_) => {}
            None => {
                seen.insert(tool.name.as_str(), canonical);
            }
        }
    }
    Ok(())
}

/// The model that will be sent for this request (per-request override wins).
pub fn resolve_model<'a>(configured: &'a str, request: &'a ChatRequest) -> &'a str {
    match request.model.as_deref() {
        Some(model) if !model.trim().is_empty() => model,
        _ => configured,
    }
}

/// Convert one [`ChatMessage`] to the wire object.
///
/// `role` and `content` are always present; `tool_call_id` is present only for
/// messages that carry one.
pub fn message_to_cloud_json(message: &ChatMessage) -> Value {
    let mut object = Map::new();
    object.insert("role".to_string(), Value::String(message.role.clone()));
    object.insert(
        "content".to_string(),
        Value::String(message.content.clone()),
    );
    if let Some(tool_call_id) = &message.tool_call_id {
        object.insert(
            "tool_call_id".to_string(),
            Value::String(tool_call_id.clone()),
        );
    }
    Value::Object(object)
}

/// Build the JSON body for an OpenAI-compatible Chat Completions request.
///
/// The outgoing body carries:
/// - `model`, `messages` (top-level system prompt first), `stream: false`;
/// - sorted, deduplicated `tools` when the request declares any;
/// - optional `temperature` and `max_tokens` when set.
///
/// `model` is the configured fallback; `ChatRequest::model` overrides it.
pub fn build_cloud_request(model: &str, request: &ChatRequest) -> Result<Value, RouterError> {
    validate_chat_request(request)?;
    let model = resolve_model(model, request);
    if model.trim().is_empty() {
        return Err(RouterError::Config(
            "a cloud model name is required (RouterConfig::model or ChatRequest::model)"
                .to_string(),
        ));
    }

    let mut messages: Vec<Value> = Vec::new();
    if let Some(system) = &request.system {
        messages.push(message_to_cloud_json(&ChatMessage::system(system.clone())));
    }
    messages.extend(request.messages.iter().map(message_to_cloud_json));

    let mut body = Map::new();
    body.insert("model".to_string(), Value::String(model.to_string()));
    body.insert("messages".to_string(), Value::Array(messages));
    body.insert("stream".to_string(), Value::Bool(false));

    let tools = sorted_tool_specs(request);
    if !tools.is_empty() {
        body.insert(
            "tools".to_string(),
            Value::Array(tools.iter().map(tool_to_cloud_json).collect()),
        );
    }
    if let Some(temperature) = request.temperature {
        let number = serde_json::Number::from_f64(f64::from(temperature)).ok_or_else(|| {
            RouterError::InvalidRequest("temperature is not a finite JSON number".to_string())
        })?;
        body.insert("temperature".to_string(), Value::Number(number));
    }
    if let Some(max_tokens) = request.max_tokens {
        body.insert("max_tokens".to_string(), Value::from(max_tokens));
    }

    Ok(Value::Object(body))
}

/// Extract assistant text from `message.content`.
///
/// `null` becomes an empty string; a string is used as-is; content-part arrays
/// (vision-style responses) have their `text` fields concatenated.
fn extract_content(content: &Value) -> Result<String, RouterError> {
    match content {
        Value::Null => Ok(String::new()),
        Value::String(text) => Ok(text.clone()),
        Value::Array(parts) => {
            let mut text = String::new();
            for part in parts {
                match part {
                    Value::String(piece) => text.push_str(piece),
                    Value::Object(object) => {
                        if let Some(piece) = object.get("text").and_then(Value::as_str) {
                            text.push_str(piece);
                        }
                    }
                    other => {
                        return Err(RouterError::CloudProtocol(format!(
                            "unsupported message.content part: {other}"
                        )));
                    }
                }
            }
            Ok(text)
        }
        other => Err(RouterError::CloudProtocol(format!(
            "message.content must be a string, null or content-part array, got {other}"
        ))),
    }
}

/// Parse a provider tool-call `arguments` field.
///
/// * string containing JSON → parsed JSON value;
/// * empty or whitespace-only string, or null → empty object;
/// * non-empty string that is not valid JSON → preserved verbatim as a JSON
///   string so the caller can report the malformed call instead of losing it;
/// * object/array/number/bool → preserved as-is.
fn parse_tool_arguments(raw: Option<&Value>) -> Value {
    match raw {
        None | Some(Value::Null) => json!({}),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                json!({})
            } else {
                serde_json::from_str::<Value>(trimmed)
                    .unwrap_or_else(|_| Value::String(text.clone()))
            }
        }
        Some(other) => other.clone(),
    }
}

/// Parse one wire tool-call object into a [`ToolCall`].
fn parse_one_tool_call(index: usize, value: &Value) -> Result<ToolCall, RouterError> {
    let object = value.as_object().ok_or_else(|| {
        RouterError::CloudProtocol(format!("tool_calls[{index}] must be an object"))
    })?;
    let id = object
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("call_{index}"));
    let function = object.get("function").ok_or_else(|| {
        RouterError::CloudProtocol(format!("tool_calls[{index}] is missing `function`"))
    })?;
    let name = function
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.trim().is_empty())
        .ok_or_else(|| {
            RouterError::CloudProtocol(format!(
                "tool_calls[{index}].function.name is missing or empty"
            ))
        })?;
    let arguments = parse_tool_arguments(function.get("arguments"));
    let call_type = object
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("function");
    if call_type != "function" {
        return Err(RouterError::CloudProtocol(format!(
            "tool_calls[{index}] has unsupported type `{call_type}`"
        )));
    }
    Ok(ToolCall {
        id,
        name: name.to_string(),
        arguments,
    })
}

fn extract_usage(usage: Option<&Value>) -> Option<Usage> {
    let usage = usage?.as_object()?;
    let field = |key: &str| {
        usage
            .get(key)
            .and_then(Value::as_u64)
            .map(|value| value.min(u64::from(u32::MAX)) as u32)
    };
    let prompt_tokens = field("prompt_tokens").unwrap_or(0);
    let completion_tokens = field("completion_tokens").unwrap_or(0);
    let total_tokens =
        field("total_tokens").unwrap_or(prompt_tokens.saturating_add(completion_tokens));
    Some(Usage {
        prompt_tokens,
        completion_tokens,
        total_tokens,
    })
}

/// Parse an OpenAI-compatible Chat Completions response body.
///
/// Handles:
/// - `content` as string, null (tool-call-only replies) or content-part array;
/// - multiple parallel `tool_calls` with string or pre-parsed arguments;
/// - the legacy single `function_call` field (mapped to a synthetic call id);
/// - `usage` token accounting when present.
///
/// `route` is attached to the returned [`ChatResponse`] unchanged.
pub fn parse_cloud_response(
    body: &Value,
    route: RouteDecision,
) -> Result<ChatResponse, RouterError> {
    let root = body.as_object().ok_or_else(|| {
        RouterError::CloudProtocol("response body is not a JSON object".to_string())
    })?;

    let choices = match root.get("choices") {
        Some(Value::Array(choices)) => choices,
        Some(_) => {
            return Err(RouterError::CloudProtocol(
                "`choices` is not an array".to_string(),
            ));
        }
        None => {
            let detail = root
                .get("error")
                .map(describe_error)
                .unwrap_or_else(|| "response has no `choices` field".to_string());
            return Err(RouterError::CloudProtocol(detail));
        }
    };
    let choice = choices
        .first()
        .ok_or_else(|| RouterError::CloudProtocol("`choices` array is empty".to_string()))?;
    let message = choice.get("message").ok_or_else(|| {
        RouterError::CloudProtocol("choices[0] has no `message` object".to_string())
    })?;
    let message_object = message.as_object().ok_or_else(|| {
        RouterError::CloudProtocol("choices[0].message is not an object".to_string())
    })?;

    let content = extract_content(message_object.get("content").unwrap_or(&Value::Null))?;

    let mut tool_calls: Vec<ToolCall> = Vec::new();
    match message_object.get("tool_calls") {
        Some(Value::Array(calls)) => {
            for (index, call) in calls.iter().enumerate() {
                tool_calls.push(parse_one_tool_call(index, call)?);
            }
        }
        Some(Value::Null) | None => {}
        Some(_) => {
            return Err(RouterError::CloudProtocol(
                "choices[0].message.tool_calls is not an array".to_string(),
            ));
        }
    }

    if tool_calls.is_empty() {
        if let Some(function_call) = message_object
            .get("function_call")
            .filter(|value| value.is_object())
        {
            let name = function_call
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.trim().is_empty())
                .ok_or_else(|| {
                    RouterError::CloudProtocol("legacy function_call is missing `name`".to_string())
                })?;
            tool_calls.push(ToolCall {
                id: "call_legacy_0".to_string(),
                name: name.to_string(),
                arguments: parse_tool_arguments(function_call.get("arguments")),
            });
        }
    }

    let finish_reason = choice
        .get("finish_reason")
        .and_then(Value::as_str)
        .filter(|reason| !reason.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if tool_calls.is_empty() {
                DEFAULT_FINISH_REASON.to_string()
            } else {
                "tool_calls".to_string()
            }
        });

    let usage = extract_usage(root.get("usage"));

    Ok(ChatResponse {
        content,
        tool_calls,
        finish_reason,
        route,
        usage,
    })
}

/// Render an `error` object/string from a provider response as text.
pub fn describe_error(error: &Value) -> String {
    match error {
        Value::String(text) => text.clone(),
        Value::Object(object) => {
            let message = object
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("provider returned an error");
            match object.get("type").and_then(Value::as_str) {
                Some(kind) if !kind.is_empty() => format!("{kind}: {message}"),
                _ => message.to_string(),
            }
        }
        other => other.to_string(),
    }
}

/// Truncate an error body for inclusion in [`RouterError::CloudStatus`].
pub fn truncate_body(body: &str, max_chars: usize) -> String {
    let trimmed = body.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let mut out: String = trimmed.chars().take(max_chars).collect();
    out.push('…');
    out
}
