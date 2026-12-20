//! Stable prompt prefix hashing.
//!
//! The digest covers exactly the cacheable part of a chat request: the system
//! prompt (plus any leading `system` messages) and the canonically sorted tool
//! declarations. Conversation turns and generation parameters are deliberately
//! excluded so that multi-turn conversations keep the same prefix digest.

use serde_json::{json, Map, Value};

use crate::types::{ChatMessage, ChatRequest, ToolSpec};

/// Version tag mixed into the digest preimage.
pub const PREFIX_DIGEST_SCHEMA: &str = "qat.prefix.v1";

/// Serialize a JSON value with object keys sorted recursively and no
/// insignificant whitespace.
///
/// `serde_json::Map` key ordering depends on crate features (`preserve_order`),
/// so the digest must not rely on it.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(&number.to_string()),
        Value::String(text) => match serde_json::to_string(text) {
            Ok(encoded) => out.push_str(&encoded),
            Err(_) => out.push_str("\"\""),
        },
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                match serde_json::to_string(key.as_str()) {
                    Ok(encoded) => out.push_str(&encoded),
                    Err(_) => out.push_str("\"\""),
                }
                out.push(':');
                if let Some(item) = map.get(key.as_str()) {
                    write_canonical(item, out);
                }
            }
            out.push('}');
        }
    }
}

/// Convert one tool declaration to the OpenAI Chat Completions `tools` entry.
///
/// The same canonical form is used for hashing and for the outgoing request,
/// so the digest always describes the tool schema the model actually sees.
pub fn tool_to_cloud_json(tool: &ToolSpec) -> Value {
    let parameters = if tool.parameters.is_null() {
        json!({"type": "object", "properties": {}})
    } else {
        tool.parameters.clone()
    };
    json!({
        "type": "function",
        "function": {
            "name": tool.name,
            "description": tool.description,
            "parameters": parameters,
        }
    })
}

/// Tool declarations in canonical order, with exact duplicates removed.
///
/// Ordering is by tool name (then by the canonical JSON of the whole
/// declaration as a tie-breaker), so permuting the input list cannot change
/// the digest or the outgoing request.
pub fn sorted_tool_specs(request: &ChatRequest) -> Vec<ToolSpec> {
    let mut keyed: Vec<(String, String, ToolSpec)> = request
        .tools
        .iter()
        .map(|tool| {
            let canonical = canonical_json(&tool_to_cloud_json(tool));
            (tool.name.clone(), canonical, tool.clone())
        })
        .collect();
    keyed.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    keyed.dedup_by(|left, right| left.0 == right.0 && left.1 == right.1);
    keyed.into_iter().map(|(_, _, tool)| tool).collect()
}

/// Build the stable system prefix in wire order: the top-level `system`
/// prompt (when present) followed by any leading `system` messages.
pub fn stable_system_prefix(request: &ChatRequest) -> Vec<ChatMessage> {
    let mut prefix = Vec::new();
    if let Some(system) = &request.system {
        prefix.push(ChatMessage::system(system.clone()));
    }
    for message in &request.messages {
        if message.is_system() {
            prefix.push(message.clone());
        } else {
            break;
        }
    }
    prefix
}

/// Build the canonical preimage that is hashed for a request.
pub fn prefix_preimage(request: &ChatRequest) -> Value {
    let system: Vec<Value> = stable_system_prefix(request)
        .into_iter()
        .map(|message| json!({"role": "system", "content": message.content}))
        .collect();
    let tools: Vec<Value> = sorted_tool_specs(request)
        .iter()
        .map(tool_to_cloud_json)
        .collect();
    json!({
        "schema": PREFIX_DIGEST_SCHEMA,
        "system": system,
        "tools": tools,
    })
}

/// BLAKE3 digest (64 lowercase hex characters) of the stable system prefix and
/// the canonically sorted tool declarations.
///
/// Changing user/assistant/tool turns, `temperature`, `max_tokens`, or the
/// `model` override does not change the digest. Re-ordering tools or object
/// keys inside tool schemas does not change it either.
pub fn prefix_digest(request: impl std::borrow::Borrow<ChatRequest>) -> String {
    let request = request.borrow();
    let preimage = canonical_json(&prefix_preimage(request));
    blake3::hash(preimage.as_bytes()).to_hex().to_string()
}

/// True when two requests have the same stable prefix.
pub fn same_prefix(left: &ChatRequest, right: &ChatRequest) -> bool {
    prefix_digest(left) == prefix_digest(right)
}

/// True when a JSON value is an object (helper kept public for schema tests).
pub fn is_object_schema(value: &Value) -> bool {
    matches!(value, Value::Object(map) if map.contains_key("type") || map.is_empty())
}

/// True when two JSON objects have identical canonical encodings.
pub fn json_equivalent(left: &Value, right: &Value) -> bool {
    canonical_json(left) == canonical_json(right)
}

/// Helper that returns the canonical JSON of a tool's parameter schema.
pub fn canonical_schema(tool: &ToolSpec) -> String {
    canonical_json(&tool.parameters)
}

/// Collect object keys in sorted order (used by the canonicalizer tests).
pub fn sorted_object_keys(map: &Map<String, Value>) -> Vec<&String> {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    keys
}
