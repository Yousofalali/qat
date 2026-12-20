//! Core wire and routing types shared by the router, the cloud client and
//! local backends.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The role of a message in an OpenAI-style chat transcript.
pub const ROLE_SYSTEM: &str = "system";
pub const ROLE_USER: &str = "user";
pub const ROLE_ASSISTANT: &str = "assistant";
pub const ROLE_TOOL: &str = "tool";

/// One chat message.
///
/// `tool_call_id` is only meaningful for `role = "tool"` messages and is
/// omitted from serialized JSON when absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

impl ChatMessage {
    /// Build a message with an explicit role.
    pub fn new(role: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            content: content.into(),
            tool_call_id: None,
        }
    }

    /// Build a `system` message.
    pub fn system(content: impl Into<String>) -> Self {
        Self::new(ROLE_SYSTEM, content)
    }

    /// Build a `user` message.
    pub fn user(content: impl Into<String>) -> Self {
        Self::new(ROLE_USER, content)
    }

    /// Build an `assistant` message.
    pub fn assistant(content: impl Into<String>) -> Self {
        Self::new(ROLE_ASSISTANT, content)
    }

    /// Build a `tool` result message bound to the originating tool call.
    pub fn tool(tool_call_id: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: ROLE_TOOL.to_string(),
            content: content.into(),
            tool_call_id: Some(tool_call_id.into()),
        }
    }

    /// Attach a `tool_call_id` to this message (builder style).
    pub fn with_tool_call_id(mut self, tool_call_id: impl Into<String>) -> Self {
        self.tool_call_id = Some(tool_call_id.into());
        self
    }

    /// True when the role is `system` (case-insensitive).
    pub fn is_system(&self) -> bool {
        self.role.eq_ignore_ascii_case(ROLE_SYSTEM)
    }
}

/// Declaration of a callable tool exposed to the model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolSpec {
    /// Function name, e.g. `ledger_append_node`.
    pub name: String,
    /// Human/model readable description.
    pub description: String,
    /// JSON Schema for the function arguments (usually an object schema).
    pub parameters: Value,
}

impl ToolSpec {
    /// Create a tool specification.
    pub fn new(name: impl Into<String>, description: impl Into<String>, parameters: Value) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            parameters,
        }
    }

    /// Create a tool specification whose parameters are an empty object schema.
    pub fn no_arguments(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self::new(
            name,
            description,
            serde_json::json!({"type": "object", "properties": {}}),
        )
    }

    /// Replace the parameter schema.
    pub fn with_parameters(mut self, parameters: Value) -> Self {
        self.parameters = parameters;
        self
    }
}

/// A tool invocation requested by the model.
///
/// `arguments` is the parsed JSON value of the OpenAI `function.arguments`
/// string. When the provider emits syntactically invalid JSON the raw string is
/// preserved as a JSON string instead of silently dropping the call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    /// Provider-assigned call id; echoed in the matching `role = "tool"` message.
    pub id: String,
    /// Name of the function to invoke.
    pub name: String,
    /// Parsed JSON arguments (empty object when the provider sent null/empty).
    pub arguments: Value,
}

impl ToolCall {
    /// Create a tool call with explicit arguments.
    pub fn new(id: impl Into<String>, name: impl Into<String>, arguments: Value) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            arguments,
        }
    }

    /// Serialize the arguments as compact JSON text.
    pub fn arguments_json(&self) -> String {
        self.arguments.to_string()
    }

    /// Borrow the arguments as a JSON object when they are one.
    pub fn arguments_object(&self) -> Option<&serde_json::Map<String, Value>> {
        self.arguments.as_object()
    }
}

/// A chat completion request.
///
/// # Stable prefix
///
/// `system` and the leading `system` messages in `messages` form the stable
/// prefix that is hashed by [`crate::prefix_digest`]. `tools` are sorted
/// canonically before hashing and before being sent, so re-ordering the tool
/// list never invalidates the prefix. `model`, `temperature`, `max_tokens` are
/// generation controls and are not part of the prefix digest.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ChatRequest {
    /// Conversation messages in order.
    #[serde(default)]
    pub messages: Vec<ChatMessage>,
    /// Optional system prompt prepended before `messages`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
    /// Optional tool declarations; sent and hashed in canonical sorted order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<ToolSpec>,
    /// Sampling temperature passed through to the cloud endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    /// Response token budget passed through to the cloud endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    /// Per-request model override; defaults to [`crate::RouterConfig::model`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

impl ChatRequest {
    /// Create a request from an explicit message list.
    pub fn new(messages: Vec<ChatMessage>) -> Self {
        Self {
            messages,
            ..Self::default()
        }
    }

    /// Create a single-turn user request.
    pub fn user(prompt: impl Into<String>) -> Self {
        Self::new(vec![ChatMessage::user(prompt)])
    }

    /// Create a single-turn request with a stable system prompt.
    pub fn system_user(system: impl Into<String>, prompt: impl Into<String>) -> Self {
        Self::new(vec![ChatMessage::user(prompt)]).with_system(system)
    }

    /// Set the stable system prompt.
    pub fn with_system(mut self, system: impl Into<String>) -> Self {
        self.system = Some(system.into());
        self
    }

    /// Append a message.
    pub fn push_message(mut self, message: ChatMessage) -> Self {
        self.messages.push(message);
        self
    }

    /// Replace the tool list.
    pub fn with_tools(mut self, tools: Vec<ToolSpec>) -> Self {
        self.tools = tools;
        self
    }

    /// Append one tool declaration.
    pub fn with_tool(mut self, tool: ToolSpec) -> Self {
        self.tools.push(tool);
        self
    }

    /// Set the sampling temperature.
    pub fn with_temperature(mut self, temperature: f32) -> Self {
        self.temperature = Some(temperature);
        self
    }

    /// Set the response token budget.
    pub fn with_max_tokens(mut self, max_tokens: u32) -> Self {
        self.max_tokens = Some(max_tokens);
        self
    }

    /// Override the configured cloud model for this request.
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    /// Compute the stable prefix digest for this request.
    pub fn prefix_digest(&self) -> String {
        crate::prefix::prefix_digest(self)
    }

    /// Return the last message with a non-empty content body.
    pub fn last_non_empty_message(&self) -> Option<&ChatMessage> {
        self.messages
            .iter()
            .rev()
            .find(|message| !message.content.trim().is_empty())
    }
}

impl From<&str> for ChatRequest {
    fn from(prompt: &str) -> Self {
        ChatRequest::user(prompt)
    }
}

impl From<String> for ChatRequest {
    fn from(prompt: String) -> Self {
        ChatRequest::user(prompt)
    }
}

/// Token accounting reported by the cloud endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Usage {
    #[serde(default)]
    pub prompt_tokens: u32,
    #[serde(default)]
    pub completion_tokens: u32,
    #[serde(default)]
    pub total_tokens: u32,
}

/// Why a request is served locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalReason {
    /// `RouterConfig::force_local` is enabled.
    ForcedLocal,
    /// The operator engaged the air-gap switch; no egress is attempted.
    AirGap,
    /// The endpoint is remote and no API key is configured.
    NoApiKey,
    /// The last connectivity probe (or a prior transport failure) marked the
    /// cloud unreachable.
    Offline,
    /// A cloud attempt failed at the transport layer.
    CloudUnreachable,
    /// A cloud attempt received a non-success HTTP status.
    CloudHttpError,
    /// A cloud attempt returned a body that could not be parsed.
    CloudProtocolError,
}

impl LocalReason {
    /// Stable machine-readable identifier (matches the serde representation).
    pub fn as_str(&self) -> &'static str {
        match self {
            LocalReason::ForcedLocal => "forced_local",
            LocalReason::AirGap => "air_gap",
            LocalReason::NoApiKey => "no_api_key",
            LocalReason::Offline => "offline",
            LocalReason::CloudUnreachable => "cloud_unreachable",
            LocalReason::CloudHttpError => "cloud_http_error",
            LocalReason::CloudProtocolError => "cloud_protocol_error",
        }
    }
}

impl fmt::Display for LocalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The route selected for a completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RouteDecision {
    /// The OpenAI-compatible cloud endpoint will be used.
    Cloud { endpoint: String, model: String },
    /// Inference stays on the local survival path for the stated reason.
    Local { reason: LocalReason },
}

impl RouteDecision {
    /// True when the cloud endpoint is selected.
    pub fn is_cloud(&self) -> bool {
        matches!(self, RouteDecision::Cloud { .. })
    }

    /// True when the local path is selected.
    pub fn is_local(&self) -> bool {
        matches!(self, RouteDecision::Local { .. })
    }

    /// The configured endpoint when this is a cloud route.
    pub fn endpoint(&self) -> Option<&str> {
        match self {
            RouteDecision::Cloud { endpoint, .. } => Some(endpoint),
            RouteDecision::Local { .. } => None,
        }
    }

    /// The model name when this is a cloud route.
    pub fn model(&self) -> Option<&str> {
        match self {
            RouteDecision::Cloud { model, .. } => Some(model),
            RouteDecision::Local { .. } => None,
        }
    }

    /// The local reason when this is a local route.
    pub fn reason(&self) -> Option<LocalReason> {
        match self {
            RouteDecision::Local { reason } => Some(*reason),
            RouteDecision::Cloud { .. } => None,
        }
    }
}

impl fmt::Display for RouteDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RouteDecision::Cloud { endpoint, model } => {
                write!(f, "cloud({model} @ {endpoint})")
            }
            RouteDecision::Local { reason } => write!(f, "local({reason})"),
        }
    }
}

/// A completed chat response, regardless of which route served it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatResponse {
    /// Assistant text (empty when the model replied only with tool calls).
    pub content: String,
    /// Tool calls in provider order; multiple entries represent parallel calls.
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
    /// Provider finish reason, or `"local_survival"` for the offline responder.
    pub finish_reason: String,
    /// The route that actually served the response.
    pub route: RouteDecision,
    /// Token accounting when the provider reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
}

impl ChatResponse {
    /// True when the response requested one or more tool calls.
    pub fn has_tool_calls(&self) -> bool {
        !self.tool_calls.is_empty()
    }
}

/// Result of scoring one log line for anomaly likelihood.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnomalyScore {
    /// Anomaly probability/score in `[0.0, 1.0]`; higher means more anomalous.
    pub score: f32,
    /// Whether `score` crossed the backend's decision threshold.
    pub is_anomaly: bool,
    /// Backend identifier, e.g. `statistical:online-token-rarity` or `onnx:anomaly.onnx`.
    pub backend: String,
}
