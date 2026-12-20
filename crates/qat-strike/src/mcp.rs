//! JSON-RPC 2.0 MCP over stdio, plus the scope-gated router facade.
//!
//! [`McpClient`] spawns a Model Context Protocol server as a child process and
//! speaks newline-delimited JSON-RPC 2.0 on its stdin/stdout, as required by
//! the MCP stdio transport. A dedicated reader task routes responses to
//! waiting callers, answers server→client `ping` requests, ignores
//! notifications, bounds every message, and fails outstanding calls when the
//! server closes its stdout. Every request has an explicit deadline.
//!
//! [`ScopedMcpRouter`] is the only path through which the rest of QAT Strike
//! forwards tool calls: it applies facet gating from the tool catalog and then
//! calls `runtime.authorize("mcp:<tool>", target)` **before** the client sends
//! anything. A denied call never reaches the server process.

use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use qat_core_lib::scope::{Authorization, ScopeTarget};
use qat_core_lib::QatRuntime;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::{oneshot, Mutex as AsyncMutex};

use crate::catalog::{ToolFacet, ToolRegistry};
use crate::error::StrikeError;

/// Protocol revision sent in the MCP `initialize` request.
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

/// Bounds and deadlines for an [`McpClient`].
#[derive(Debug, Clone)]
pub struct McpClientConfig {
    /// Deadline for one JSON-RPC request/response round trip.
    pub request_timeout: Duration,
    /// How long `shutdown` waits for the server to exit after stdin closes.
    pub shutdown_timeout: Duration,
    /// Maximum accepted length of one JSON-RPC line in either direction.
    pub max_message_bytes: usize,
    /// Number of trailing stderr bytes retained for diagnostics.
    pub stderr_tail_bytes: usize,
    /// Additional environment variables for the server process.
    pub extra_env: Vec<(String, String)>,
}

impl Default for McpClientConfig {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(10),
            shutdown_timeout: Duration::from_secs(2),
            max_message_bytes: 4 * 1024 * 1024,
            stderr_tail_bytes: 8 * 1024,
            extra_env: Vec::new(),
        }
    }
}

/// A tool advertised by an MCP server's `tools/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpTool {
    /// Tool name used in `tools/call`.
    pub name: String,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// JSON Schema of the tool arguments.
    #[serde(default = "default_input_schema", rename = "inputSchema")]
    pub input_schema: Value,
    /// Optional JSON Schema of structured tool output.
    #[serde(
        default,
        rename = "outputSchema",
        skip_serializing_if = "Option::is_none"
    )]
    pub output_schema: Option<Value>,
    /// Optional opaque annotations supplied by the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
}

fn default_input_schema() -> Value {
    json!({"type": "object", "properties": {}})
}

/// One content block of an MCP tool result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpContentBlock {
    /// Block type (`text`, `image`, `resource`, ...).
    #[serde(rename = "type")]
    pub kind: String,
    /// Text content for `text` blocks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Any additional block fields (URI, MIME type, ...).
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

/// Result of a `tools/call` request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpToolResult {
    /// Content blocks returned by the tool.
    #[serde(default)]
    pub content: Vec<McpContentBlock>,
    /// True when the server reports a tool-level failure.
    #[serde(default, rename = "isError")]
    pub is_error: bool,
    /// Optional structured content.
    #[serde(
        default,
        rename = "structuredContent",
        skip_serializing_if = "Option::is_none"
    )]
    pub structured_content: Option<Value>,
}

impl McpToolResult {
    /// Concatenate the text blocks with newlines.
    pub fn text(&self) -> String {
        self.content
            .iter()
            .filter_map(|block| block.text.as_deref())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Structured content, when the server returned any.
    pub fn structured(&self) -> Option<&Value> {
        self.structured_content.as_ref()
    }
}

/// Result of the MCP `initialize` handshake.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpInitializeResult {
    /// Protocol revision selected by the server.
    #[serde(rename = "protocolVersion")]
    pub protocol_version: String,
    /// Server capability object.
    #[serde(default)]
    pub capabilities: Value,
    /// Server name and version.
    #[serde(default, rename = "serverInfo")]
    pub server_info: Option<McpServerInfo>,
    /// Optional usage instructions.
    #[serde(default)]
    pub instructions: Option<String>,
}

/// Server identity reported during `initialize`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpServerInfo {
    /// Server name.
    pub name: String,
    /// Server version.
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ListToolsPage {
    #[serde(default)]
    tools: Vec<McpTool>,
    #[serde(default, rename = "nextCursor")]
    next_cursor: Option<String>,
}

struct PendingRequest {
    method: String,
    sender: oneshot::Sender<Result<Value, StrikeError>>,
}

/// A live MCP stdio client. Cheap to share through an `Arc`.
pub struct McpClient {
    child: AsyncMutex<Option<Child>>,
    stdin: Arc<AsyncMutex<Option<ChildStdin>>>,
    pending: Arc<StdMutex<HashMap<u64, PendingRequest>>>,
    next_id: AtomicU64,
    config: McpClientConfig,
    stderr_tail: Arc<StdMutex<Vec<u8>>>,
    reader: StdMutex<Option<tokio::task::JoinHandle<()>>>,
    initialized: StdMutex<Option<McpInitializeResult>>,
    closed: Arc<AtomicBool>,
}

impl McpClient {
    /// Spawn an MCP server process and start its reader task.
    ///
    /// `command` is executed directly (never through a shell); `args` are
    /// passed as an argv vector.
    pub async fn spawn<A, S>(command: impl AsRef<OsStr>, args: A) -> Result<Self, StrikeError>
    where
        A: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        Self::spawn_with_config(command, args, McpClientConfig::default()).await
    }

    /// Spawn an MCP server with explicit bounds and deadlines.
    pub async fn spawn_with_config<A, S>(
        command: impl AsRef<OsStr>,
        args: A,
        config: McpClientConfig,
    ) -> Result<Self, StrikeError>
    where
        A: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut command_line = Command::new(command.as_ref());
        command_line
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for (key, value) in &config.extra_env {
            command_line.env(key, value);
        }
        let mut child = command_line.spawn().map_err(|error| {
            StrikeError::McpTransport(format!(
                "failed to spawn MCP server `{}`: {error}",
                command.as_ref().to_string_lossy()
            ))
        })?;
        let stdin = child.stdin.take().ok_or_else(|| {
            StrikeError::McpTransport("spawned server has no stdin pipe".to_string())
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            StrikeError::McpTransport("spawned server has no stdout pipe".to_string())
        })?;
        let stderr = child.stderr.take();

        let stdin = Arc::new(AsyncMutex::new(Some(stdin)));
        let pending: Arc<StdMutex<HashMap<u64, PendingRequest>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let stderr_tail: Arc<StdMutex<Vec<u8>>> = Arc::new(StdMutex::new(Vec::new()));
        let closed = Arc::new(AtomicBool::new(false));

        if let Some(stderr) = stderr {
            let tail = Arc::clone(&stderr_tail);
            let limit = config.stderr_tail_bytes.max(256);
            tokio::spawn(async move {
                drain_stderr(stderr, tail, limit).await;
            });
        }

        let reader_handle = {
            let pending = Arc::clone(&pending);
            let stdin = Arc::clone(&stdin);
            let closed = Arc::clone(&closed);
            let max_message_bytes = config.max_message_bytes.max(1_024);
            tokio::spawn(async move {
                reader_loop(stdout, pending, stdin, closed, max_message_bytes).await;
            })
        };

        Ok(Self {
            child: AsyncMutex::new(Some(child)),
            stdin,
            pending,
            next_id: AtomicU64::new(0),
            config,
            stderr_tail,
            reader: StdMutex::new(Some(reader_handle)),
            initialized: StdMutex::new(None),
            closed,
        })
    }

    /// Replace the deadline applied to requests started after this call.
    ///
    /// A request already waiting keeps the deadline it started with. The
    /// reader task copies the message-size bound at spawn, so this changes
    /// only `request_timeout`.
    pub fn set_request_timeout(&mut self, timeout: Duration) {
        self.config.request_timeout = timeout;
    }

    /// Perform the MCP `initialize` / `notifications/initialized` handshake.
    /// Calling it again returns the cached server result.
    pub async fn initialize(&self) -> Result<McpInitializeResult, StrikeError> {
        let existing = {
            let guard = self
                .initialized
                .lock()
                .map_err(|_| StrikeError::Mcp("initialize state lock poisoned".to_string()))?;
            guard.clone()
        };
        if let Some(existing) = existing {
            return Ok(existing);
        }
        let params = json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "qat-strike",
                "version": env!("CARGO_PKG_VERSION"),
            }
        });
        let raw = self.request("initialize", params).await?;
        let parsed: McpInitializeResult = serde_json::from_value(raw).map_err(|error| {
            StrikeError::Mcp(format!("invalid initialize result from server: {error}"))
        })?;
        self.notify("notifications/initialized", None).await?;
        {
            let mut guard = self
                .initialized
                .lock()
                .map_err(|_| StrikeError::Mcp("initialize state lock poisoned".to_string()))?;
            *guard = Some(parsed.clone());
        }
        Ok(parsed)
    }

    /// List every tool advertised by the server, following pagination cursors
    /// with a bounded number of pages.
    pub async fn list_tools(&self) -> Result<Vec<McpTool>, StrikeError> {
        let mut tools: Vec<McpTool> = Vec::new();
        let mut cursor: Option<String> = None;
        let mut pages = 0usize;
        loop {
            if pages >= 64 {
                return Err(StrikeError::Mcp(
                    "tools/list pagination exceeded 64 pages".to_string(),
                ));
            }
            let params = match &cursor {
                Some(value) => json!({ "cursor": value }),
                None => json!({}),
            };
            let raw = self.request("tools/list", params).await?;
            let page: ListToolsPage = serde_json::from_value(raw).map_err(|error| {
                StrikeError::Mcp(format!("invalid tools/list result from server: {error}"))
            })?;
            tools.extend(page.tools);
            if tools.len() > 1_024 {
                return Err(StrikeError::Mcp(
                    "server advertised more than 1024 tools".to_string(),
                ));
            }
            pages += 1;
            match page.next_cursor {
                Some(next) if !next.is_empty() => {
                    if cursor.as_deref() == Some(next.as_str()) {
                        return Err(StrikeError::Mcp(
                            "tools/list cursor did not advance".to_string(),
                        ));
                    }
                    cursor = Some(next);
                }
                _ => break,
            }
        }
        Ok(tools)
    }

    /// Invoke a tool with a JSON arguments object and parse the MCP result.
    pub async fn call_tool(
        &self,
        name: &str,
        arguments: Value,
    ) -> Result<McpToolResult, StrikeError> {
        if name.trim().is_empty() || name.trim() != name || name.chars().any(char::is_control) {
            return Err(StrikeError::InvalidInput(
                "MCP tool name must be a non-empty, control-free token".to_string(),
            ));
        }
        if !arguments.is_object() && !arguments.is_null() {
            return Err(StrikeError::InvalidInput(
                "MCP tool arguments must be a JSON object".to_string(),
            ));
        }
        let params = json!({ "name": name, "arguments": arguments });
        let raw = self.request("tools/call", params).await?;
        serde_json::from_value(raw).map_err(|error| {
            StrikeError::Mcp(format!("invalid tools/call result from server: {error}"))
        })
    }

    /// Send a JSON-RPC `ping` request.
    pub async fn ping(&self) -> Result<(), StrikeError> {
        self.request("ping", json!({})).await.map(|_| ())
    }

    /// Last bytes written to the server's stderr, lossily decoded.
    pub fn stderr_tail(&self) -> String {
        self.stderr_tail
            .lock()
            .map(|guard| String::from_utf8_lossy(&guard).into_owned())
            .unwrap_or_default()
    }

    /// Cached result of a completed `initialize` handshake.
    pub fn server_info(&self) -> Option<McpInitializeResult> {
        self.initialized.lock().ok().and_then(|guard| guard.clone())
    }

    /// True after the server closed stdout or the client shut down.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Close stdin, wait (bounded) for the server to exit, then terminate it if
    /// necessary. Safe to call more than once.
    pub async fn shutdown(&self) -> Result<(), StrikeError> {
        {
            let mut guard = self.stdin.lock().await;
            guard.take();
        }
        let mut outcome = Ok(());
        {
            let mut guard = self.child.lock().await;
            if let Some(child) = guard.as_mut() {
                match tokio::time::timeout(self.config.shutdown_timeout, child.wait()).await {
                    Ok(Ok(_status)) => {}
                    Ok(Err(error)) => {
                        outcome = Err(StrikeError::McpTransport(format!(
                            "waiting for MCP server exit failed: {error}"
                        )));
                    }
                    Err(_) => {
                        let _ = child.start_kill();
                        let _ =
                            tokio::time::timeout(Duration::from_millis(750), child.wait()).await;
                        outcome = Err(StrikeError::McpTransport(format!(
                            "MCP server did not exit within {} ms and was terminated",
                            self.config.shutdown_timeout.as_millis()
                        )));
                    }
                }
            }
        }
        self.closed.store(true, Ordering::SeqCst);
        fail_pending(&self.pending, "client shut down");
        let handle = self.reader.lock().ok().and_then(|mut guard| guard.take());
        if let Some(handle) = handle {
            let _ = tokio::time::timeout(Duration::from_millis(750), handle).await;
        }
        outcome
    }

    async fn notify(&self, method: &str, params: Option<Value>) -> Result<(), StrikeError> {
        let mut message = serde_json::Map::new();
        message.insert("jsonrpc".to_string(), json!("2.0"));
        message.insert("method".to_string(), json!(method));
        if let Some(params) = params {
            message.insert("params".to_string(), params);
        }
        self.write_message(&Value::Object(message)).await
    }

    async fn request(&self, method: &str, params: Value) -> Result<Value, StrikeError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(StrikeError::McpClosed {
                method: method.to_string(),
                detail: "client is closed".to_string(),
            });
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let (sender, receiver) = oneshot::channel();
        {
            let mut pending = self
                .pending
                .lock()
                .map_err(|_| StrikeError::Mcp("pending request map poisoned".to_string()))?;
            pending.insert(
                id,
                PendingRequest {
                    method: method.to_string(),
                    sender,
                },
            );
        }
        let message = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        if let Err(error) = self.write_message(&message).await {
            self.remove_pending(id);
            return Err(error);
        }
        match tokio::time::timeout(self.config.request_timeout, receiver).await {
            Err(_) => {
                self.remove_pending(id);
                Err(StrikeError::McpTimeout {
                    method: method.to_string(),
                    timeout_ms: self.config.request_timeout.as_millis() as u64,
                })
            }
            Ok(Err(_)) => Err(StrikeError::McpClosed {
                method: method.to_string(),
                detail: "response channel closed".to_string(),
            }),
            Ok(Ok(Ok(value))) => Ok(value),
            Ok(Ok(Err(error))) => Err(error),
        }
    }

    async fn write_message(&self, message: &Value) -> Result<(), StrikeError> {
        let mut line = serde_json::to_string(message)
            .map_err(|error| StrikeError::McpTransport(format!("serialize JSON-RPC: {error}")))?;
        line.push('\n');
        let limit = self.config.max_message_bytes.max(1_024);
        if line.len() > limit {
            return Err(StrikeError::McpTransport(format!(
                "outgoing MCP message is {} bytes (limit {limit})",
                line.len()
            )));
        }
        write_line(&self.stdin, line.as_bytes()).await
    }

    fn remove_pending(&self, id: u64) {
        if let Ok(mut pending) = self.pending.lock() {
            pending.remove(&id);
        }
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.child.try_lock() {
            if let Some(child) = guard.as_mut() {
                let _ = child.start_kill();
            }
        }
    }
}

async fn write_line(
    stdin: &Arc<AsyncMutex<Option<ChildStdin>>>,
    bytes: &[u8],
) -> Result<(), StrikeError> {
    let mut guard = stdin.lock().await;
    let Some(stream) = guard.as_mut() else {
        return Err(StrikeError::McpTransport("MCP stdin is closed".to_string()));
    };
    stream
        .write_all(bytes)
        .await
        .map_err(|error| StrikeError::McpTransport(format!("write to MCP stdin: {error}")))?;
    stream
        .flush()
        .await
        .map_err(|error| StrikeError::McpTransport(format!("flush MCP stdin: {error}")))?;
    Ok(())
}

async fn drain_stderr(mut stderr: ChildStderr, tail: Arc<StdMutex<Vec<u8>>>, limit: usize) {
    let mut buffer = [0u8; 1_024];
    loop {
        match stderr.read(&mut buffer).await {
            Ok(0) => break,
            Ok(read) => {
                if let Ok(mut guard) = tail.lock() {
                    guard.extend_from_slice(&buffer[..read]);
                    if guard.len() > limit {
                        let drop = guard.len() - limit;
                        guard.drain(..drop);
                    }
                }
            }
            Err(_) => break,
        }
    }
}

fn fail_pending(pending: &Arc<StdMutex<HashMap<u64, PendingRequest>>>, detail: &str) {
    let drained: Vec<PendingRequest> = match pending.lock() {
        Ok(mut map) => map.drain().map(|(_, waiter)| waiter).collect(),
        Err(_) => Vec::new(),
    };
    for waiter in drained {
        let _ = waiter.sender.send(Err(StrikeError::McpClosed {
            method: waiter.method,
            detail: detail.to_string(),
        }));
    }
}

async fn read_line_bounded(
    reader: &mut BufReader<ChildStdout>,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut buffer: Vec<u8> = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buffer.is_empty() {
                return Ok(None);
            }
            let line = String::from_utf8(buffer)
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
            return Ok(Some(line));
        }
        let (take, complete) = match available.iter().position(|byte| *byte == b'\n') {
            Some(position) => (position + 1, true),
            None => (available.len(), false),
        };
        if buffer.len() + take > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("MCP message exceeds {max_bytes} bytes"),
            ));
        }
        buffer.extend_from_slice(&available[..take]);
        reader.consume(take);
        if complete {
            let line = String::from_utf8(buffer)
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
            return Ok(Some(line));
        }
    }
}

async fn reader_loop(
    stdout: ChildStdout,
    pending: Arc<StdMutex<HashMap<u64, PendingRequest>>>,
    stdin: Arc<AsyncMutex<Option<ChildStdin>>>,
    closed: Arc<AtomicBool>,
    max_message_bytes: usize,
) {
    let mut reader = BufReader::with_capacity(8 * 1024, stdout);
    let mut close_reason = "MCP server closed stdout".to_string();
    loop {
        match read_line_bounded(&mut reader, max_message_bytes).await {
            Ok(None) => break,
            Ok(Some(line)) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let message: Value = match serde_json::from_str(trimmed) {
                    Ok(value) => value,
                    Err(error) => {
                        close_reason = format!("invalid JSON-RPC message from server: {error}");
                        break;
                    }
                };
                let id = message.get("id").cloned();
                if message.get("method").is_some() {
                    // Server→client request: answer ping, refuse everything else.
                    if let Some(id) = id {
                        let method = message
                            .get("method")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        let response = if method == "ping" {
                            json!({"jsonrpc": "2.0", "id": id, "result": {}})
                        } else {
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {
                                    "code": -32601,
                                    "message": format!("method not supported by qat-strike client: {method}")
                                }
                            })
                        };
                        let mut line = match serde_json::to_string(&response) {
                            Ok(text) => text,
                            Err(error) => {
                                close_reason = format!("failed to serialize server reply: {error}");
                                break;
                            }
                        };
                        line.push('\n');
                        if let Err(error) = write_line(&stdin, line.as_bytes()).await {
                            close_reason = format!("failed to answer server request: {error}");
                            break;
                        }
                    }
                    // Notifications (no id) carry no response obligation.
                    continue;
                }
                let Some(id_value) = id else {
                    continue;
                };
                let Some(id) = id_value.as_u64() else {
                    continue;
                };
                let waiter = pending.lock().ok().and_then(|mut map| map.remove(&id));
                if let Some(waiter) = waiter {
                    let outcome = if let Some(error) = message.get("error") {
                        let code = error.get("code").and_then(Value::as_i64).unwrap_or(-32_603);
                        let text = error
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("server returned an error without a message")
                            .to_string();
                        Err(StrikeError::McpProtocol {
                            code,
                            message: text,
                        })
                    } else {
                        Ok(message.get("result").cloned().unwrap_or(Value::Null))
                    };
                    let _ = waiter.sender.send(outcome);
                }
            }
            Err(error) => {
                close_reason = format!("failed reading from MCP server: {error}");
                break;
            }
        }
    }
    closed.store(true, Ordering::SeqCst);
    fail_pending(&pending, &close_reason);
}

/// Scope-gated MCP router facade.
///
/// `runtime.authorize("mcp:<tool>", target)` is evaluated for every call before
/// the client is touched. The catalog adds a second, operator-controlled gate:
/// a tool whose facet is disabled is refused, unregistered tools are refused
/// when `allow_unregistered` is false, and `discover_tools` hides gated tools.
pub struct ScopedMcpRouter {
    runtime: Arc<QatRuntime>,
    client: Arc<McpClient>,
    registry: ToolRegistry,
    facets: BTreeSet<ToolFacet>,
    allow_unregistered: bool,
}

impl ScopedMcpRouter {
    /// Create a router with the built-in catalog, every facet enabled and
    /// unregistered tools allowed (they still need an `mcp:<tool>` grant).
    pub fn new(runtime: Arc<QatRuntime>, client: Arc<McpClient>) -> Self {
        Self {
            runtime,
            client,
            registry: ToolRegistry::builtin(),
            facets: ToolFacet::ALL.into_iter().collect(),
            allow_unregistered: true,
        }
    }

    /// Replace the tool catalog.
    pub fn with_registry(mut self, registry: ToolRegistry) -> Self {
        self.registry = registry;
        self
    }

    /// Restrict the router to an explicit set of facets.
    pub fn with_facets(mut self, facets: impl IntoIterator<Item = ToolFacet>) -> Self {
        self.facets = facets.into_iter().collect();
        self
    }

    /// Whether tools absent from the catalog may be called (default `true`).
    pub fn with_allow_unregistered(mut self, allow: bool) -> Self {
        self.allow_unregistered = allow;
        self
    }

    /// The catalog backing this router.
    pub fn registry(&self) -> &ToolRegistry {
        &self.registry
    }

    /// Enabled facets.
    pub fn facets(&self) -> &BTreeSet<ToolFacet> {
        &self.facets
    }

    /// Shared MCP client used by this router.
    pub fn client(&self) -> &Arc<McpClient> {
        &self.client
    }

    /// True when `tool` would be visible to the operator under the current
    /// facet configuration.
    pub fn is_visible(&self, tool: &str) -> bool {
        match self.registry.get(tool) {
            Some(entry) => self.facets.contains(&entry.facet),
            None => self.allow_unregistered,
        }
    }

    /// Apply facet gating and the capability check without sending anything.
    /// Returns the authorization that permits the call.
    pub fn check_call(
        &self,
        tool: &str,
        target: &ScopeTarget,
    ) -> Result<Authorization, StrikeError> {
        if tool.trim().is_empty()
            || tool.trim() != tool
            || tool
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
        {
            return Err(StrikeError::InvalidInput(
                "MCP tool name must be a non-empty, whitespace-free token".to_string(),
            ));
        }
        match self.registry.get(tool) {
            Some(entry) => {
                if !self.facets.contains(&entry.facet) {
                    return Err(StrikeError::FacetDenied {
                        tool: tool.to_string(),
                        facet: entry.facet.as_str().to_string(),
                    });
                }
            }
            None => {
                if !self.allow_unregistered {
                    return Err(StrikeError::ToolUnregistered {
                        tool: tool.to_string(),
                    });
                }
            }
        }
        let operation = format!("mcp:{tool}");
        let authorization = self.runtime.authorize(operation, target.clone())?;
        Ok(authorization)
    }

    /// Gate and then forward a tool call. No bytes reach the MCP server unless
    /// both the facet gate and the capability check approve the call.
    pub async fn call_tool(
        &self,
        tool: &str,
        target: ScopeTarget,
        arguments: Value,
    ) -> Result<McpToolResult, StrikeError> {
        let _authorization = self.check_call(tool, &target)?;
        self.client.call_tool(tool, arguments).await
    }

    /// List the server's tools and hide those excluded by the catalog/facets.
    pub async fn discover_tools(&self) -> Result<Vec<McpTool>, StrikeError> {
        let tools = self.client.list_tools().await?;
        Ok(tools
            .into_iter()
            .filter(|tool| self.is_visible(&tool.name))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_result_text_and_structured_helpers() {
        let result = McpToolResult {
            content: vec![McpContentBlock {
                kind: "text".to_string(),
                text: Some("echo: مرحبا".to_string()),
                extra: serde_json::Map::new(),
            }],
            is_error: false,
            structured_content: Some(json!({"calls": 1})),
        };
        assert_eq!(result.text(), "echo: مرحبا");
        assert_eq!(
            result
                .structured()
                .and_then(|v| v.get("calls"))
                .and_then(Value::as_u64),
            Some(1)
        );
    }

    #[test]
    fn tool_parsing_accepts_minimal_and_camel_case_shapes() {
        let tool: McpTool = serde_json::from_value(json!({
            "name": "echo",
            "description": "Echo",
            "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}
        }))
        .expect("tool parses");
        assert_eq!(tool.name, "echo");
        assert_eq!(tool.input_schema["type"], "object");
        let minimal: McpTool =
            serde_json::from_value(json!({"name": "bare"})).expect("minimal parses");
        assert_eq!(minimal.input_schema["type"], "object");
    }
}
