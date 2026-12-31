//! Offline integration tests for `qat-router`.
//!
//! No external network, API keys or model downloads are required. HTTP tests
//! use a small real TCP server on 127.0.0.1 implemented with `tokio::net`.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use qat_router::cloud::{build_cloud_request, parse_cloud_response};
use qat_router::embedding::{hashing_embedding, EMBEDDING_DIM, HASHING_BACKEND};
use qat_router::ort_backend::{ModelState, ANOMALY_MODEL_FILE, EMBEDDING_MODEL_FILE};
use qat_router::prefix::prefix_digest;
use qat_router::{
    ChatMessage, ChatRequest, ChatResponse, HybridRouter, LocalReason, RouteDecision, RouterConfig,
    RouterError, ToolCall, ToolSpec, STATISTICAL_BACKEND,
};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// ---------------------------------------------------------------------------
// Local TCP HTTP server
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct CapturedRequest {
    request_line: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    json: Value,
}

struct TestServer {
    base_url: String,
    handle: tokio::task::JoinHandle<CapturedRequest>,
}

impl TestServer {
    async fn finish(self) -> CapturedRequest {
        self.handle.await.expect("server task panicked")
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn read_http_request(stream: &mut TcpStream) -> (String, HashMap<String, String>, Vec<u8>) {
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let read = stream.read(&mut chunk).await.expect("read request");
        assert!(read > 0, "connection closed before HTTP headers completed");
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = find_subslice(&buffer, b"\r\n\r\n") {
            break position + 4;
        }
        assert!(buffer.len() < 128 * 1024, "HTTP headers too large");
    };
    let header_text = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let content_length: usize = headers
        .get("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buffer[header_end..].to_vec();
    while body.len() < content_length {
        let read = stream.read(&mut chunk).await.expect("read body");
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);
    (request_line, headers, body)
}

/// Spawn a one-shot local HTTP server that answers with the supplied status
/// line and body, then returns the request it captured.
async fn spawn_http_server(status_line: &'static str, response_body: &'static str) -> TestServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let (request_line, headers, body) = read_http_request(&mut stream).await;
        let json = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
        let response = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            response_body.len(),
            response_body
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("write response");
        stream.flush().await.expect("flush response");
        CapturedRequest {
            request_line,
            headers,
            body,
            json,
        }
    });
    TestServer {
        base_url: format!("http://{addr}"),
        handle,
    }
}

async fn closed_loopback_port() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    addr
}

fn test_dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

fn test_config(endpoint: &str, probe_addr: &str, model_dir: &Path) -> RouterConfig {
    RouterConfig {
        endpoint: endpoint.to_string(),
        api_key: Some("qat-test-key".to_string()),
        model: "qat-test-model".to_string(),
        local_model_dir: model_dir.to_path_buf(),
        force_local: false,
        timeout_secs: 5,
        probe_addr: probe_addr.to_string(),
    }
}

fn quiet_router(model_dir: &Path) -> HybridRouter {
    let mut config = test_config("http://127.0.0.1:9", "127.0.0.1:9", model_dir);
    config.force_local = true;
    HybridRouter::new(config).expect("router construction must not require models")
}

fn sample_tools() -> Vec<ToolSpec> {
    vec![
        ToolSpec::new(
            "zeta_tool",
            "Last alphabetically",
            json!({"type": "object", "properties": {"z": {"type": "string"}, "a": {"type": "number"}}}),
        ),
        ToolSpec::no_arguments("alpha_tool", "First alphabetically"),
        ToolSpec::new(
            "middle_tool",
            "In between",
            json!({"type": "object", "properties": {"value": {"type": "string"}}, "required": ["value"]}),
        ),
    ]
}

// ---------------------------------------------------------------------------
// Pure wire-format and prefix tests
// ---------------------------------------------------------------------------

#[test]
fn prefix_digest_is_stable_across_turns_tool_order_and_generation_controls() {
    let tools = sample_tools();
    let mut reversed = tools.clone();
    reversed.reverse();

    let base = ChatRequest::system_user("You are QAT.", "first question")
        .with_tools(tools.clone())
        .with_temperature(0.2)
        .with_max_tokens(512);
    let reordered = ChatRequest::system_user("You are QAT.", "first question")
        .with_tools(reversed.clone())
        .with_temperature(0.7)
        .with_model("other-model");
    assert_eq!(prefix_digest(&base), prefix_digest(&reordered));
    assert_eq!(base.prefix_digest(), prefix_digest(&base));
    // `prefix_digest` accepts both a reference and an owned request.
    assert_eq!(prefix_digest(base.clone()), prefix_digest(&base));

    // Different conversation turns keep the same prefix digest.
    let next_turn = base
        .clone()
        .push_message(ChatMessage::assistant("ack"))
        .push_message(ChatMessage::user("second question"));
    assert_eq!(prefix_digest(&base), prefix_digest(&next_turn));

    // Changing the system prompt changes the digest.
    let other_system = ChatRequest::system_user("You are someone else.", "first question")
        .with_tools(tools.clone());
    assert_ne!(prefix_digest(&base), prefix_digest(&other_system));

    // Changing any tool declaration changes the digest.
    let mut changed_tools = tools.clone();
    changed_tools[1] = ToolSpec::no_arguments("alpha_tool", "Changed description");
    let other_tools =
        ChatRequest::system_user("You are QAT.", "first question").with_tools(changed_tools);
    assert_ne!(prefix_digest(&base), prefix_digest(&other_tools));

    let digest = prefix_digest(&base);
    assert_eq!(digest.len(), 64, "BLAKE3 hex digest must be 64 chars");
    assert!(digest
        .chars()
        .all(|character| character.is_ascii_hexdigit()));
}

#[test]
fn prefix_digest_covers_leading_system_messages_and_ignores_later_system_turns() {
    let with_leading_system = ChatRequest::new(vec![
        ChatMessage::system("Leading policy"),
        ChatMessage::user("hello"),
    ]);
    let without = ChatRequest::user("hello");
    assert_ne!(prefix_digest(&with_leading_system), prefix_digest(&without));

    let later_system = ChatRequest::new(vec![
        ChatMessage::system("Leading policy"),
        ChatMessage::user("hello"),
        ChatMessage::system("Later system note"),
    ]);
    // Only the contiguous leading system prefix is part of the stable prefix.
    assert_eq!(
        prefix_digest(&with_leading_system),
        prefix_digest(&later_system)
    );

    // Top-level `system` is the first element of the stable prefix.
    let top_level = ChatRequest::user("hello").with_system("Leading policy");
    assert_eq!(
        prefix_digest(&top_level),
        prefix_digest(&with_leading_system)
    );
}

#[test]
fn prefix_digest_is_insensitive_to_tool_schema_key_order() {
    let left: Value = serde_json::from_str(
        r#"{"type":"object","properties":{"z":{"type":"string"},"a":{"type":"integer"}}}"#,
    )
    .unwrap();
    let right: Value = serde_json::from_str(
        r#"{"properties":{"a":{"type":"integer"},"z":{"type":"string"}},"type":"object"}"#,
    )
    .unwrap();
    let first = ChatRequest::user("hi").with_tool(ToolSpec::new("t", "d", left));
    let second = ChatRequest::user("hi").with_tool(ToolSpec::new("t", "d", right));
    assert_eq!(prefix_digest(&first), prefix_digest(&second));
}

#[test]
fn cloud_request_builder_sorts_tools_and_prepends_system_prompt() {
    let request = ChatRequest::new(vec![ChatMessage::user("hello")])
        .with_system("You are QAT.")
        .with_tools(sample_tools())
        .with_temperature(0.25)
        .with_max_tokens(128);
    let body = build_cloud_request("test-model", &request).expect("valid request");

    assert_eq!(body["model"], "test-model");
    assert_eq!(body["stream"], false);
    assert_eq!(body["max_tokens"], 128);
    let temperature = body["temperature"].as_f64().expect("temperature");
    assert!((temperature - 0.25).abs() < 1e-6);

    let messages = body["messages"].as_array().expect("messages");
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[0]["content"], "You are QAT.");
    assert_eq!(messages[1]["role"], "user");
    assert_eq!(messages[1]["content"], "hello");
    assert!(messages[1].get("tool_call_id").is_none());

    let tools = body["tools"].as_array().expect("tools");
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["function"]["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names, vec!["alpha_tool", "middle_tool", "zeta_tool"]);
    assert_eq!(tools[0]["type"], "function");
    assert_eq!(
        tools[0]["function"]["parameters"],
        json!({"type": "object", "properties": {}})
    );
    assert_eq!(
        tools[2]["function"]["parameters"]["properties"]["z"]["type"],
        "string"
    );

    // The per-request model override wins over the configured fallback.
    let overridden =
        build_cloud_request("fallback", &request.clone().with_model("override")).expect("override");
    assert_eq!(overridden["model"], "override");

    // Duplicate identical tools collapse; tool order does not change the body.
    let with_duplicate = request.clone().with_tool(sample_tools()[1].clone());
    let duplicate_body = build_cloud_request("test-model", &with_duplicate).expect("dupes");
    assert_eq!(duplicate_body["tools"].as_array().unwrap().len(), 3);
    let mut reversed = sample_tools();
    reversed.reverse();
    let reversed_body =
        build_cloud_request("test-model", &request.clone().with_tools(reversed)).expect("reversed");
    assert_eq!(reversed_body, body);
}

#[test]
fn cloud_request_builder_validates_inputs() {
    assert!(matches!(
        build_cloud_request("m", &ChatRequest::default()),
        Err(RouterError::InvalidRequest(_))
    ));
    let system_only = ChatRequest::new(vec![ChatMessage::system("only system")]);
    assert!(matches!(
        build_cloud_request("m", &system_only),
        Err(RouterError::InvalidRequest(_))
    ));
    let mut bad_temperature = ChatRequest::user("hi");
    bad_temperature.temperature = Some(f32::NAN);
    assert!(matches!(
        build_cloud_request("m", &bad_temperature),
        Err(RouterError::InvalidRequest(_))
    ));
    let zero_tokens = ChatRequest::user("hi").with_max_tokens(0);
    assert!(matches!(
        build_cloud_request("m", &zero_tokens),
        Err(RouterError::InvalidRequest(_))
    ));
    let conflicting = ChatRequest::user("hi")
        .with_tool(ToolSpec::new("dup", "one", json!({"type": "object"})))
        .with_tool(ToolSpec::new("dup", "two", json!({"type": "object"})));
    assert!(matches!(
        build_cloud_request("m", &conflicting),
        Err(RouterError::InvalidRequest(_))
    ));
    assert!(matches!(
        build_cloud_request("  ", &ChatRequest::user("hi")),
        Err(RouterError::Config(_))
    ));
}

#[test]
fn parallel_tool_call_parsing_and_usage_extraction() {
    let body = json!({
        "id": "chatcmpl-test",
        "model": "test-model",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [
                    {
                        "id": "call_a",
                        "type": "function",
                        "function": {
                            "name": "ledger_append_node",
                            "arguments": "{\"kind\":\"host\",\"label\":\"workstation\",\"parents\":[]}"
                        }
                    },
                    {
                        "id": "call_b",
                        "type": "function",
                        "function": {"name": "scope_authorize", "arguments": "{\"operation\":\"net.scan\",\"target\":\"10.0.0.0/8\"}"}
                    },
                    {
                        "type": "function",
                        "function": {"name": "malformed_args", "arguments": "not-json"}
                    },
                    {
                        "id": "call_d",
                        "type": "function",
                        "function": {"name": "no_arguments", "arguments": ""}
                    }
                ]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": {"prompt_tokens": 41, "completion_tokens": 17, "total_tokens": 58}
    });
    let route = RouteDecision::Cloud {
        endpoint: "http://127.0.0.1:1/v1/chat/completions".to_string(),
        model: "test-model".to_string(),
    };
    let response = parse_cloud_response(&body, route.clone()).expect("parse");
    assert_eq!(response.content, "");
    assert_eq!(response.finish_reason, "tool_calls");
    assert_eq!(response.route, route);
    assert_eq!(response.tool_calls.len(), 4);
    assert_eq!(response.tool_calls[0].id, "call_a");
    assert_eq!(response.tool_calls[0].name, "ledger_append_node");
    assert_eq!(
        response.tool_calls[0].arguments,
        json!({"kind": "host", "label": "workstation", "parents": []})
    );
    assert_eq!(response.tool_calls[1].id, "call_b");
    assert_eq!(response.tool_calls[1].name, "scope_authorize");
    assert_eq!(response.tool_calls[1].arguments["operation"], "net.scan");
    // Invalid JSON is preserved rather than silently dropped.
    assert_eq!(response.tool_calls[2].id, "call_2");
    assert_eq!(
        response.tool_calls[2].arguments,
        Value::String("not-json".into())
    );
    assert_eq!(response.tool_calls[3].arguments, json!({}));
    let usage = response.usage.expect("usage");
    assert_eq!(usage.prompt_tokens, 41);
    assert_eq!(usage.completion_tokens, 17);
    assert_eq!(usage.total_tokens, 58);
    assert!(response.has_tool_calls());
}

#[test]
fn content_parts_legacy_function_call_and_missing_fields_are_parsed() {
    let route = RouteDecision::Local {
        reason: LocalReason::ForcedLocal,
    };
    let parts_body = json!({
        "choices": [{
            "message": {"role": "assistant", "content": [{"type": "text", "text": "hel"}, {"type": "text", "text": "lo"}]},
            "finish_reason": "stop"
        }]
    });
    let response = parse_cloud_response(&parts_body, route.clone()).expect("content parts");
    assert_eq!(response.content, "hello");
    assert!(response.tool_calls.is_empty());
    assert!(response.usage.is_none());

    let legacy_body = json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": null,
                "function_call": {"name": "legacy_tool", "arguments": "{\"x\":1}"}
            }
        }],
        "usage": {"prompt_tokens": 3, "completion_tokens": 4}
    });
    let legacy = parse_cloud_response(&legacy_body, route.clone()).expect("legacy");
    assert_eq!(legacy.tool_calls.len(), 1);
    assert_eq!(legacy.tool_calls[0].id, "call_legacy_0");
    assert_eq!(legacy.tool_calls[0].name, "legacy_tool");
    assert_eq!(legacy.tool_calls[0].arguments, json!({"x": 1}));
    assert_eq!(legacy.finish_reason, "tool_calls");
    let usage = legacy.usage.expect("usage");
    assert_eq!(usage.total_tokens, 7);

    for (label, body) in [
        ("empty object", json!({})),
        ("empty choices", json!({"choices": []})),
        ("choices not array", json!({"choices": {}})),
        ("missing message", json!({"choices": [{"index": 0}]})),
        (
            "missing function name",
            json!({"choices": [{"message": {"tool_calls": [{"id": "x", "function": {"arguments": "{}"}}]}}]}),
        ),
        (
            "error payload",
            json!({"error": {"type": "invalid_request_error", "message": "bad model"}}),
        ),
    ] {
        let error = parse_cloud_response(&body, route.clone()).expect_err(label);
        assert!(
            matches!(error, RouterError::CloudProtocol(_)),
            "{label}: expected CloudProtocol, got {error:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Router behaviour tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn forced_local_route_skips_network_and_returns_deterministic_brief() {
    let dir = test_dir();
    // A listener on the configured endpoint would observe any connection
    // attempt; forced local mode must never make one.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let config = test_config(
        &format!("http://{addr}/v1/chat/completions"),
        &addr.to_string(),
        dir.path(),
    )
    .with_force_local(true);
    let router = HybridRouter::new(config.clone()).expect("router");
    assert_eq!(
        router.route(),
        RouteDecision::Local {
            reason: LocalReason::ForcedLocal
        }
    );
    let request = ChatRequest::system_user("You are QAT.", "summarize the last incident")
        .with_tools(sample_tools());
    let response = router
        .complete(request.clone())
        .await
        .expect("local survival");
    assert_eq!(
        response.route,
        RouteDecision::Local {
            reason: LocalReason::ForcedLocal
        }
    );
    assert_eq!(response.finish_reason, "local_survival");
    assert!(response.tool_calls.is_empty());
    assert!(response.usage.is_none());
    assert!(response.content.starts_with("[QAT LOCAL SURVIVAL]"));
    assert!(response.content.contains("reason: forced_local"));
    assert!(response.content.contains("summarize the last incident"));
    assert!(response.content.contains(&prefix_digest(&request)));
    assert!(response
        .content
        .contains("alpha_tool, middle_tool, zeta_tool"));
    assert!(response.content.contains("No remote model was contacted"));

    // Determinism: the same request produces byte-identical content.
    let replay = router.complete(request).await.expect("replay");
    assert_eq!(response.content, replay.content);

    assert!(
        tokio::time::timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err(),
        "forced-local mode must not connect to the cloud endpoint"
    );
}

#[tokio::test]
async fn air_gap_switch_blocks_cloud_and_connectivity_probe() {
    let dir = test_dir();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let config = test_config(
        &format!("http://{addr}/v1/chat/completions"),
        &addr.to_string(),
        dir.path(),
    );
    let router = HybridRouter::new(config).expect("router");

    router.set_air_gap(true);
    assert!(router.is_air_gap());
    assert_eq!(
        router.route(),
        RouteDecision::Local {
            reason: LocalReason::AirGap
        }
    );
    assert!(
        !router.refresh_connectivity().await,
        "air gap must not probe"
    );
    let response = router
        .complete(ChatRequest::user("status?"))
        .await
        .expect("air-gap brief");
    assert_eq!(
        response.route,
        RouteDecision::Local {
            reason: LocalReason::AirGap
        }
    );
    assert!(response.content.contains("reason: air_gap"));

    // Nothing must have reached the listener (neither probe nor POST).
    assert!(
        tokio::time::timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err(),
        "air-gap mode must not open any socket"
    );

    router.set_air_gap(false);
    assert_eq!(
        router.route(),
        RouteDecision::Cloud {
            endpoint: format!("http://{addr}/v1/chat/completions"),
            model: "qat-test-model".to_string()
        }
    );
}

#[tokio::test]
async fn connectivity_probe_reports_reachable_then_closed_targets() {
    let dir = test_dir();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let config = test_config("http://127.0.0.1:9", &addr.to_string(), dir.path());
    let router = HybridRouter::new(config).expect("router");
    assert_eq!(router.last_connectivity(), None);
    assert!(router.refresh_connectivity().await);
    assert_eq!(router.last_connectivity(), Some(true));
    assert!(router.route().is_cloud());

    // Accept the probe connection so the listener backlog stays clean.
    let _ = tokio::time::timeout(Duration::from_millis(500), listener.accept())
        .await
        .expect("probe connection should arrive");
    drop(listener);

    let closed = closed_loopback_port().await;
    let offline_config = test_config("http://127.0.0.1:9", &closed.to_string(), dir.path());
    let offline_router = HybridRouter::new(offline_config).expect("router");
    assert!(!offline_router.refresh_connectivity().await);
    assert_eq!(offline_router.last_connectivity(), Some(false));
    assert_eq!(
        offline_router.route(),
        RouteDecision::Local {
            reason: LocalReason::Offline
        }
    );
    let response = offline_router
        .complete(ChatRequest::user("are we offline?"))
        .await
        .expect("brief");
    assert_eq!(
        response.route,
        RouteDecision::Local {
            reason: LocalReason::Offline
        }
    );
    assert!(response.content.contains("reason: offline"));
}

#[tokio::test]
async fn cloud_route_sends_openai_request_and_parses_parallel_tool_calls() {
    let dir = test_dir();
    let response_body = r#"{
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "model": "qat-test-model",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "Running two tools in parallel.",
                "tool_calls": [
                    {"id": "call_1", "type": "function", "function": {"name": "alpha_tool", "arguments": "{\"value\":\"one\"}"}},
                    {"id": "call_2", "type": "function", "function": {"name": "zeta_tool", "arguments": "{\"z\":\"two\",\"a\":3}"}}
                ]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": {"prompt_tokens": 20, "completion_tokens": 12, "total_tokens": 32}
    }"#;
    let server = spawn_http_server("200 OK", response_body).await;
    let config = test_config(
        &server.base_url,
        &server.base_url["http://".len()..],
        dir.path(),
    );
    let router = HybridRouter::new(config.clone()).expect("router");
    assert_eq!(
        router.route(),
        RouteDecision::Cloud {
            endpoint: server.base_url.clone(),
            model: "qat-test-model".to_string()
        }
    );

    let request = ChatRequest::system_user("You are QAT, a cybernetics router.", "run the tools")
        .with_tools(sample_tools())
        .with_temperature(0.2)
        .with_max_tokens(256);
    let response = router
        .complete(request.clone())
        .await
        .expect("cloud response");
    assert_eq!(
        response.route,
        RouteDecision::Cloud {
            endpoint: server.base_url.clone(),
            model: "qat-test-model".to_string()
        }
    );
    assert_eq!(response.content, "Running two tools in parallel.");
    assert_eq!(response.finish_reason, "tool_calls");
    assert_eq!(response.tool_calls.len(), 2);
    assert_eq!(response.tool_calls[0].id, "call_1");
    assert_eq!(response.tool_calls[0].name, "alpha_tool");
    assert_eq!(response.tool_calls[0].arguments, json!({"value": "one"}));
    assert_eq!(response.tool_calls[1].id, "call_2");
    assert_eq!(response.tool_calls[1].name, "zeta_tool");
    assert_eq!(
        response.tool_calls[1].arguments,
        json!({"z": "two", "a": 3})
    );
    let usage = response.usage.expect("usage");
    assert_eq!(usage.total_tokens, 32);

    let captured = server.finish().await;
    assert!(!captured.body.is_empty(), "request body was captured");
    assert_eq!(captured.request_line, "POST /v1/chat/completions HTTP/1.1");
    assert_eq!(
        captured.headers.get("authorization").map(String::as_str),
        Some("Bearer qat-test-key")
    );
    assert_eq!(
        captured.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    let sent = &captured.json;
    assert_eq!(sent["model"], "qat-test-model");
    assert_eq!(sent["stream"], false);
    assert_eq!(sent["max_tokens"], 256);
    assert!((sent["temperature"].as_f64().unwrap() - 0.2).abs() < 1e-5);
    let messages = sent["messages"].as_array().expect("messages");
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["content"], "You are QAT, a cybernetics router.");
    assert_eq!(messages[1]["role"], "user");
    assert_eq!(messages[1]["content"], "run the tools");
    let tool_names: Vec<&str> = sent["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|tool| tool["function"]["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(tool_names, vec!["alpha_tool", "middle_tool", "zeta_tool"]);

    // The pure test hook produces exactly the body that went over the wire.
    let rebuilt = router.build_cloud_request(&request).expect("hook");
    assert_eq!(&rebuilt, sent);
}

#[tokio::test]
async fn http_error_falls_back_to_local_survival_and_keeps_connectivity() {
    let dir = test_dir();
    let server = spawn_http_server(
        "503 Service Unavailable",
        r#"{"error":{"message":"upstream overloaded","type":"server_error"}}"#,
    )
    .await;
    let probe = &server.base_url["http://".len()..];
    let router =
        HybridRouter::new(test_config(&server.base_url, probe, dir.path())).expect("router");
    let response = router
        .complete(ChatRequest::user("hello"))
        .await
        .expect("fallback");
    assert_eq!(
        response.route,
        RouteDecision::Local {
            reason: LocalReason::CloudHttpError
        }
    );
    assert_eq!(response.finish_reason, "local_survival");
    assert!(response.content.contains("reason: cloud_http_error"));
    assert!(response.content.contains("hello"));
    // A reachable-but-failing endpoint does not flip connectivity to offline.
    assert_eq!(router.last_connectivity(), None);
    assert!(router.route().is_cloud());

    let captured = server.finish().await;
    assert!(captured
        .request_line
        .starts_with("POST /v1/chat/completions "));
    assert_eq!(captured.json["messages"][0]["content"], "hello");
}

#[tokio::test]
async fn transport_failure_marks_offline_and_falls_back() {
    let dir = test_dir();
    let closed = closed_loopback_port().await;
    let endpoint = format!("http://{closed}/v1/chat/completions");
    let router =
        HybridRouter::new(test_config(&endpoint, &closed.to_string(), dir.path())).expect("router");
    assert!(
        router.route().is_cloud(),
        "optimistic before the first attempt"
    );
    let response = router
        .complete(ChatRequest::user("reach the cloud"))
        .await
        .expect("fallback");
    assert_eq!(
        response.route,
        RouteDecision::Local {
            reason: LocalReason::CloudUnreachable
        }
    );
    assert!(response.content.contains("reason: cloud_unreachable"));
    assert_eq!(router.last_connectivity(), Some(false));
    assert_eq!(
        router.route(),
        RouteDecision::Local {
            reason: LocalReason::Offline
        }
    );

    // Once marked offline, a second completion does not retry the cloud.
    let second = router
        .complete(ChatRequest::user("again"))
        .await
        .expect("offline brief");
    assert_eq!(
        second.route,
        RouteDecision::Local {
            reason: LocalReason::Offline
        }
    );
}

#[tokio::test]
async fn protocol_error_falls_back_to_local_survival() {
    let dir = test_dir();
    let server = spawn_http_server("200 OK", r#"{"unexpected":"shape"}"#).await;
    let probe = &server.base_url["http://".len()..];
    let router =
        HybridRouter::new(test_config(&server.base_url, probe, dir.path())).expect("router");
    let response = router
        .complete(ChatRequest::user("parse me"))
        .await
        .expect("fallback");
    assert_eq!(
        response.route,
        RouteDecision::Local {
            reason: LocalReason::CloudProtocolError
        }
    );
    assert!(response.content.contains("reason: cloud_protocol_error"));
    let _ = server.finish().await;
}

#[tokio::test]
async fn invalid_requests_are_rejected_before_routing() {
    let dir = test_dir();
    let router = quiet_router(dir.path());
    let error = router
        .complete(ChatRequest::default())
        .await
        .expect_err("empty request");
    assert!(matches!(error, RouterError::InvalidRequest(_)), "{error:?}");

    let system_only = ChatRequest::new(vec![ChatMessage::system("no user content")]);
    let error = router.complete(system_only).await.expect_err("system only");
    assert!(matches!(error, RouterError::InvalidRequest(_)), "{error:?}");

    let bad_temperature = ChatRequest::user("hi").with_temperature(f32::INFINITY);
    let error = router
        .complete(bad_temperature)
        .await
        .expect_err("bad temperature");
    assert!(matches!(error, RouterError::InvalidRequest(_)), "{error:?}");
}

#[test]
fn local_backends_fallback_to_hashing_and_statistical_without_models() {
    let dir = test_dir();
    let router = quiet_router(dir.path());
    let report = router.backend_report();
    assert_eq!(report.model_dir, dir.path());
    // Linux and macOS open the separate ONNX Runtime library only when a model exists.
    let runtime_expected = !cfg!(any(target_os = "linux", target_os = "macos"));
    assert_eq!(
        report.ort_runtime_available, runtime_expected,
        "unexpected ORT state without models: {report:?}"
    );
    assert_eq!(report.ort_runtime_error.is_none(), runtime_expected);
    assert!(!report.ort_version.is_empty());
    assert_eq!(report.embedding.state, ModelState::Absent);
    assert_eq!(report.anomaly.state, ModelState::Absent);
    assert_eq!(report.whisper_encoder.state, ModelState::Absent);
    assert_eq!(report.whisper_decoder.state, ModelState::Absent);
    assert!(!report.whisper_available);
    assert_eq!(report.embedding_backend, HASHING_BACKEND);
    assert_eq!(report.anomaly_backend, STATISTICAL_BACKEND);
    assert!(!report.embedding_onnx_loaded());
    assert!(!report.anomaly_onnx_loaded());
    assert_eq!(report.active_execution_provider(), "none");
    assert!(report.loaded_models().is_empty());
    assert_eq!(report.embedding.file, EMBEDDING_MODEL_FILE);
    assert_eq!(report.anomaly.file, ANOMALY_MODEL_FILE);
    assert_eq!(router.embedding_backend(), HASHING_BACKEND);
    assert_eq!(router.anomaly_backend(), STATISTICAL_BACKEND);
    assert!(!router.whisper().is_available());

    // The report is JSON-serializable for HUD/telemetry surfaces.
    let json = serde_json::to_value(&report).expect("serialize report");
    assert_eq!(json["embedding"]["state"], "absent");
    assert_eq!(json["ort_runtime_available"], runtime_expected);

    // Hashing embeddings: 384 dims, unit norm, deterministic.
    let first = router
        .embed("sshd accepted publickey for alice")
        .expect("embed");
    let second = router
        .embed("sshd accepted publickey for alice")
        .expect("embed again");
    assert_eq!(first.len(), EMBEDDING_DIM);
    assert_eq!(first, second);
    assert_eq!(
        first,
        hashing_embedding("sshd accepted publickey for alice")
    );
    let norm: f32 = first.iter().map(|value| value * value).sum::<f32>().sqrt();
    assert!((norm - 1.0).abs() < 1e-5, "embedding norm {norm}");
    let empty = router.embed("").expect("empty embed");
    assert_eq!(empty.len(), EMBEDDING_DIM);
    let empty_norm: f32 = empty.iter().map(|value| value * value).sum::<f32>().sqrt();
    assert!((empty_norm - 1.0).abs() < 1e-5);

    // Online statistical anomaly scoring without any model files.
    let benign = router
        .score_log_anomaly("systemd[1]: Started Session 12 of user alice.")
        .expect("score");
    assert!(!benign.is_anomaly, "{benign:?}");
    assert_eq!(benign.backend, STATISTICAL_BACKEND);
    let malicious = router
        .score_log_anomaly("kernel: PANIC: corrupted stack detected in module qat_rootkit payload")
        .expect("score");
    assert!(malicious.is_anomaly, "{malicious:?}");
    assert!(malicious.score > benign.score);
    assert!((0.0..=1.0).contains(&malicious.score));
    assert_eq!(malicious.backend, STATISTICAL_BACKEND);

    // Whisper without model files reports ModelUnavailable and never fakes text.
    let features = qat_router::WhisperFeatures::zeros(80, 3000).expect("features");
    let whisper_error = router
        .transcribe(&features)
        .expect_err("must fail without models");
    assert!(
        matches!(whisper_error, RouterError::ModelUnavailable(_)),
        "{whisper_error:?}"
    );

    // A second live router shares the process-wide ONNX Runtime environment.
    let second = quiet_router(dir.path());
    let second_report = second.backend_report();
    assert_eq!(
        second_report.ort_runtime_available, runtime_expected,
        "second router must reuse the process-wide ORT environment: {second_report:?}"
    );
    assert_eq!(second_report.embedding.state, ModelState::Absent);
}

#[test]
fn construction_tolerates_corrupt_model_files() {
    let dir = test_dir();
    std::fs::write(dir.path().join(EMBEDDING_MODEL_FILE), b"not an onnx graph").expect("write");
    std::fs::write(dir.path().join(ANOMALY_MODEL_FILE), b"also not onnx").expect("write");
    let router = HybridRouter::new(test_config("http://127.0.0.1:9", "127.0.0.1:9", dir.path()))
        .expect("construction must survive corrupt optional models");
    let report = router.backend_report();
    assert_eq!(report.embedding.state, ModelState::Failed);
    assert_eq!(report.anomaly.state, ModelState::Failed);
    assert!(report.embedding.error.is_some());
    assert!(report.anomaly.error.is_some());
    assert_eq!(report.embedding_backend, HASHING_BACKEND);
    assert_eq!(report.anomaly_backend, STATISTICAL_BACKEND);
    // Fallbacks still work.
    let vector = router.embed("fallback still works").expect("embed");
    assert_eq!(vector.len(), EMBEDDING_DIM);
    let score = router
        .score_log_anomaly("systemd[1]: Started Session 12 of user alice.")
        .expect("score");
    assert_eq!(score.backend, STATISTICAL_BACKEND);
}

#[test]
fn config_from_lookup_matches_documented_environment_variables() {
    let mut values = HashMap::new();
    values.insert("QAT_DEEPSEEK_ENDPOINT", "http://127.0.0.1:8080");
    values.insert("DEEPSEEK_API_KEY", "env-key");
    values.insert("QAT_DEEPSEEK_MODEL", "env-model");
    values.insert("QAT_LOCAL_MODEL_DIR", "env-models");
    values.insert("QAT_FORCE_LOCAL", "true");
    values.insert("QAT_NET_PROBE", "127.0.0.1:8080");
    let config = RouterConfig::from_lookup(|key| values.get(key).map(|value| value.to_string()));
    assert_eq!(config.endpoint, "http://127.0.0.1:8080");
    assert_eq!(config.api_key.as_deref(), Some("env-key"));
    assert_eq!(config.model, "env-model");
    assert_eq!(config.local_model_dir, Path::new("env-models"));
    assert!(config.force_local);
    assert_eq!(config.probe_addr, "127.0.0.1:8080");
    assert_eq!(
        config.chat_completions_url(),
        "http://127.0.0.1:8080/v1/chat/completions"
    );
}

#[test]
fn wire_types_serialize_with_documented_shapes_and_round_trip() {
    let cloud = RouteDecision::Cloud {
        endpoint: "http://127.0.0.1:1/v1/chat/completions".to_string(),
        model: "test-model".to_string(),
    };
    assert_eq!(
        serde_json::to_value(&cloud).expect("serialize cloud"),
        json!({
            "kind": "cloud",
            "endpoint": "http://127.0.0.1:1/v1/chat/completions",
            "model": "test-model"
        })
    );
    let local = RouteDecision::Local {
        reason: LocalReason::AirGap,
    };
    assert_eq!(
        serde_json::to_value(&local).expect("serialize local"),
        json!({"kind": "local", "reason": "air_gap"})
    );
    assert_eq!(
        serde_json::to_value(LocalReason::ForcedLocal).expect("serialize reason"),
        json!("forced_local")
    );

    let response = ChatResponse {
        content: "done".to_string(),
        tool_calls: vec![ToolCall::new(
            "call_1",
            "alpha_tool",
            json!({"value": "one"}),
        )],
        finish_reason: "tool_calls".to_string(),
        route: cloud.clone(),
        usage: None,
    };
    let response_json = serde_json::to_value(&response).expect("serialize response");
    assert_eq!(response_json["route"]["kind"], "cloud");
    assert_eq!(response_json["tool_calls"][0]["id"], "call_1");
    assert_eq!(response_json["tool_calls"][0]["arguments"]["value"], "one");
    assert!(response_json.get("usage").is_none());
    let round_trip: ChatResponse = serde_json::from_value(response_json).expect("round trip");
    assert_eq!(round_trip, response);

    let request = ChatRequest::system_user("policy", "hello").with_tools(sample_tools());
    let request_json = serde_json::to_value(&request).expect("serialize request");
    let request_round_trip: ChatRequest =
        serde_json::from_value(request_json).expect("request round trip");
    assert_eq!(request_round_trip, request);
    assert_eq!(
        response.tool_calls[0].arguments_json(),
        r#"{"value":"one"}"#
    );
    assert_eq!(
        response.tool_calls[0]
            .arguments_object()
            .map(|map| map.len()),
        Some(1)
    );
}

#[tokio::test]
async fn router_is_send_and_sync_for_arc_runtime_sharing() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<HybridRouter>();
    let dir = test_dir();
    let router = std::sync::Arc::new(quiet_router(dir.path()));
    let clone = router.clone();
    let join = tokio::spawn(async move { clone.embed("concurrent embedding") });
    let vector = join.await.expect("join").expect("embed");
    assert_eq!(vector.len(), EMBEDDING_DIM);
    let score = router
        .score_log_anomaly("systemd[1]: Started Session 12 of user alice.")
        .expect("score");
    assert!(!score.is_anomaly);
}
