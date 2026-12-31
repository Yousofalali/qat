//! DeepSeek synthesis worker test against a real loopback OpenAI-compatible
//! HTTP server. `DeepSeekSynthesizer` calls `HybridRouter::complete`, which
//! POSTs with reqwest to this listener; the response carries a fenced Rust
//! source block that is then compiled, sandbox-tested and invoked.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use qat_router::{HybridRouter, RouterConfig};
use qat_rsi::{
    AutoSynthesizer, DeepSeekSynthesizer, Example, HotToolRegistry, SandboxConfig,
    SynthesisBackend, SynthesisRequest, Synthesizer, TemplateSynthesizer, ToolBuilder,
    ToolOperation,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn test_target_dir() -> PathBuf {
    if let Some(explicit) = std::env::var_os("QAT_RSI_TEST_TARGET_DIR") {
        if !explicit.is_empty() {
            return PathBuf::from(explicit);
        }
    }
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("qat-rsi-cargo-target")
}

struct HttpRequest {
    body: Vec<u8>,
}

async fn read_http_request(socket: &mut tokio::net::TcpStream) -> Result<HttpRequest, String> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        let read = socket
            .read(&mut chunk)
            .await
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("connection closed before HTTP headers".to_string());
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            header_end = position + 4;
            break;
        }
    }
    let header_text = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let content_length = header_text
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buffer.len() < header_end + content_length {
        let read = socket
            .read(&mut chunk)
            .await
            .map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    if buffer.len() < header_end + content_length {
        return Err("truncated HTTP body".to_string());
    }
    Ok(HttpRequest {
        body: buffer[header_end..header_end + content_length].to_vec(),
    })
}

/// Accept exactly one request and answer with a Chat Completions response
/// whose assistant content contains `source` in a fenced ```rust block.
async fn spawn_chat_server(
    source: String,
) -> (
    std::net::SocketAddr,
    Arc<Mutex<Option<serde_json::Value>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback server");
    let addr = listener.local_addr().expect("listener address");
    let captured = Arc::new(Mutex::new(None));
    let captured_for_task = captured.clone();
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let request = read_http_request(&mut socket)
            .await
            .expect("read HTTP request");
        let body: serde_json::Value =
            serde_json::from_slice(&request.body).expect("request body is JSON");
        *captured_for_task.lock().expect("capture lock") = Some(body);

        let content = format!("Here is the Rust tool source.\n\n```rust\n{source}\n```\n");
        let response = serde_json::json!({
            "id": "chatcmpl-qat-rsi-test",
            "object": "chat.completion",
            "created": 1,
            "model": "deepseek-rsi-test",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop"
            }],
            "usage": {"prompt_tokens": 123, "completion_tokens": 456, "total_tokens": 579}
        });
        let body_text = response.to_string();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_text.len()
        );
        socket
            .write_all(head.as_bytes())
            .await
            .expect("write HTTP head");
        socket
            .write_all(body_text.as_bytes())
            .await
            .expect("write HTTP body");
        socket.flush().await.expect("flush HTTP response");
    });
    (addr, captured, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deepseek_worker_uses_hybrid_router_complete_and_source_builds() {
    let request = SynthesisRequest::new(
        "deepseek-hex",
        "Decode hexadecimal text into UTF-8",
        ToolOperation::HexDecode,
    )
    .with_version("0.3.0")
    .with_example(Example::new("68656c6c6f", "hello"));
    let source = TemplateSynthesizer::new()
        .render_source(&request)
        .expect("render source for the fake completion");
    let (addr, captured, server) = spawn_chat_server(source.clone()).await;

    let local_models = tempfile::tempdir().expect("tempdir");
    let config = RouterConfig {
        endpoint: format!("http://{addr}/v1/chat/completions"),
        api_key: None,
        model: "deepseek-rsi-test".to_string(),
        local_model_dir: local_models.path().to_path_buf(),
        force_local: false,
        timeout_secs: 10,
        probe_addr: addr.to_string(),
    };
    let router = Arc::new(HybridRouter::new(config).expect("hybrid router"));
    assert!(
        router.route().is_cloud(),
        "a loopback endpoint without an API key must select the cloud route"
    );

    let worker = DeepSeekSynthesizer::new(router.clone());
    let outcome = worker
        .synthesize_remote(&request)
        .await
        .expect("DeepSeek worker synthesis over loopback HTTP");
    server.await.expect("HTTP server task");

    assert_eq!(outcome.backend, SynthesisBackend::DeepSeek);
    assert_eq!(outcome.model.as_deref(), Some("deepseek-rsi-test"));
    assert!(outcome.fallback_reason.is_none());
    // `include_str!` / render_source keep the checkout's line endings (CRLF on
    // GitHub Windows runners); the worker normalises to LF. Compare normalised.
    assert_eq!(
        outcome.source.replace("\r\n", "\n"),
        source.trim().replace("\r\n", "\n")
    );
    assert!(outcome
        .notes
        .iter()
        .any(|note| note.contains("HybridRouter::complete returned a cloud completion")));
    assert!(outcome
        .notes
        .iter()
        .any(|note| note.contains("usage: prompt_tokens=123 completion_tokens=456")));

    let captured_body = captured
        .lock()
        .expect("capture lock")
        .clone()
        .expect("captured request body");
    assert_eq!(captured_body["model"], "deepseek-rsi-test");
    let messages = captured_body["messages"]
        .as_array()
        .expect("messages must be an array");
    assert!(!messages.is_empty());
    let all_content = messages
        .iter()
        .filter_map(|message| message["content"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        all_content.contains("world tool"),
        "request must carry the WIT world"
    );
    assert!(
        all_content.contains("deepseek-hex"),
        "request must carry the tool name"
    );
    assert!(
        all_content.contains("68656c6c6f"),
        "request must carry the example"
    );
    assert!((captured_body["temperature"].as_f64().unwrap_or(-1.0)).abs() < 1e-9);

    // The DeepSeek-produced source really compiles, passes sandbox tests, and
    // runs in the hot registry.
    let builder = ToolBuilder::new(test_target_dir()).with_timeout(Duration::from_secs(900));
    let built = builder
        .build_source(&request.tool_name, &request.version, &outcome.source)
        .expect("DeepSeek source must compile for wasm32-wasip2");
    let registry = HotToolRegistry::new(SandboxConfig::default()).expect("registry");
    let cases = request.test_cases().expect("test cases");
    registry
        .mount_built(&built, &cases)
        .expect("DeepSeek source must pass the sandbox");
    assert_eq!(
        registry
            .invoke("deepseek-hex", "68656c6c6f")
            .expect("invoke DeepSeek-sourced tool"),
        "hello"
    );
}

#[tokio::test]
async fn auto_synthesizer_falls_back_to_template_when_router_is_local() {
    let local_models = tempfile::tempdir().expect("tempdir");
    let config = RouterConfig {
        endpoint: "http://127.0.0.1:9/v1/chat/completions".to_string(),
        api_key: None,
        model: "unused-local-model".to_string(),
        local_model_dir: local_models.path().to_path_buf(),
        force_local: true,
        timeout_secs: 1,
        probe_addr: "127.0.0.1:9".to_string(),
    };
    let router = Arc::new(HybridRouter::new(config).expect("hybrid router"));
    assert!(router.route().is_local());

    let auto = AutoSynthesizer::new(router);
    let request = SynthesisRequest::new(
        "auto-kv",
        "Parse key=value lines into JSON",
        ToolOperation::KeyValueParse,
    );
    let outcome = auto.synthesize(&request).await.expect("auto synthesis");
    assert_eq!(outcome.backend, SynthesisBackend::Template);
    assert!(outcome.model.is_none());
    let reason = outcome
        .fallback_reason
        .as_deref()
        .expect("fallback must be explained honestly");
    assert!(
        reason.contains("local route"),
        "fallback reason should name the local route: {reason}"
    );
    assert!(outcome.source.contains("parse_key_values"));
    assert!(outcome
        .notes
        .iter()
        .any(|note| note.contains("no model was contacted")));
}
