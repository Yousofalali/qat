//! Offline MCP stdio client tests against the Python JSON-RPC fixture, plus
//! ScopedMcpRouter facet/scope gating and discovery filtering.

mod common;

use std::sync::Arc;
use std::time::Duration;

use qat_core_lib::scope::ScopeTarget;
use qat_strike::{
    McpClient, McpClientConfig, ScopedMcpRouter, StrikeError, ToolFacet, MCP_PROTOCOL_VERSION,
};
use serde_json::json;

fn loopback_target() -> ScopeTarget {
    ScopeTarget::Ip("127.0.0.1".parse().expect("ip"))
}

/// Deadline of the calls that must succeed. It covers the start of the Python
/// fixture, which took more than 10 s on a cold Windows CI machine. A healthy
/// fixture answers in milliseconds, so the length only bounds a hang.
const FIXTURE_DEADLINE: Duration = Duration::from_secs(60);

async fn spawn_fixture(timeout: Duration) -> McpClient {
    let python = common::python_program();
    let script = common::mcp_fixture_path();
    let script = script.to_string_lossy().into_owned();
    let config = McpClientConfig {
        request_timeout: timeout,
        ..McpClientConfig::default()
    };
    McpClient::spawn_with_config(&python, ["-u", "-X", "utf8", script.as_str()], config)
        .await
        .expect("spawn Python MCP stdio fixture")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_client_initializes_lists_paginated_tools_and_calls_tools() {
    let client = spawn_fixture(FIXTURE_DEADLINE).await;

    let initialized = client.initialize().await.expect("initialize handshake");
    assert_eq!(initialized.protocol_version, MCP_PROTOCOL_VERSION);
    assert_eq!(
        initialized
            .server_info
            .as_ref()
            .map(|info| info.name.as_str()),
        Some("qat-strike-fixture")
    );
    assert!(initialized.capabilities["tools"].is_object());
    assert_eq!(
        client.initialize().await.expect("initialize is cached"),
        initialized
    );

    let tools = client.list_tools().await.expect("paginated tools/list");
    let names: Vec<&str> = tools.iter().map(|tool| tool.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["echo", "echo_meta", "slow", "fail", "rpc_error"]
    );
    assert_eq!(tools[0].input_schema["type"], "object");
    assert!(tools[0]
        .description
        .as_deref()
        .unwrap_or_default()
        .contains("Echo"));

    let echoed = client
        .call_tool("echo", json!({"text": "مرحبا QAT"}))
        .await
        .expect("echo call");
    assert!(!echoed.is_error);
    assert_eq!(echoed.text(), "echo:مرحبا QAT");
    let structured = echoed.structured().expect("structured content");
    assert_eq!(structured["calls"], 1);
    assert_eq!(structured["text"], "مرحبا QAT");
    assert_eq!(structured["tool"], "echo");

    // Server→client ping round trip while a request is outstanding.
    let meta = client
        .call_tool("echo_meta", json!({}))
        .await
        .expect("echo_meta call");
    let meta_structured = meta.structured().expect("structured content");
    assert_eq!(meta_structured["serverPing"], true);
    assert_eq!(meta_structured["calls"], 2);

    // Tool-level failure is a successful JSON-RPC response with isError=true.
    let failed = client
        .call_tool("fail", json!({}))
        .await
        .expect("fail is a tool-level error, not a transport error");
    assert!(failed.is_error);
    assert_eq!(failed.text(), "deliberate tool failure");

    // A JSON-RPC error object becomes StrikeError::McpProtocol.
    let protocol_error = client
        .call_tool("rpc_error", json!({}))
        .await
        .expect_err("rpc_error returns a JSON-RPC error");
    match protocol_error {
        StrikeError::McpProtocol { code, message } => {
            assert_eq!(code, -32602);
            assert!(message.contains("invalid params"));
        }
        other => panic!("expected McpProtocol, got {other:?}"),
    }

    let unknown = client
        .call_tool("does_not_exist", json!({}))
        .await
        .expect("unknown tool returns an isError result");
    assert!(unknown.is_error);
    assert!(unknown.text().contains("unknown tool"));

    client.ping().await.expect("client ping");
    client.shutdown().await.expect("clean shutdown");
    assert!(client.is_closed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_client_enforces_timeouts_and_reports_spawn_errors() {
    // Initialize and the echo after the timeout use the same deadline as the
    // sibling tests. A 300 ms deadline on those calls fails when Windows CI
    // is slow to start the Python fixture, even though the fixture is healthy.
    // The 300 ms deadline applies only to the slow tool, which sleeps 1.2 s.
    let mut client = spawn_fixture(FIXTURE_DEADLINE).await;
    client.initialize().await.expect("initialize handshake");

    client.set_request_timeout(Duration::from_millis(300));
    let timed_out = client
        .call_tool("slow", json!({"seconds": 1.2}))
        .await
        .expect_err("slow tool exceeds the 300 ms deadline");
    match timed_out {
        StrikeError::McpTimeout { method, timeout_ms } => {
            assert_eq!(method, "tools/call");
            assert_eq!(timeout_ms, 300);
        }
        other => panic!("expected McpTimeout, got {other:?}"),
    }

    // Give the fixture time to finish its delayed answer, then verify the
    // client is still usable after the timeout (the late response is ignored).
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    client.set_request_timeout(FIXTURE_DEADLINE);
    let echoed = client
        .call_tool("echo", json!({"text": "after-timeout"}))
        .await
        .expect("client still works after a timeout");
    assert_eq!(echoed.text(), "echo:after-timeout");
    client.shutdown().await.expect("clean shutdown");

    let missing = McpClient::spawn("qat-definitely-missing-mcp-server-binary", ["--help"]).await;
    assert!(missing.is_err(), "spawning a missing command must fail");
    if let Err(error) = missing {
        assert!(matches!(error, StrikeError::McpTransport(_)));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scoped_router_gates_facets_and_scope_before_forwarding() {
    let (_dir, runtime) = common::test_runtime().await;
    let client = Arc::new(spawn_fixture(FIXTURE_DEADLINE).await);
    client.initialize().await.expect("initialize handshake");

    // 1. Default deny: no capability, so the call fails before any bytes reach
    //    the fixture. The fixture's call counter stays at zero.
    let router = ScopedMcpRouter::new(runtime.clone(), client.clone());
    let denied = router
        .call_tool("echo", loopback_target(), json!({"text": "denied"}))
        .await
        .expect_err("default deny blocks the MCP call");
    match denied {
        StrikeError::ScopeDenied(scope) => {
            assert_eq!(scope.operation, "mcp:echo");
            assert_eq!(scope.target, "127.0.0.1");
        }
        other => panic!("expected ScopeDenied, got {other:?}"),
    }

    // 2. Mint exactly the mcp:echo capability: now the call is forwarded and
    //    the fixture's counter is 1, proving the denied attempt never arrived.
    common::mint(
        &runtime,
        &["127.0.0.1/32"],
        &[],
        &["mcp:echo", "mcp:echo_meta"],
    );
    let allowed = router
        .call_tool("echo", loopback_target(), json!({"text": "granted"}))
        .await
        .expect("minted mcp:echo authorizes the call");
    assert_eq!(allowed.structured().expect("structured")["calls"], 1);
    assert_eq!(allowed.text(), "echo:granted");

    // 3. Facet gating: echo is catalogued under Recon; an Analysis-only router
    //    refuses it even though mcp:echo is granted.
    let gated =
        ScopedMcpRouter::new(runtime.clone(), client.clone()).with_facets([ToolFacet::Analysis]);
    let facet_denied = gated
        .call_tool("echo", loopback_target(), json!({"text": "facet"}))
        .await
        .expect_err("disabled facet must gate the tool");
    match facet_denied {
        StrikeError::FacetDenied { tool, facet } => {
            assert_eq!(tool, "echo");
            assert_eq!(facet, "recon");
        }
        other => panic!("expected FacetDenied, got {other:?}"),
    }
    assert_eq!(
        gated.registry().get("echo").map(|entry| entry.facet),
        Some(ToolFacet::Recon)
    );
    assert!(!gated.is_visible("echo"));

    // 4. With Recon enabled the same call is forwarded again (counter now 2,
    //    proving neither the scope denial nor the facet denial reached the
    //    server).
    let recon_router =
        ScopedMcpRouter::new(runtime.clone(), client.clone()).with_facets([ToolFacet::Recon]);
    let allowed_again = recon_router
        .call_tool("echo", loopback_target(), json!({"text": "granted-again"}))
        .await
        .expect("Recon facet allows echo");
    assert_eq!(allowed_again.structured().expect("structured")["calls"], 2);

    // 5. Unregistered tools: allowed by default only if `mcp:<tool>` is
    //    granted; a strict router refuses them outright.
    let strict =
        ScopedMcpRouter::new(runtime.clone(), client.clone()).with_allow_unregistered(false);
    let unregistered = strict
        .call_tool("fail", loopback_target(), json!({}))
        .await
        .expect_err("strict catalog rejects unknown tool names");
    match unregistered {
        StrikeError::ToolUnregistered { tool } => assert_eq!(tool, "fail"),
        other => panic!("expected ToolUnregistered, got {other:?}"),
    }

    // 6. Discovery hides gated/unregistered tools.
    let visible: Vec<String> = strict
        .discover_tools()
        .await
        .expect("discover tools")
        .into_iter()
        .map(|tool| tool.name)
        .collect();
    assert_eq!(visible, vec!["echo".to_string()]);

    let analysis_visible: Vec<String> = gated
        .discover_tools()
        .await
        .expect("discover tools")
        .into_iter()
        .map(|tool| tool.name)
        .collect();
    assert!(
        !analysis_visible.contains(&"echo".to_string()),
        "facet-gated echo must be hidden, got {analysis_visible:?}"
    );

    client.shutdown().await.expect("clean shutdown");
}
