//! Loopback operator control-plane tests: HTTP register / poll / complete with
//! bearer session tokens, audit trail, privilege separation, status codes and
//! lease expiry.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use qat_strike::{BeaconBroker, ControlPlane, StrikeError};
use serde_json::json;

const OPERATOR_TOKEN: &str = "operator-token-for-control-plane-tests-0123456789";

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback addr")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_plane_full_operator_flow_and_audit() {
    let plane = ControlPlane::start(loopback(), OPERATOR_TOKEN)
        .await
        .expect("control plane starts");
    let address = plane.local_addr();
    assert!(address.ip().is_loopback());

    // Liveness needs no bearer.
    let health = common::http_request(address, "GET", "/healthz", None, None).await;
    assert_eq!(health.status, 200);
    assert_eq!(health.json()["status"], "ok");
    assert_eq!(health.header("cache-control"), Some("no-store"));

    // Register requires the operator bearer token.
    let no_auth = common::http_request(
        address,
        "POST",
        "/v1/register",
        None,
        Some(&json!({"operator": "analyst", "ttl_secs": 600})),
    )
    .await;
    assert_eq!(no_auth.status, 401);
    let wrong_auth = common::http_request(
        address,
        "POST",
        "/v1/register",
        Some("definitely-not-the-operator-token"),
        Some(&json!({"operator": "analyst", "ttl_secs": 600})),
    )
    .await;
    assert_eq!(wrong_auth.status, 401);

    let register = common::http_request(
        address,
        "POST",
        "/v1/register",
        Some(OPERATOR_TOKEN),
        Some(&json!({"operator": "analyst", "label": "flow-test", "ttl_secs": 600})),
    )
    .await;
    assert_eq!(register.status, 201);
    let registered = register.json();
    let session_id = registered["session"]["session_id"]
        .as_str()
        .expect("session id")
        .to_string();
    let session_token = registered["session_token"]
        .as_str()
        .expect("session token")
        .to_string();
    assert_eq!(session_token.len(), 64);
    assert_eq!(registered["session"]["operator"], "analyst");
    assert_eq!(registered["session"]["label"], "flow-test");
    assert!(
        registered["session"]["expires_at_us"]
            .as_i64()
            .expect("expiry")
            > 0
    );
    assert_eq!(registered["poll_interval_ms"], 1_000);

    // Session tokens cannot read operator-only endpoints.
    let sessions_with_session =
        common::http_request(address, "GET", "/v1/sessions", Some(&session_token), None).await;
    assert_eq!(sessions_with_session.status, 401);

    let sessions =
        common::http_request(address, "GET", "/v1/sessions", Some(OPERATOR_TOKEN), None).await;
    assert_eq!(sessions.status, 200);
    assert_eq!(sessions.json()["sessions"][0]["session_id"], session_id);
    assert!(sessions.json()["sessions"][0]
        .get("session_token")
        .is_none());
    assert!(sessions.json()["sessions"][0].get("token_sha256").is_none());

    // Operators enqueue work; session tokens cannot.
    let task_body = json!({
        "session_id": session_id,
        "action": "recon.request",
        "target": "127.0.0.1",
        "parameters": {"ports": [80, 443]}
    });
    let task_with_session = common::http_request(
        address,
        "POST",
        "/v1/tasks",
        Some(&session_token),
        Some(&task_body),
    )
    .await;
    assert_eq!(task_with_session.status, 401);

    let enqueued = common::http_request(
        address,
        "POST",
        "/v1/tasks",
        Some(OPERATOR_TOKEN),
        Some(&task_body),
    )
    .await;
    assert_eq!(enqueued.status, 201);
    let task = enqueued.json();
    let task_id = task["task_id"].as_str().expect("task id").to_string();
    assert_eq!(task["state"], "queued");
    assert_eq!(task["action"], "recon.request");
    assert_eq!(task["parameters"]["ports"][1], 443);

    // Session polls with its own bearer token and receives the task once.
    let poll = common::http_request(
        address,
        "POST",
        "/v1/poll",
        Some(&session_token),
        Some(&json!({"session_id": session_id})),
    )
    .await;
    assert_eq!(poll.status, 200);
    let polled = poll.json();
    assert_eq!(polled["session_id"], session_id);
    assert_eq!(polled["poll_count"], 1);
    assert_eq!(polled["tasks"].as_array().expect("tasks").len(), 1);
    assert_eq!(polled["tasks"][0]["task_id"], task_id);
    assert_eq!(polled["tasks"][0]["state"], "delivered");
    assert!(polled["tasks"][0]["delivered_at_us"].as_i64().is_some());

    let second_poll = common::http_request(
        address,
        "POST",
        "/v1/poll",
        Some(&session_token),
        Some(&json!({})),
    )
    .await;
    assert_eq!(second_poll.status, 200);
    assert_eq!(
        second_poll.json()["tasks"].as_array().expect("tasks").len(),
        0
    );
    assert_eq!(second_poll.json()["poll_count"], 2);

    // Completing requires the session token and a delivered task.
    let complete = common::http_request(
        address,
        "POST",
        "/v1/complete",
        Some(&session_token),
        Some(&json!({
            "task_id": task_id,
            "status": "completed",
            "output": "done: 0 open ports"
        })),
    )
    .await;
    assert_eq!(complete.status, 200);
    let completion = complete.json();
    assert_eq!(completion["task_id"], task_id);
    assert_eq!(completion["status"], "completed");
    assert_eq!(completion["output"], "done: 0 open ports");
    assert!(completion["completed_at_us"].as_i64().is_some());

    // Idempotent repeated completion with the same status.
    let repeat = common::http_request(
        address,
        "POST",
        "/v1/complete",
        Some(&session_token),
        Some(&json!({"task_id": task_id, "status": "completed", "output": "done"})),
    )
    .await;
    assert_eq!(repeat.status, 200);
    assert_eq!(repeat.json()["output"], "done: 0 open ports");

    let task_list = common::http_request(
        address,
        "GET",
        &format!("/v1/tasks?session_id={session_id}"),
        Some(OPERATOR_TOKEN),
        None,
    )
    .await;
    assert_eq!(task_list.status, 200);
    assert_eq!(task_list.json()["tasks"][0]["state"], "completed");
    assert_eq!(
        task_list.json()["tasks"][0]["completed_at_us"],
        completion["completed_at_us"]
    );

    // Audit trail: lifecycle events plus rejected attempts, no secrets.
    let audit_response = common::http_request(
        address,
        "GET",
        "/v1/audit?limit=500",
        Some(OPERATOR_TOKEN),
        None,
    )
    .await;
    assert_eq!(audit_response.status, 200);
    let audit = audit_response.json();
    let entries = audit["audit"].as_array().expect("audit array");
    let events: Vec<&str> = entries
        .iter()
        .filter_map(|entry| entry["event"].as_str())
        .collect();
    for expected in [
        "session.registered",
        "task.enqueued",
        "session.polled",
        "task.completed",
        "auth.failed",
    ] {
        assert!(
            events.contains(&expected),
            "audit missing `{expected}`: {events:?}"
        );
    }
    assert!(
        events
            .iter()
            .filter(|event| **event == "auth.failed")
            .count()
            >= 3
    );
    assert!(entries
        .iter()
        .all(|entry| entry["utc"].as_str().expect("utc").ends_with('Z')));
    let audit_text = audit_response.body_string();
    assert!(!audit_text.contains(OPERATOR_TOKEN));
    assert!(!audit_text.contains(&session_token));
    let sequences: Vec<u64> = entries
        .iter()
        .filter_map(|entry| entry["sequence"].as_u64())
        .collect();
    assert!(sequences.windows(2).all(|pair| pair[0] < pair[1]));

    // Audit is operator-only.
    let audit_with_session =
        common::http_request(address, "GET", "/v1/audit", Some(&session_token), None).await;
    assert_eq!(audit_with_session.status, 401);

    let health_after = common::http_request(address, "GET", "/healthz", None, None).await;
    assert_eq!(health_after.json()["sessions"], 1);

    plane.shutdown().await;
    assert!(
        tokio::time::timeout(
            Duration::from_millis(150),
            tokio::net::TcpStream::connect(address)
        )
        .await
        .map(|result| result.is_err())
        .unwrap_or(true),
        "shutdown must stop accepting connections"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_plane_rejects_non_loopback_and_bad_requests() {
    let refused = ControlPlane::start(
        "0.0.0.0:0".parse().expect("addr"),
        "another-operator-token-0123456789",
    )
    .await;
    assert!(matches!(refused, Err(StrikeError::NonLoopbackBind(_))));

    let broker = BeaconBroker::new("   ");
    assert!(broker.is_err(), "empty operator tokens are refused");

    let plane = ControlPlane::start(loopback(), OPERATOR_TOKEN)
        .await
        .expect("control plane starts");
    let address = plane.local_addr();

    let register = common::http_request(
        address,
        "POST",
        "/v1/register",
        Some(OPERATOR_TOKEN),
        Some(&json!({"operator": "analyst", "ttl_secs": 300})),
    )
    .await;
    assert_eq!(register.status, 201);
    let session_id = register.json()["session"]["session_id"]
        .as_str()
        .expect("session id")
        .to_string();
    let session_token = register.json()["session_token"]
        .as_str()
        .expect("session token")
        .to_string();

    // Unknown action is not in the operator allowlist.
    let bad_action = common::http_request(
        address,
        "POST",
        "/v1/tasks",
        Some(OPERATOR_TOKEN),
        Some(&json!({
            "session_id": session_id,
            "action": "shell.exec",
            "parameters": {"command": "whoami"}
        })),
    )
    .await;
    assert_eq!(bad_action.status, 400);

    // Malformed JSON body.
    let malformed = common::http_request(
        address,
        "POST",
        "/v1/tasks",
        Some(OPERATOR_TOKEN),
        Some(&json!({"session_id": session_id, "action": 42})),
    )
    .await;
    assert_eq!(malformed.status, 400);

    // Bad session token, unknown path, wrong method.
    let bad_poll = common::http_request(
        address,
        "POST",
        "/v1/poll",
        Some("this-is-not-a-session-token"),
        Some(&json!({})),
    )
    .await;
    assert_eq!(bad_poll.status, 401);
    let unknown_path = common::http_request(address, "GET", "/v1/nope", None, None).await;
    assert_eq!(unknown_path.status, 404);
    let wrong_method =
        common::http_request(address, "GET", "/v1/poll", Some(&session_token), None).await;
    assert_eq!(wrong_method.status, 405);

    // Completion before delivery is refused; after delivery a failure status is
    // recorded and terminal state cannot be flipped.
    let enqueued = common::http_request(
        address,
        "POST",
        "/v1/tasks",
        Some(OPERATOR_TOKEN),
        Some(&json!({
            "session_id": session_id,
            "action": "status.request",
            "parameters": {}
        })),
    )
    .await;
    assert_eq!(enqueued.status, 201);
    let task_id = enqueued.json()["task_id"]
        .as_str()
        .expect("task id")
        .to_string();
    let early_complete = common::http_request(
        address,
        "POST",
        "/v1/complete",
        Some(&session_token),
        Some(&json!({"task_id": task_id, "status": "completed", "output": "too early"})),
    )
    .await;
    assert_eq!(early_complete.status, 400);

    let poll = common::http_request(
        address,
        "POST",
        "/v1/poll",
        Some(&session_token),
        Some(&json!({})),
    )
    .await;
    assert_eq!(poll.status, 200);
    assert_eq!(poll.json()["tasks"][0]["task_id"], task_id);

    let failed = common::http_request(
        address,
        "POST",
        "/v1/complete",
        Some(&session_token),
        Some(&json!({"task_id": task_id, "status": "failed", "output": "denied"})),
    )
    .await;
    assert_eq!(failed.status, 200);
    assert_eq!(failed.json()["status"], "failed");
    let flip = common::http_request(
        address,
        "POST",
        "/v1/complete",
        Some(&session_token),
        Some(&json!({"task_id": task_id, "status": "completed", "output": "flip"})),
    )
    .await;
    assert_eq!(flip.status, 400);

    // Session mismatch / cross-session completion are refused.
    let other = common::http_request(
        address,
        "POST",
        "/v1/register",
        Some(OPERATOR_TOKEN),
        Some(&json!({"operator": "other", "ttl_secs": 300})),
    )
    .await;
    let other_token = other.json()["session_token"]
        .as_str()
        .expect("other token")
        .to_string();
    let wrong_session_poll = common::http_request(
        address,
        "POST",
        "/v1/poll",
        Some(&other_token),
        Some(&json!({"session_id": session_id})),
    )
    .await;
    assert_eq!(wrong_session_poll.status, 403);
    let cross_complete = common::http_request(
        address,
        "POST",
        "/v1/complete",
        Some(&other_token),
        Some(&json!({"task_id": task_id, "status": "completed", "output": "x"})),
    )
    .await;
    assert_eq!(cross_complete.status, 400);

    plane.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_leases_expire_and_become_gone() {
    let plane = ControlPlane::start(loopback(), OPERATOR_TOKEN)
        .await
        .expect("control plane starts");
    let address = plane.local_addr();
    let register = common::http_request(
        address,
        "POST",
        "/v1/register",
        Some(OPERATOR_TOKEN),
        Some(&json!({"operator": "ephemeral", "ttl_secs": 1})),
    )
    .await;
    assert_eq!(register.status, 201);
    let session_token = register.json()["session_token"]
        .as_str()
        .expect("session token")
        .to_string();

    let first = common::http_request(
        address,
        "POST",
        "/v1/poll",
        Some(&session_token),
        Some(&json!({})),
    )
    .await;
    assert_eq!(first.status, 200);

    tokio::time::sleep(Duration::from_millis(1_250)).await;

    let expired = common::http_request(
        address,
        "POST",
        "/v1/poll",
        Some(&session_token),
        Some(&json!({})),
    )
    .await;
    assert_eq!(expired.status, 410, "expired session lease must be Gone");
    let complete_expired = common::http_request(
        address,
        "POST",
        "/v1/complete",
        Some(&session_token),
        Some(&json!({"task_id": "task-missing", "status": "completed", "output": ""})),
    )
    .await;
    assert_eq!(complete_expired.status, 410);

    plane.shutdown().await;
}
