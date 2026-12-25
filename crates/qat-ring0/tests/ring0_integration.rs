//! End-to-end tests for `qat-ring0`: policy emission, gated evaluation, ledger
//! and bus wiring, a real UDP DNS exchange and a real HTTP decoy exchange.
//!
//! These tests run entirely on loopback. The runtime is air-gapped so the
//! optional cloud router is never contacted; on Windows the enforcement
//! capability is `Unsupported` and every decision reports `enforced = false`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use qat_core_lib::ledger::{EvidenceClass, NodeKind};
use qat_core_lib::mesh::{decode_frame, Bytes};
use qat_core_lib::QatRuntime;
use qat_ring0::{
    now_unix_us, render_ebpf_source, response_rcode, response_status, udp_dns_exchange, BpfAction,
    DnsVerdict, EnforcementCapability, LsmHook, PolicyAnnouncement, PolicyRequest, Ring0Engine,
    TrapAnnouncement, TrapHit, TrapSeverity, TOPIC_POLICY, TOPIC_TRAP, TOPIC_TRAP_DNS,
    TOPIC_TRAP_HTTP, TYPE_A,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::broadcast;

const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback parses")
}

async fn open_runtime(dir: &tempfile::TempDir) -> Arc<QatRuntime> {
    let runtime = Arc::new(QatRuntime::open(dir.path()).expect("runtime opens"));
    // Guarantee no cloud egress in tests, even if an API key is in the env.
    runtime.router.set_air_gap(true);
    runtime
}

fn recv_frame(rx: &mut broadcast::Receiver<Bytes>) -> qat_core_lib::mesh::MeshFrame {
    let raw = rx.try_recv().expect("expected a bus frame");
    decode_frame(&raw).expect("bus frame decodes")
}

async fn http_request(addr: SocketAddr, raw: &[u8]) -> (u16, String, String) {
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect decoy mesh");
    stream.write_all(raw).await.expect("write request");
    stream.shutdown().await.expect("shutdown write half");
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(4), stream.read_to_end(&mut response))
        .await
        .expect("response timeout")
        .expect("read response");
    let status = response_status(&response).expect("status line parses");
    let text = String::from_utf8_lossy(&response).to_string();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .expect("response has header terminator");
    (status, head.to_string(), body.to_string())
}

#[tokio::test]
async fn policy_emit_records_ledger_and_bus_with_honest_capability() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = open_runtime(&dir).await;
    let engine = Ring0Engine::new(Arc::clone(&runtime));

    assert_eq!(
        engine.enforced(),
        engine.capability() == EnforcementCapability::Full
    );
    #[cfg(not(target_os = "linux"))]
    {
        assert_eq!(engine.capability(), EnforcementCapability::Unsupported);
        assert!(!engine.enforced(), "Windows must never claim enforcement");
        assert_eq!(
            engine.capability_report().capability,
            EnforcementCapability::Unsupported
        );
        assert!(!engine.capability_report().kernel_bpf_lsm);
    }

    let sha = "a".repeat(64);
    let policy = engine
        .generate_policy_for_crash(&sha, "fuzz-target.exe", "C:\\fuzz\\")
        .expect("policy generated");
    assert_eq!(policy.policy_id.len(), 64);
    assert!(policy.policy_id.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(policy.rules.len(), 4);
    assert_eq!(policy.configured_hooks(), LsmHook::ALL.to_vec());
    assert!(policy.expires_at_us.expect("expiry set") > policy.created_at_us);
    assert!(policy.expires_at_us.expect("expiry set") > now_unix_us());

    // Clean-room eBPF-LSM source markers and configured-hook -EPERM returns.
    let source = render_ebpf_source(&policy);
    assert!(source.contains("qat.ring0.policy/1"));
    assert!(source.contains(&policy.policy_id));
    assert!(source.contains("BPF_MAP_TYPE_ARRAY"));
    assert!(source.contains("BPF_MAP_TYPE_RINGBUF"));
    assert!(source.contains("return -EPERM;"));
    for hook in LsmHook::ALL {
        assert!(
            source.contains(&format!("SEC(\"{}\")", hook.section())),
            "missing hook section {}",
            hook.section()
        );
    }
    assert_eq!(source.matches("int BPF_PROG(qat_lsm_").count(), 4);

    // Evaluator: matching rule is reported; unmatched evidence is default-deny.
    let matched = engine
        .evaluate(
            &policy,
            &PolicyRequest::new(LsmHook::FileOpen, "openat")
                .process("fuzz-target.exe")
                .path("C:\\fuzz\\target.exe")
                .binary_sha256(&sha),
        )
        .expect("evaluates");
    assert!(!matched.allowed);
    assert_eq!(matched.action, BpfAction::DenyEperm);
    assert_eq!(matched.rule_id.as_deref(), Some("crash-file-open"));
    assert!(!matched.enforced);

    let unmatched = engine
        .evaluate(
            &policy,
            &PolicyRequest::new(LsmHook::FileOpen, "openat")
                .process("other.exe")
                .path("C:\\other\\file.txt")
                .binary_sha256(&sha),
        )
        .expect("evaluates");
    assert!(!unmatched.allowed);
    assert_eq!(unmatched.rule_id, None, "default-deny carries no rule id");

    let mut subscriber = runtime.bus.subscribe();
    let node = engine.emit_policy(&policy).expect("policy emitted");
    assert_eq!(node.kind, NodeKind::SyscallEvent);
    assert_eq!(node.evidence, EvidenceClass::Inferred);
    assert!(node.label.starts_with("bpf-lsm-policy:"));
    assert_eq!(node.attributes["kind"], serde_json::json!("bpf_lsm_policy"));
    assert_eq!(
        node.attributes["policy_id"],
        serde_json::json!(policy.policy_id)
    );
    assert_eq!(
        node.attributes["revision"],
        serde_json::json!(policy.revision)
    );
    assert_eq!(node.attributes["rule_count"], serde_json::json!(4));
    assert_eq!(
        node.attributes["enforced"],
        serde_json::json!(engine.enforced())
    );
    assert_eq!(
        node.attributes["advisory"],
        serde_json::json!(!engine.enforced())
    );
    let source_sha = node.attributes["ebpf_source_sha256"]
        .as_str()
        .expect("source digest");
    assert_eq!(source_sha.len(), 64);
    assert!(node.attributes["rules"].is_array());
    assert_eq!(
        engine.last_policy_node_id().as_deref(),
        Some(node.id.as_str())
    );

    let frame = recv_frame(&mut subscriber);
    assert_eq!(frame.topic, TOPIC_POLICY);
    let announcement: PolicyAnnouncement =
        frame.json_payload().expect("policy announcement decodes");
    assert_eq!(announcement.node_id, node.id);
    assert_eq!(announcement.policy_id, policy.policy_id);
    assert_eq!(announcement.revision, policy.revision);
    assert_eq!(announcement.rules, 4);
    assert_eq!(announcement.ebpf_source_sha256, source_sha);
    assert_eq!(announcement.enforced, engine.enforced());
    assert_eq!(announcement.ledger_sha256, node.sha256);
    assert_eq!(announcement.schema_version, "qat.ring0.event/1");

    // Ledger integrity and deterministic lookup of the emitted node.
    let report = runtime.ledger.verify().expect("ledger verifies");
    assert!(report.valid, "ledger must stay valid: {:?}", report.issues);
    let snapshot = runtime.ledger.checkout(&node.id).expect("checkout node");
    assert_eq!(snapshot.nodes.len(), 1);
    assert_eq!(snapshot.nodes[&node.id].evidence, EvidenceClass::Inferred);
}

#[tokio::test]
async fn dns_sinkhole_records_observed_hit_parented_to_policy_and_publishes_bus() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = open_runtime(&dir).await;
    let engine = Ring0Engine::new(Arc::clone(&runtime));
    let mut subscriber = runtime.bus.subscribe();

    let policy = engine
        .generate_policy_for_crash(SHA_B, "fuzz-target.exe", "C:\\fuzz\\")
        .expect("policy generated");
    let policy_node = engine.emit_policy(&policy).expect("policy emitted");
    let policy_frame = recv_frame(&mut subscriber);
    assert_eq!(policy_frame.topic, TOPIC_POLICY);

    let sinkhole = engine
        .start_dns_sinkhole(loopback())
        .expect("DNS sinkhole starts");
    let addr = sinkhole.local_addr();
    assert_ne!(addr.port(), 0);

    let qname = "a3f9c2b8e1d047a6c9f2b8e1d047a6c9.exfil.example";
    let (query, response) = udp_dns_exchange(addr, 0x5A5A, qname, TYPE_A, Duration::from_secs(2))
        .await
        .expect("udp exchange")
        .expect("udp response arrived");
    assert_eq!(query.qname, qname);
    assert_eq!(query.qtype, TYPE_A);
    assert_eq!(&response[0..2], &[0x5A, 0x5A], "transaction id echoed");
    assert_eq!(response_rcode(&response), Some(3), "NXDOMAIN");
    assert_eq!(
        u16::from_be_bytes([response[6], response[7]]),
        0,
        "no answer"
    );
    assert_eq!(
        u16::from_be_bytes([response[8], response[9]]),
        1,
        "SOA authority present"
    );

    let hits = sinkhole.hits();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].qname, qname);
    assert_eq!(hits[0].verdict, DnsVerdict::NxDomain);
    assert!(hits[0].reason.contains("heuristic"), "{}", hits[0].reason);
    assert!(hits[0].entropy > 3.0, "entropy {}", hits[0].entropy);
    assert_eq!(hits[0].qtype, "A");

    // The recorder ran synchronously, so the ledger already holds the hit.
    let snapshot = runtime.ledger.checkout("").expect("checkout");
    let decoy_nodes: Vec<_> = snapshot
        .nodes
        .values()
        .filter(|candidate| candidate.kind == NodeKind::DecoyNode)
        .collect();
    assert_eq!(decoy_nodes.len(), 1);
    let hit_node = decoy_nodes[0];
    assert_eq!(hit_node.evidence, EvidenceClass::Observed);
    assert_eq!(hit_node.parents, vec![policy_node.id.clone()]);
    assert!(hit_node.label.starts_with("dns-sinkhole-hit"));
    assert_eq!(
        hit_node.attributes["kind"],
        serde_json::json!("dns_sinkhole_hit")
    );
    assert_eq!(hit_node.attributes["qname"], serde_json::json!(qname));
    assert_eq!(
        hit_node.attributes["verdict"],
        serde_json::json!("nxdomain")
    );
    assert_eq!(
        hit_node.attributes["enforced"],
        serde_json::json!(engine.enforced())
    );
    assert_eq!(hit_node.attributes["qtype"], serde_json::json!("A"));
    assert!(hit_node.attributes["reason"].is_string());

    let trap_frame = recv_frame(&mut subscriber);
    assert_eq!(trap_frame.topic, TOPIC_TRAP);
    let announcement: TrapAnnouncement = trap_frame.json_payload().expect("trap decodes");
    assert_eq!(announcement.kind, "dns");
    assert_eq!(announcement.node_id, hit_node.id);
    assert_eq!(announcement.hit["qname"], serde_json::json!(qname));
    assert_eq!(announcement.hit["verdict"], serde_json::json!("nxdomain"));
    assert!(!announcement.enforced);

    let dns_frame = recv_frame(&mut subscriber);
    assert_eq!(dns_frame.topic, TOPIC_TRAP_DNS);
    let dns_announcement: TrapAnnouncement = dns_frame.json_payload().expect("dns trap decodes");
    assert_eq!(dns_announcement.node_id, hit_node.id);

    assert_eq!(engine.last_record_error(), None);
    sinkhole.stop().await.expect("sinkhole stops");
    assert!(!sinkhole.is_running());

    let report = runtime.ledger.verify().expect("ledger verifies");
    assert!(report.valid, "ledger issues: {:?}", report.issues);
}

#[tokio::test]
async fn decoy_mesh_records_http_hits_and_token_replay_on_ledger_and_bus() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = open_runtime(&dir).await;
    let engine = Ring0Engine::new(Arc::clone(&runtime));
    let mut subscriber = runtime.bus.subscribe();

    let mesh = engine
        .start_decoy_mesh(loopback())
        .expect("decoy mesh starts");
    let addr = mesh.local_addr();
    assert_ne!(addr.port(), 0);

    let (status, head, body) = http_request(
        addr,
        b"GET /env HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: integration-test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(head.contains("Server: nginx/1.24.0"), "{head}");
    assert!(
        head.contains("Content-Type: text/plain; charset=utf-8"),
        "{head}"
    );
    assert!(body.contains("QAT_API_KEY=qat_live_"), "{body}");

    let hits = mesh.hits();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "/env");
    assert_eq!(hits[0].method, "GET");
    assert_eq!(hits[0].template, "env_file");
    assert_eq!(hits[0].severity, TrapSeverity::Critical);
    assert_eq!(hits[0].response_source, "local-template");
    assert!(hits[0].token.is_none());

    let snapshot = runtime.ledger.checkout("").expect("checkout");
    let nodes: Vec<_> = snapshot
        .nodes
        .values()
        .filter(|candidate| candidate.kind == NodeKind::DecoyNode)
        .collect();
    assert_eq!(nodes.len(), 1);
    let hit_node = nodes[0];
    assert_eq!(hit_node.evidence, EvidenceClass::Observed);
    assert!(hit_node.label.starts_with("decoy-hit"));
    assert_eq!(
        hit_node.attributes["kind"],
        serde_json::json!("http_decoy_hit")
    );
    assert_eq!(hit_node.attributes["path"], serde_json::json!("/env"));
    assert_eq!(
        hit_node.attributes["template"],
        serde_json::json!("env_file")
    );
    assert_eq!(
        hit_node.attributes["severity"],
        serde_json::json!("critical")
    );
    assert!(
        hit_node.parents.is_empty(),
        "no policy emitted in this test"
    );

    let trap_frame = recv_frame(&mut subscriber);
    assert_eq!(trap_frame.topic, TOPIC_TRAP);
    let announcement: TrapAnnouncement = trap_frame.json_payload().expect("trap decodes");
    assert_eq!(announcement.kind, "http");
    assert_eq!(announcement.node_id, hit_node.id);
    assert_eq!(announcement.hit["path"], serde_json::json!("/env"));
    let http_frame = recv_frame(&mut subscriber);
    assert_eq!(http_frame.topic, TOPIC_TRAP_HTTP);
    let http_announcement: TrapAnnouncement = http_frame.json_payload().expect("trap decodes");
    assert_eq!(http_announcement.node_id, hit_node.id);

    // Replay the API-key honeytoken in a header: the next hit is linked to the
    // token id and the admin config JSON serves the same synthetic value.
    let tokens = mesh.tokens();
    assert_eq!(tokens.len(), 3);
    let api_token = &tokens[0];
    let raw = format!(
        "GET /admin/config HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Api-Key: {}\r\nConnection: close\r\n\r\n",
        api_token.value
    );
    let (status, _head, body) = http_request(addr, raw.as_bytes()).await;
    assert_eq!(status, 200);
    assert!(
        body.contains(&api_token.value),
        "admin config carries the token"
    );
    let parsed: serde_json::Value = serde_json::from_str(&body).expect("admin config json");
    assert_eq!(parsed["api_key"], serde_json::json!(api_token.value));

    let hits = mesh.hits();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[1].path, "/admin/config");
    assert_eq!(hits[1].template, "admin_config");
    assert_eq!(hits[1].token.as_deref(), Some(api_token.id.as_str()));
    assert_eq!(hits[1].severity, TrapSeverity::Critical);
    assert_eq!(hits[1].response_source, "local-template");
    // The replayed credential is matched by token id, but its header value is
    // redacted before the hit reaches memory, the ledger or the bus.
    assert_eq!(
        hits[1].headers.get("x-api-key").map(String::as_str),
        Some(qat_ring0::REDACTED_HEADER_VALUE)
    );
    assert_eq!(recv_frame(&mut subscriber).topic, TOPIC_TRAP);
    assert_eq!(recv_frame(&mut subscriber).topic, TOPIC_TRAP_HTTP);

    // A request carrying a real-looking Authorization and Cookie header: the
    // ledger node and the bus announcement must not contain either value.
    let (status, _head, _body) = http_request(
        addr,
        b"GET /admin HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ledger-secret-77\r\nCookie: sid=cookie-secret-88\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(recv_frame(&mut subscriber).topic, TOPIC_TRAP);
    let credential_frame = recv_frame(&mut subscriber);
    assert_eq!(credential_frame.topic, TOPIC_TRAP_HTTP);
    let credential_announcement: TrapAnnouncement =
        credential_frame.json_payload().expect("trap decodes");
    let announcement_json = serde_json::to_string(&credential_announcement).expect("json");
    assert!(
        !announcement_json.contains("ledger-secret-77"),
        "{announcement_json}"
    );
    assert!(
        !announcement_json.contains("cookie-secret-88"),
        "{announcement_json}"
    );
    assert!(announcement_json.contains(qat_ring0::REDACTED_HEADER_VALUE));
    let snapshot = runtime.ledger.checkout("").expect("checkout");
    for node in snapshot.nodes.values() {
        let node_json = serde_json::to_string(&node.attributes).expect("json");
        assert!(!node_json.contains("ledger-secret-77"), "{node_json}");
        assert!(!node_json.contains("cookie-secret-88"), "{node_json}");
        assert!(!node_json.contains(&api_token.value), "{node_json}");
    }

    // A credential passed as a query parameter must not be stored either.
    let (status, _head, _body) = http_request(
        addr,
        b"GET /admin?api_key=query-secret-55&page=2 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(recv_frame(&mut subscriber).topic, TOPIC_TRAP);
    let query_frame = recv_frame(&mut subscriber);
    assert_eq!(query_frame.topic, TOPIC_TRAP_HTTP);
    let query_announcement: TrapAnnouncement = query_frame.json_payload().expect("trap decodes");
    let query_json = serde_json::to_string(&query_announcement).expect("json");
    assert!(!query_json.contains("query-secret-55"), "{query_json}");
    assert!(query_json.contains(qat_ring0::REDACTED_QUERY_VALUE));
    assert!(query_json.contains("page=2"), "{query_json}");
    let snapshot = runtime.ledger.checkout("").expect("checkout");
    for node in snapshot.nodes.values() {
        let node_json = serde_json::to_string(&node.attributes).expect("json");
        assert!(!node_json.contains("query-secret-55"), "{node_json}");
    }

    // Four observed DecoyNode ledger records now exist.
    let snapshot = runtime.ledger.checkout("").expect("checkout");
    let observed: Vec<_> = snapshot
        .nodes
        .values()
        .filter(|candidate| candidate.kind == NodeKind::DecoyNode)
        .collect();
    assert_eq!(observed.len(), 4);
    assert!(observed
        .iter()
        .all(|candidate| candidate.evidence == EvidenceClass::Observed));
    assert_eq!(engine.last_record_error(), None);

    mesh.stop().await.expect("decoy mesh stops");
    assert!(!mesh.is_running());
    let report = runtime.ledger.verify().expect("ledger verifies");
    assert!(report.valid, "ledger issues: {:?}", report.issues);
}

#[tokio::test]
async fn record_trap_hit_redacts_caller_supplied_credential_headers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = open_runtime(&dir).await;
    let engine = Ring0Engine::new(Arc::clone(&runtime));
    let mut subscriber = runtime.bus.subscribe();

    let mut headers = BTreeMap::new();
    headers.insert(
        "authorization".to_string(),
        "Bearer caller-secret-91".to_string(),
    );
    headers.insert("cookie".to_string(), "sid=caller-secret-92".to_string());
    headers.insert("user-agent".to_string(), "caller-probe".to_string());
    let hit = TrapHit {
        source: "127.0.0.1:9".parse().expect("source"),
        path: "/admin".to_string(),
        method: "GET".to_string(),
        headers,
        ts: now_unix_us(),
        token: None,
        severity: TrapSeverity::High,
        query: Some("api_key=caller-secret-93&page=2".to_string()),
        template: "admin_login".to_string(),
        response_source: "local-template".to_string(),
        policy_revision: 1,
    };

    let node = engine
        .record_trap_hit(&hit)
        .expect("caller-supplied hit records");
    let node_json = serde_json::to_string(&node.attributes).expect("json");
    assert!(
        !node_json.contains("caller-secret-91"),
        "ledger stored Authorization: {node_json}"
    );
    assert!(
        !node_json.contains("caller-secret-92"),
        "ledger stored Cookie: {node_json}"
    );
    assert!(
        !node_json.contains("caller-secret-93"),
        "ledger stored query api_key: {node_json}"
    );
    assert!(node_json.contains(qat_ring0::REDACTED_HEADER_VALUE));
    assert!(node_json.contains(qat_ring0::REDACTED_QUERY_VALUE));
    assert_eq!(
        node.attributes["query"],
        serde_json::json!(format!(
            "api_key={}&page=2",
            qat_ring0::REDACTED_QUERY_VALUE
        ))
    );
    assert_eq!(
        node.attributes["headers"]["user-agent"],
        serde_json::json!("caller-probe")
    );

    let trap_frame = recv_frame(&mut subscriber);
    assert_eq!(trap_frame.topic, TOPIC_TRAP);
    let announcement: TrapAnnouncement = trap_frame.json_payload().expect("trap decodes");
    let announcement_json = serde_json::to_string(&announcement).expect("json");
    assert!(!announcement_json.contains("caller-secret-91"));
    assert!(!announcement_json.contains("caller-secret-92"));
    assert!(!announcement_json.contains("caller-secret-93"));
    assert_eq!(recv_frame(&mut subscriber).topic, TOPIC_TRAP_HTTP);

    // Negative case: the caller's original hit is left unchanged.
    assert_eq!(
        hit.headers.get("authorization").map(String::as_str),
        Some("Bearer caller-secret-91")
    );
    assert_eq!(
        hit.query.as_deref(),
        Some("api_key=caller-secret-93&page=2")
    );
}
