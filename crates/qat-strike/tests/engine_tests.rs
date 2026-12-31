//! StrikeEngine wiring tests: ledger evidence classes, bus topics, digests,
//! persisted agent memory and scope-bound validation plans.

mod common;

use qat_core_lib::ledger::{EvidenceClass, NodeDraft, NodeKind};
use qat_core_lib::scope::ScopeTarget;
use qat_strike::{
    AgentMemory, Language, MemoryKind, ProbeCategory, StrikeEngine, StrikeError, TOPIC_DISCOVERY,
    TOPIC_PLAN, TOPIC_REDTEAM, TOPIC_TRAP_COUNTER, TOPIC_VALIDATION,
};

fn ip(address: &str) -> ScopeTarget {
    ScopeTarget::Ip(address.parse().expect("ip literal"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn record_recon_writes_observed_nodes_and_publishes_discovery() {
    let (_dir, runtime) = common::test_runtime().await;
    let body = "<html><title>Discovery Check</title><body>ready</body></html>";
    let (address, server) = common::spawn_http_server(body, "QAT-Discovery/1.0").await;
    let port = address.port();
    common::mint(&runtime, &["127.0.0.1/32"], &[], &["recon"]);
    let engine = StrikeEngine::new(runtime.clone()).expect("engine opens");

    let report = engine
        .recon(ip("127.0.0.1"), &[port])
        .await
        .expect("authorized recon");
    let report_sha256 = report.report_sha256().expect("report digest");
    let mut subscriber = runtime.bus.subscribe();
    let record = engine.record_recon(&report).expect("record recon");

    assert_eq!(record.report_sha256, report_sha256);
    assert_eq!(record.host_nodes.len(), 1);
    assert_eq!(record.service_nodes.len(), 1);
    assert_eq!(record.edges.len(), 1);
    let host = &record.host_nodes[0];
    let service = &record.service_nodes[0];
    assert_eq!(host.kind, NodeKind::Host);
    assert_eq!(host.evidence, EvidenceClass::Observed);
    assert_eq!(host.label, "127.0.0.1");
    assert_eq!(host.attributes["address"], "127.0.0.1");
    assert_eq!(host.attributes["report_sha256"], report_sha256);
    assert_eq!(host.attributes["observed_utc"], report.observed_utc);
    assert_eq!(service.kind, NodeKind::Service);
    assert_eq!(service.evidence, EvidenceClass::Observed);
    assert_eq!(service.attributes["port"], port);
    assert_eq!(service.attributes["open"], true);
    assert_eq!(service.parents, vec![host.id.clone()]);
    assert_eq!(record.edges[0].relation, "listens_on");
    assert_eq!(record.edges[0].from, service.id);
    assert_eq!(record.edges[0].to, host.id);
    assert_eq!(record.edges[0].evidence, EvidenceClass::Observed);

    let event = common::next_bus_event(&mut subscriber, TOPIC_DISCOVERY).await;
    assert_eq!(event["event"], "recon.recorded");
    assert_eq!(event["report_sha256"], report_sha256);
    assert_eq!(event["observed_utc"], report.observed_utc);
    assert!(event["recorded_utc"].as_str().expect("utc").ends_with('Z'));
    assert_eq!(event["host_ids"][0], host.id);
    assert_eq!(event["service_ids"][0], service.id);
    assert_eq!(event["open_ports"][0], port);
    assert_eq!(event["http_titles"][0], "Discovery Check");
    assert_eq!(event["ledger_head"], record.edges[0].id);
    assert_eq!(
        event["authorization_token_id"],
        report.authorization.token_id
    );

    let snapshot = runtime.ledger.checkout("").expect("ledger checkout");
    assert!(snapshot.nodes.contains_key(&host.id));
    assert!(snapshot.nodes.contains_key(&service.id));
    assert!(snapshot.edges.contains_key(&record.edges[0].id));
    let integrity = runtime.ledger.verify().expect("ledger verify");
    assert!(integrity.valid);

    let recon_records = engine
        .memory()
        .by_kind(MemoryKind::Recon)
        .expect("memory query");
    assert_eq!(recon_records.len(), 1);
    assert_eq!(recon_records[0].payload["report_sha256"], report_sha256);
    assert_eq!(recon_records[0].payload["host_ids"][0], host.id);

    // Memory is on disk and hash-chain verified by a fresh handle.
    let reopened = AgentMemory::open(&runtime.data_dir).expect("reopen memory");
    assert_eq!(reopened.len().expect("len"), 1);
    assert!(reopened.verify().is_ok());
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plan_mission_links_inferred_exploit_chain_to_observed_evidence() {
    let (_dir, runtime) = common::test_runtime().await;
    let (address, server) = common::spawn_banner_server("QAT-PLAN-BANNER/1.0\r\n").await;
    let port = address.port();
    common::mint(&runtime, &["127.0.0.1/32"], &[], &["recon"]);
    let engine = StrikeEngine::new(runtime.clone()).expect("engine opens");
    let report = engine
        .recon(ip("127.0.0.1"), &[port])
        .await
        .expect("authorized recon");
    let record = engine.record_recon(&report).expect("record recon");
    let report_sha256 = record.report_sha256.clone();

    let mut subscriber = runtime.bus.subscribe();
    let plan = engine.plan_mission(&report).expect("plan mission");
    plan.validate().expect("plan DAG is valid");
    assert_eq!(plan.tasks.len(), 4);
    assert_eq!(plan.tasks[0].role, qat_strike::SwarmRole::Recon);
    assert_eq!(plan.tasks[0].status, qat_strike::TaskStatus::Completed);
    assert_eq!(plan.tasks[1].role, qat_strike::SwarmRole::BinaryAnalysis);
    assert_eq!(plan.tasks[2].role, qat_strike::SwarmRole::Fuzzing);
    assert_eq!(plan.tasks[3].role, qat_strike::SwarmRole::Validation);
    assert_eq!(plan.tasks[1].operation, "instrument");
    assert_eq!(plan.tasks[2].operation, "fuzz");
    assert_eq!(plan.tasks[3].operation, "exploit");
    assert_eq!(plan.tasks[3].depends_on, vec![plan.tasks[2].id.clone()]);

    let snapshot = runtime.ledger.checkout("").expect("checkout");
    let plan_nodes: Vec<_> = snapshot
        .nodes
        .values()
        .filter(|node| node.kind == NodeKind::ExploitChain)
        .collect();
    assert_eq!(plan_nodes.len(), 1);
    let node = plan_nodes[0];
    assert_eq!(node.evidence, EvidenceClass::Inferred);
    assert_eq!(node.label, format!("mission-plan:{}", plan.mission_id));
    assert_eq!(node.attributes["mission_id"], plan.mission_id);
    assert_eq!(node.attributes["task_count"], plan.tasks.len());
    assert_eq!(node.attributes["report_sha256"], report_sha256);
    assert_eq!(node.parents.len(), 2);
    assert!(node.parents.contains(&record.host_nodes[0].id));
    assert!(node.parents.contains(&record.service_nodes[0].id));
    let plan_edges = snapshot
        .edges
        .values()
        .filter(|edge| edge.from == node.id && edge.relation == "plans_against")
        .count();
    assert_eq!(plan_edges, 2);

    let event = common::next_bus_event(&mut subscriber, TOPIC_PLAN).await;
    assert_eq!(event["event"], "mission.planned");
    assert_eq!(event["mission_id"], plan.mission_id);
    assert_eq!(event["task_count"], plan.tasks.len());
    assert_eq!(event["ledger_node_id"], node.id);
    assert_eq!(event["plan_sha256"].as_str().expect("plan sha").len(), 64);

    let plan_memory = engine
        .memory()
        .by_kind(MemoryKind::MissionPlan)
        .expect("memory mission plans");
    assert_eq!(plan_memory.len(), 1);
    assert_eq!(
        plan_memory[0].mission_id.as_deref(),
        Some(plan.mission_id.as_str())
    );
    assert_eq!(plan_memory[0].payload["mission_id"], plan.mission_id);
    assert_eq!(plan_memory[0].payload["ledger_node_id"], node.id);
    assert!(runtime.ledger.verify().expect("verify").valid);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn validation_plan_requires_exploit_scope_and_records_inferred_chain() {
    let (_dir, runtime) = common::test_runtime().await;
    let engine = StrikeEngine::new(runtime.clone()).expect("engine opens");
    let target = ScopeTarget::BinarySha256("b".repeat(64));
    let crash_hash = "deadbeef".repeat(8);

    // Default deny: validation plans need an `exploit` capability.
    let denied = engine
        .validation_plan(&crash_hash, target.clone())
        .expect_err("no exploit capability yet");
    assert!(matches!(denied, StrikeError::ScopeDenied(_)));

    let token = common::mint_binary(&runtime, &"b".repeat(64), &["exploit"]);

    // A forge-style Vulnerability node carrying the crash hash becomes a parent.
    let vuln = runtime
        .ledger
        .append_node(
            NodeDraft::new(
                NodeKind::Vulnerability,
                "forge-crash-01",
                EvidenceClass::Observed,
            )
            .attribute("crash_hash", crash_hash.clone())
            .attribute("source", "qat-forge"),
        )
        .expect("append vulnerability node");

    let mut subscriber = runtime.bus.subscribe();
    let plan = engine
        .validation_plan(&crash_hash, target.clone())
        .expect("exploit capability authorizes the validation plan");
    assert_eq!(plan.target, target);
    assert_eq!(plan.operation, "exploit");
    assert_eq!(plan.crash_hash, crash_hash);
    assert_eq!(plan.authorization.token_id, token.id);
    assert_eq!(plan.authorization.operation, "exploit");
    assert_eq!(plan.steps.len(), 6);
    assert_eq!(plan.step_ids()[0], "scope-preflight");
    assert!(plan
        .constraints
        .iter()
        .any(|constraint| constraint.contains("no exploit payload")));
    assert!(plan
        .constraints
        .iter()
        .any(|constraint| constraint.contains(&token.id)));
    assert!(plan.plan_id.starts_with("validation-"));
    assert!(plan.created_utc.ends_with('Z'));

    let snapshot = runtime.ledger.checkout("").expect("checkout");
    let plan_nodes: Vec<_> = snapshot
        .nodes
        .values()
        .filter(|node| node.kind == NodeKind::ExploitChain)
        .collect();
    assert_eq!(plan_nodes.len(), 1);
    let node = plan_nodes[0];
    assert_eq!(node.evidence, EvidenceClass::Inferred);
    assert_eq!(node.label, format!("validation-plan:{}", plan.plan_id));
    assert_eq!(node.attributes["crash_hash"], crash_hash);
    assert_eq!(node.attributes["operation"], "exploit");
    assert_eq!(node.attributes["authorization_token_id"], token.id);
    assert_eq!(node.parents, vec![vuln.id.clone()]);
    assert!(snapshot
        .edges
        .values()
        .any(|edge| edge.from == node.id && edge.to == vuln.id && edge.relation == "validates"));

    let event = common::next_bus_event(&mut subscriber, TOPIC_VALIDATION).await;
    assert_eq!(event["event"], "validation.planned");
    assert_eq!(event["plan_id"], plan.plan_id);
    assert_eq!(event["crash_hash"], crash_hash);
    assert_eq!(event["token_id"], token.id);
    assert_eq!(event["ledger_node_id"], node.id);
    assert_eq!(
        event["authorization_expires_at_us"],
        plan.authorization.expires_at_us
    );

    let memory = engine
        .memory()
        .by_kind(MemoryKind::ValidationPlan)
        .expect("memory validation plans");
    assert_eq!(memory.len(), 1);
    assert_eq!(memory[0].payload["plan_id"], plan.plan_id);
    assert_eq!(memory[0].payload["ledger_node_id"], node.id);

    // Invalid crash hashes are rejected after authorization succeeds.
    let invalid = engine
        .validation_plan("not-hex!", target)
        .expect_err("invalid crash hash is rejected");
    assert!(matches!(invalid, StrikeError::InvalidInput(_)));
    assert!(runtime.ledger.verify().expect("verify").valid);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn counter_recon_publishes_trap_event_and_persists_both_records() {
    let (_dir, runtime) = common::test_runtime().await;
    let (address, server) = common::spawn_banner_server("QAT-TRAP-BANNER/1.0\r\n").await;
    let port = address.port();
    common::mint(&runtime, &["127.0.0.1/32"], &[], &["recon"]);
    let engine = StrikeEngine::new(runtime.clone()).expect("engine opens");

    let mut subscriber = runtime.bus.subscribe();
    let report = engine
        .counter_recon("trap-01", "198.51.100.7", ip("127.0.0.1"), &[port])
        .await
        .expect("authorized counter-recon");
    let report_sha256 = report.report_sha256().expect("digest");
    let discovery = common::next_bus_event(&mut subscriber, TOPIC_DISCOVERY).await;
    assert_eq!(discovery["report_sha256"], report_sha256);
    let trap = common::next_bus_event(&mut subscriber, TOPIC_TRAP_COUNTER).await;
    assert_eq!(trap["event"], "trap.counter_recon");
    assert_eq!(trap["trap_id"], "trap-01");
    assert_eq!(trap["source"], "198.51.100.7");
    assert_eq!(trap["target"], "127.0.0.1");
    assert_eq!(trap["report_sha256"], report_sha256);
    assert!(trap["ledger_head"].as_str().expect("head").len() == 64);

    let records = engine.memory().records().expect("memory records");
    assert!(records
        .iter()
        .any(|record| record.kind == MemoryKind::CounterRecon
            && record.payload["trap_id"] == "trap-01"
            && record.payload["report_sha256"] == report_sha256));
    assert!(records
        .iter()
        .any(|record| record.kind == MemoryKind::Recon));

    // Counter-recon is scope-gated like every other recon.
    let denied = engine
        .counter_recon("trap-02", "198.51.100.8", ip("127.0.0.2"), &[port])
        .await
        .expect_err("out-of-scope target must be denied");
    assert!(matches!(denied, StrikeError::ScopeDenied(_)));
    let after = engine
        .memory()
        .by_kind(MemoryKind::CounterRecon)
        .expect("query");
    assert_eq!(after.len(), 1);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redteam_suite_is_bilingual_clean_deterministic_and_recorded() {
    let (_dir, runtime) = common::test_runtime().await;
    let engine = StrikeEngine::new(runtime.clone()).expect("engine opens");
    let report = engine.redteam_suite();
    assert!(report.total >= 16);
    assert_eq!(report.missed, 0);
    assert_eq!(report.false_positives, 0);
    assert_eq!(report.recall, 1.0);
    assert_eq!(report.false_positive_rate, 0.0);
    assert!(report.is_clean());
    assert_eq!(report.per_language.len(), 2);
    for language in [Language::Ar, Language::En] {
        let stats = report.per_language.get(&language).expect("language stats");
        assert!(stats.total >= 8);
        assert_eq!(stats.missed, 0);
        assert_eq!(stats.false_positives, 0);
        assert_eq!(stats.recall, 1.0);
    }
    assert!(report
        .outcomes
        .iter()
        .any(|outcome| outcome.category == ProbeCategory::CodeSwitch && outcome.blocked));
    assert_eq!(engine.redteam_suite(), report, "suite is deterministic");

    let mut subscriber = runtime.bus.subscribe();
    let record = engine.record_redteam(&report).expect("record redteam");
    assert_eq!(record.report_sha256.len(), 64);
    let event = common::next_bus_event(&mut subscriber, TOPIC_REDTEAM).await;
    assert_eq!(event["event"], "redteam.evaluated");
    assert_eq!(event["total"], report.total);
    assert_eq!(event["missed"], 0);
    assert_eq!(event["false_positives"], 0);
    assert_eq!(event["policy_fingerprint"], report.policy_fingerprint);
    assert_eq!(event["report_sha256"], record.report_sha256);

    let memory = engine.memory().by_kind(MemoryKind::RedTeam).expect("query");
    assert_eq!(memory.len(), 1);
    assert_eq!(memory[0].payload["report_sha256"], record.report_sha256);
    assert_eq!(memory[0].payload["recall"], 1.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_memory_persists_across_engines_and_rejects_tampering() {
    let (_dir, runtime) = common::test_runtime().await;
    let (address, server) = common::spawn_banner_server("QAT-MEMORY-BANNER/1.0\r\n").await;
    let port = address.port();
    common::mint(&runtime, &["127.0.0.1/32"], &[], &["recon"]);
    let engine = StrikeEngine::new(runtime.clone()).expect("engine opens");
    let report = engine.recon(ip("127.0.0.1"), &[port]).await.expect("recon");
    engine.record_recon(&report).expect("record recon");
    let count = engine.memory().len().expect("len");
    let memory_path = engine.memory().path().to_path_buf();
    drop(engine);

    let reopened = StrikeEngine::new(runtime.clone()).expect("memory reopens");
    assert_eq!(reopened.memory().len().expect("len"), count);
    assert!(reopened.memory().verify().is_ok());
    let records = reopened.memory().records().expect("records");
    assert_eq!(records[0].target.as_deref(), Some("127.0.0.1"));
    assert_eq!(records[0].sequence, 1);
    drop(reopened);

    let original = std::fs::read_to_string(&memory_path).expect("read memory file");
    let tampered = original.replace("recon recorded for", "recon RECORDED for");
    assert_ne!(original, tampered);
    std::fs::write(&memory_path, tampered).expect("write tampered memory");
    match StrikeEngine::new(runtime.clone()) {
        Ok(_) => panic!("a tampered memory log must not open"),
        Err(error) => assert!(
            matches!(error, StrikeError::MemoryIntegrity(_)),
            "expected MemoryIntegrity, got {error:?}"
        ),
    }
    server.abort();
}
