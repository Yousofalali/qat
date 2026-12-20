use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use qat_core_lib::QatRuntime;
use qat_ledger::{EvidenceClass, NodeKind};
use qat_re::{locate_zword, ArtifactKind, ArtifactRouter, ReEngine, Tool, ZwordAnalyzer};
use sha2::{Digest, Sha256};

fn sha256_file(path: &Path) -> String {
    let bytes = std::fs::read(path).expect("read current exe");
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    hex::encode(hasher.finalize())
}

fn skip_requested() -> bool {
    std::env::var("QAT_SKIP_ZWORD_TESTS")
        .map(|value| value == "1")
        .unwrap_or(false)
}

fn require_zword() {
    if skip_requested() {
        eprintln!("QAT_SKIP_ZWORD_TESTS=1: skipping the real zword integration test");
        return;
    }
    let located = locate_zword().unwrap_or_else(|error| {
        panic!(
            "real zword integration requires the built qat/tools/zword.exe \
             (or QAT_ZWORD_BIN): {error}. Set QAT_SKIP_ZWORD_TESTS=1 only to skip explicitly."
        )
    });
    assert!(
        located.is_file(),
        "located zword `{}` is not a file",
        located.display()
    );
}

fn expected_native_kind() -> ArtifactKind {
    if cfg!(windows) {
        ArtifactKind::Pe
    } else if cfg!(target_os = "macos") {
        ArtifactKind::MachO
    } else {
        ArtifactKind::Elf
    }
}

#[test]
fn real_zword_inspects_and_decompiles_the_current_exe() {
    require_zword();
    if skip_requested() {
        return;
    }
    let exe = std::env::current_exe().expect("current_exe");
    let expected_sha = sha256_file(&exe);

    let store = tempfile::tempdir().expect("tempdir");
    let analyzer = ZwordAnalyzer::new(store.path().join("zword-store")).expect("zword analyzer");
    assert!(
        analyzer.version().starts_with("zword"),
        "unexpected version line: {}",
        analyzer.version()
    );

    let inspect = analyzer.inspect(&exe).expect("zword inspect");
    assert!(
        inspect.architecture.is_some(),
        "inspect returned no architecture"
    );
    let format = inspect.format.as_deref().unwrap_or("");
    assert!(
        matches!(format, "pe" | "elf" | "macho"),
        "unexpected format `{format}`"
    );
    assert!(
        inspect.size.is_some_and(|size| size > 0),
        "inspect returned no size"
    );
    assert!(
        !inspect.entries.is_empty() || inspect.entry.is_some(),
        "inspect returned no entry point: {:?}",
        inspect
    );

    let runtime_dir = tempfile::tempdir().expect("tempdir");
    let runtime = QatRuntime::open(runtime_dir.path().join("home")).expect("runtime");
    runtime
        .scope
        .mint(qat_core_lib::scope::MintRequest {
            subject: "qat-re-test".to_string(),
            cidrs: Vec::new(),
            domains: Vec::new(),
            processes: Vec::new(),
            binary_sha256: vec![expected_sha.clone()],
            operations: vec!["analyze".to_string()],
            ttl_secs: 3600,
        })
        .expect("mint analyze token");
    let via_router = ArtifactRouter::run_tool(
        &runtime,
        Tool::Zword,
        &exe,
        &["inspect".to_string()],
        Duration::from_secs(30),
    )
    .expect("ArtifactRouter::run_tool zword inspect");
    assert!(
        via_router.success(),
        "run_tool zword inspect failed: {}",
        via_router.stderr
    );
    assert_eq!(
        via_router.command.get(1).map(String::as_str),
        Some("inspect"),
        "argv must be [program, inspect, path]: {:?}",
        via_router.command
    );
    let router_json: serde_json::Value =
        serde_json::from_str(&via_router.stdout).expect("run_tool inspect output is JSON");
    assert!(router_json["image"]["architecture"].is_string());

    let decompilation = analyzer
        .decompile(&exe, None)
        .expect("zword decompile --entry");
    assert_eq!(
        decompilation.binary_id, expected_sha,
        "zword binary_id must equal the SHA-256 of the analyzed file"
    );
    assert!(
        matches!(decompilation.status.as_str(), "complete" | "partial"),
        "unexpected zword status `{}`: {:?}",
        decompilation.status,
        decompilation.message
    );
    assert!(
        !decompilation.pseudocode.trim().is_empty(),
        "zword returned empty pseudocode: status={} evidence={}",
        decompilation.status,
        decompilation.evidence
    );
    assert!(decompilation.line_count > 0);
    assert!(
        decompilation.artifact_id.is_some(),
        "zword returned no decompilation artifact id"
    );
    assert!(decompilation.evidence.contains("zword"));
    assert!(
        !decompilation.cfg.blocks.is_empty(),
        "CFG must contain the structured entry block or labels"
    );
    assert!(!decompilation.call_graph.nodes.is_empty());
    if let Some(entry) = inspect.entry.clone() {
        let callers = analyzer.callers(&exe, &entry).expect("zword callers");
        assert_eq!(callers.direction, "callers");
        assert!(!callers.status.is_empty());
        assert!(callers.evidence.contains("direction=callers"));
        let graph = callers.to_call_graph();
        assert_eq!(graph.edges.len(), callers.calls.len());
        let callees = analyzer.callees(&exe, &entry).expect("zword callees");
        assert_eq!(callees.direction, "callees");
        assert!(!callees.status.is_empty());
        eprintln!(
            "neighbors: callers_status={} callers={} callees_status={} callees={}",
            callers.status,
            callers.calls.len(),
            callees.status,
            callees.calls.len()
        );
    }
    for block in &decompilation.cfg.blocks {
        assert!(!block.text.is_empty() || block.successors.is_empty());
        if let Some(address) = &block.address {
            assert!(address.starts_with("0x"), "block address `{address}`");
        }
    }
    eprintln!(
        "zword integration: version={} format={} arch={:?} status={} lines={} cfg_blocks={} call_edges={} artifact_id={:?}",
        analyzer.version(),
        format,
        inspect.architecture,
        decompilation.status,
        decompilation.line_count,
        decompilation.cfg.blocks.len(),
        decompilation.call_graph.edges.len(),
        decompilation.artifact_id
    );
}

#[test]
fn discover_honours_the_explicit_zword_store_override() {
    require_zword();
    if skip_requested() {
        return;
    }
    let directory = tempfile::tempdir().expect("tempdir");
    let store = directory.path().join("explicit-store");
    let previous = std::env::var_os("QAT_RE_ZWORD_STORE");
    std::env::set_var("QAT_RE_ZWORD_STORE", &store);
    let result = ZwordAnalyzer::discover();
    match previous {
        Some(value) => std::env::set_var("QAT_RE_ZWORD_STORE", value),
        None => std::env::remove_var("QAT_RE_ZWORD_STORE"),
    }
    let analyzer = result.expect("ZwordAnalyzer::discover with QAT_RE_ZWORD_STORE");
    assert_eq!(analyzer.store_dir(), store.as_path());
    assert!(store.is_dir());
}

#[test]
fn real_zword_engine_appends_binary_and_symbol_and_publishes_event() {
    require_zword();
    if skip_requested() {
        return;
    }
    std::env::set_var("QAT_FORCE_LOCAL", "1");
    let exe = std::env::current_exe().expect("current_exe");
    let expected_sha = sha256_file(&exe);
    let directory = tempfile::tempdir().expect("tempdir");
    let runtime =
        Arc::new(QatRuntime::open(directory.path().join("home")).expect("QatRuntime::open"));
    let mut subscriber = runtime.bus.subscribe();
    let engine = ReEngine::new(runtime.clone());
    let denied = engine
        .analyze(&exe, None)
        .expect_err("analyze must be scope-gated");
    assert!(
        matches!(denied, qat_re::ReError::ScopeDenied(_)),
        "error={denied:?}"
    );
    runtime
        .scope
        .mint(qat_core_lib::scope::MintRequest {
            subject: "qat-re-test".to_string(),
            cidrs: Vec::new(),
            domains: Vec::new(),
            processes: Vec::new(),
            binary_sha256: vec![expected_sha.clone()],
            operations: vec!["analyze".to_string()],
            ttl_secs: 3600,
        })
        .expect("mint analyze token");

    let report = engine
        .analyze(&exe, None)
        .expect("ReEngine::analyze current exe");
    assert_eq!(report.schema, "qat.re.report.v1");
    assert_eq!(report.binary.schema, "qat.re.binary.v1");
    assert_eq!(report.binary.sha256, expected_sha);
    assert_eq!(report.binary.kind, expected_native_kind());
    assert_eq!(report.binary.size, std::fs::metadata(&exe).unwrap().len());
    assert!(report.binary.architecture.is_some());
    assert!(!report.binary.entries.is_empty());
    eprintln!(
        "engine: imports={} imports_truncated={} entries={} segments={} evidence={}",
        report.binary.imports.len(),
        report.binary.imports_truncated,
        report.binary.entries.len(),
        report.binary.segments.len(),
        report.binary.evidence
    );
    assert!(report
        .binary
        .zword_version
        .as_deref()
        .is_some_and(|version| version.starts_with("zword")));
    assert_eq!(
        report.decompilation.binary_id, expected_sha,
        "decompilation binary id must match the inspected file digest"
    );
    assert!(
        matches!(report.decompilation.status.as_str(), "complete" | "partial"),
        "unexpected status: {} ({:?})",
        report.decompilation.status,
        report.decompilation.message
    );
    assert!(!report.decompilation.pseudocode.trim().is_empty());
    assert_eq!(report.event.topic, "qat.re.analyzed");
    assert!(report.event.sequence >= 1);

    // Ledger: exactly the expected Binary (Observed) and Symbol (Inferred) nodes.
    let snapshot = runtime.ledger.checkout("").expect("ledger checkout");
    let binary_nodes: Vec<_> = snapshot
        .nodes
        .values()
        .filter(|node| node.kind == NodeKind::Binary)
        .collect();
    assert_eq!(binary_nodes.len(), 1, "expected one Binary node");
    let binary_node = binary_nodes[0];
    assert_eq!(binary_node.evidence, EvidenceClass::Observed);
    assert_eq!(
        binary_node
            .attributes
            .get("sha256")
            .and_then(|value| value.as_str()),
        Some(expected_sha.as_str())
    );
    assert_eq!(
        binary_node
            .attributes
            .get("artifact_kind")
            .and_then(|value| value.as_str()),
        Some(expected_native_kind().as_str())
    );
    assert_eq!(report.ledger.binary_node_id, binary_node.id);

    let symbol_nodes: Vec<_> = snapshot
        .nodes
        .values()
        .filter(|node| node.kind == NodeKind::Symbol)
        .collect();
    assert_eq!(symbol_nodes.len(), 1, "expected one Symbol node");
    let symbol_node = symbol_nodes[0];
    assert_eq!(symbol_node.evidence, EvidenceClass::Inferred);
    assert_eq!(symbol_node.parents, vec![binary_node.id.clone()]);
    assert_eq!(
        symbol_node
            .attributes
            .get("status")
            .and_then(|value| value.as_str()),
        Some(report.decompilation.status.as_str())
    );
    assert_eq!(
        symbol_node
            .attributes
            .get("artifact_id")
            .and_then(|value| value.as_str()),
        report.decompilation.artifact_id.as_deref()
    );
    assert_eq!(report.ledger.symbol_node_id, symbol_node.id);
    assert_eq!(
        snapshot.head,
        report.ledger.ledger_head.clone().unwrap_or_default()
    );
    let verification = runtime.ledger.verify().expect("ledger verify");
    assert!(
        verification.valid,
        "ledger verification failed: {:?}",
        verification.issues
    );

    // Bus: the qat.re.analyzed frame carries the same identities.
    let raw = subscriber
        .try_recv()
        .expect("qat.re.analyzed must be published");
    let frame = qat_core_lib::mesh::decode_frame(&raw).expect("decode mesh frame");
    assert_eq!(frame.topic, "qat.re.analyzed");
    let payload: serde_json::Value =
        serde_json::from_slice(&frame.payload).expect("event payload JSON");
    assert_eq!(payload["schema"], "qat.re.analyzed.v1");
    assert_eq!(payload["binary_sha256"], expected_sha);
    assert_eq!(payload["binary_node_id"], report.ledger.binary_node_id);
    assert_eq!(payload["symbol_node_id"], report.ledger.symbol_node_id);
    assert_eq!(payload["status"], report.decompilation.status.as_str());
    assert_eq!(
        payload["artifact_id"].as_str(),
        report.decompilation.artifact_id.as_deref()
    );
}
