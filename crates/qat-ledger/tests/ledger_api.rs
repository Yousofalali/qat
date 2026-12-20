//! Public-API integration tests for appending, verifying, and replaying the
//! evidence ledger.

use std::collections::BTreeMap;
use std::sync::Arc;

use qat_ledger::{
    EdgeDraft, EvidenceClass, Ledger, LedgerError, LedgerRecord, NodeDraft, NodeKind, RecordType,
    Snapshot, GENESIS_HASH,
};

/// 2023-11-14T22:13:20Z in Unix microseconds; fixed so checkout tests are
/// deterministic.
const T0: i64 = 1_700_000_000_000_000;

fn host(ledger: &Ledger, label: &str, at: i64) -> qat_ledger::LedgerNode {
    ledger
        .append_node(
            NodeDraft::new(NodeKind::Host, label, EvidenceClass::Observed)
                .attribute("address", "10.0.0.5")
                .at(at),
        )
        .expect("append host")
}

fn unique_prefix(
    nodes: &[qat_ledger::LedgerNode],
    target: &qat_ledger::LedgerNode,
    other_ids: &[&str],
) -> String {
    for length in 1..=64 {
        let prefix = &target.id[..length];
        if nodes
            .iter()
            .filter(|node| node.id.starts_with(prefix))
            .count()
            == 1
            && !other_ids.iter().any(|id| id.starts_with(prefix))
        {
            return prefix.to_string();
        }
    }
    target.id.clone()
}

#[test]
fn all_node_kinds_round_trip_with_evidence_and_attributes() {
    let ledger = Ledger::in_memory().expect("in-memory ledger");
    let mut nodes = Vec::new();
    for (index, kind) in NodeKind::ALL.iter().copied().enumerate() {
        let evidence = if index % 2 == 0 {
            EvidenceClass::Observed
        } else {
            EvidenceClass::Inferred
        };
        let node = ledger
            .append_node(
                NodeDraft::new(kind, format!("{kind}-{index}"), evidence)
                    .attribute("index", index)
                    .attribute(
                        "nested",
                        serde_json::json!({"z": [1, 2, 3], "a": {"flag": true, "note": "é"}}),
                    )
                    .at(T0 + index as i64 * 1_000),
            )
            .expect("append node");
        assert_eq!(node.kind, kind);
        assert_eq!(node.sequence, index as u64 + 1);
        assert_eq!(node.id, node.blake3);
        assert_eq!(node.id.len(), 64);
        assert_eq!(node.sha256.len(), 64);
        assert_eq!(node.signature.len(), 128);
        assert_eq!(node.public_key, ledger.public_key_hex());
        assert_eq!(node.evidence, evidence);
        assert_eq!(node.created_at_us, T0 + index as i64 * 1_000);
        assert_eq!(
            node.attributes.get("index"),
            Some(&serde_json::json!(index))
        );
        assert!(node.parents.is_empty());
        nodes.push(node);
    }

    assert_eq!(NodeKind::ALL.len(), 11);
    assert_eq!(NodeKind::ALL[0], NodeKind::Host);
    assert_eq!(NodeKind::ALL[9], NodeKind::SkillArtifact);
    assert_eq!(NodeKind::ALL[10], NodeKind::OperatorDecision);
    assert_eq!(
        NodeKind::from_name("operator_decision"),
        Some(NodeKind::OperatorDecision)
    );
    assert_eq!(NodeKind::ALL[6].as_str(), "patch");
    assert_eq!(
        NodeKind::from_name("exploit_chain"),
        Some(NodeKind::ExploitChain)
    );
    assert_eq!(NodeKind::from_name("nope"), None);
    assert_eq!(EvidenceClass::Observed.as_str(), "observed");
    assert_eq!(
        serde_json::to_string(&EvidenceClass::Observed).expect("json"),
        "\"observed\""
    );
    assert_eq!(
        serde_json::to_string(&EvidenceClass::Inferred).expect("json"),
        "\"inferred\""
    );
    assert_eq!(
        serde_json::to_string(&NodeKind::ExploitChain).expect("json"),
        "\"exploit_chain\""
    );
    assert_eq!(
        serde_json::to_string(&NodeKind::SyscallEvent).expect("json"),
        "\"syscall_event\""
    );
    let round_tripped: EvidenceClass =
        serde_json::from_str("\"inferred\"").expect("deserialize evidence");
    assert_eq!(round_tripped, EvidenceClass::Inferred);

    let report = ledger.verify().expect("verify");
    assert!(report.valid, "issues: {:?}", report.issues);
    assert_eq!(report.records, 11);
    assert_eq!(report.head, nodes[10].id);
    assert!(report.issues.is_empty());

    assert_eq!(ledger.len().expect("len"), 11);
    assert!(!ledger.is_empty().expect("is_empty"));
    assert_eq!(ledger.head().expect("head"), Some(nodes[10].id.clone()));

    let snapshot = ledger.checkout("").expect("checkout head");
    assert_eq!(snapshot.record_count(), 11);
    assert_eq!(snapshot.node_count(), 11);
    assert_eq!(snapshot.edge_count(), 0);
    assert_eq!(snapshot.head, nodes[10].id);
    assert_eq!(snapshot.as_of_us, nodes[10].created_at_us);
    for node in &nodes {
        let included = snapshot.node(&node.id).expect("node in snapshot");
        assert_eq!(included, node);
        assert_eq!(snapshot.nodes[&node.id], *node);
    }
    for (index, record) in snapshot.records.iter().enumerate() {
        assert_eq!(record.sequence(), index as u64 + 1);
        assert_eq!(record.record_type(), RecordType::Node);
        assert!(record.edge().is_none());
        assert_eq!(record.node().expect("node record").id, nodes[index].id);
        assert_eq!(record.id(), nodes[index].id);
    }
    assert_eq!(
        snapshot.records[0].prev_hash(),
        GENESIS_HASH,
        "first record must link to genesis"
    );
    for pair in snapshot.records.windows(2) {
        assert_eq!(pair[1].prev_hash(), pair[0].id());
    }

    // Public structs survive a JSON round trip unchanged.
    for node in &nodes {
        let text = serde_json::to_string(node).expect("serialize node");
        let parsed: qat_ledger::LedgerNode = serde_json::from_str(&text).expect("parse node");
        assert_eq!(&parsed, node);
    }
    let snapshot_text = serde_json::to_string(&snapshot).expect("serialize snapshot");
    let parsed_snapshot: Snapshot = serde_json::from_str(&snapshot_text).expect("parse snapshot");
    assert_eq!(parsed_snapshot, snapshot);
}

#[test]
fn parent_dag_and_edges_are_resolved_stored_and_verified() {
    let ledger = Ledger::in_memory().expect("ledger");
    let host = host(&ledger, "web-01", T0);
    let service = ledger
        .append_node(
            NodeDraft::new(NodeKind::Service, "sshd", EvidenceClass::Observed)
                // Parents may be given as a unique prefix; the stored value is the full id.
                .parent(&host.id[..10])
                .parent(&host.id)
                .attribute("port", 22)
                .at(T0 + 1_000),
        )
        .expect("append service");
    let vulnerability = ledger
        .append_node(
            NodeDraft::new(
                NodeKind::Vulnerability,
                "CVE-2026-0042",
                EvidenceClass::Inferred,
            )
            .parent(&host.id)
            .at(T0 + 2_000),
        )
        .expect("append vulnerability");

    assert_eq!(
        service.parents,
        vec![host.id.clone()],
        "duplicates collapse"
    );
    assert_eq!(vulnerability.parents, vec![host.id.clone()]);

    let runs_on = ledger
        .append_edge(
            EdgeDraft::new(
                &service.id[..12],
                &host.id,
                "runs_on",
                EvidenceClass::Observed,
            )
            .at(T0 + 3_000),
        )
        .expect("edge runs_on");
    let affects = ledger
        .append_edge(
            EdgeDraft::new(
                &vulnerability.id,
                &service.id,
                "affects",
                EvidenceClass::Inferred,
            )
            .at(T0 + 4_000),
        )
        .expect("edge affects");
    assert_eq!(runs_on.from, service.id);
    assert_eq!(runs_on.to, host.id);
    assert_eq!(affects.from, vulnerability.id);
    assert_eq!(affects.to, service.id);
    assert_eq!(runs_on.sequence, 4);
    assert_eq!(affects.sequence, 5);
    assert_eq!(runs_on.id, runs_on.blake3);
    assert_eq!(runs_on.signature.len(), 128);

    let report = ledger.verify().expect("verify");
    assert!(report.valid, "issues: {:?}", report.issues);
    assert_eq!(report.records, 5);

    let snapshot = ledger.checkout("").expect("checkout");
    assert_eq!(snapshot.node_count(), 3);
    assert_eq!(snapshot.edge_count(), 2);
    assert_eq!(snapshot.records.len(), 5);
    assert_eq!(snapshot.records[0].record_type(), RecordType::Node);
    assert_eq!(snapshot.records[3].record_type(), RecordType::Edge);
    assert_eq!(
        snapshot.records[3].edge().expect("edge").relation,
        "runs_on"
    );
    assert_eq!(snapshot.edge(&runs_on.id), Some(&runs_on));
    assert_eq!(snapshot.edge(&affects.id), Some(&affects));
    assert!(snapshot.nodes.contains_key(&vulnerability.id));
    assert!(!snapshot.nodes.contains_key(&runs_on.id));
    assert!(!snapshot.edges.contains_key(&host.id));

    // Parent references only accept earlier nodes, and a missing/edge id fails.
    let missing = "ab".repeat(32);
    let error = ledger
        .append_node(
            NodeDraft::new(NodeKind::Symbol, "x", EvidenceClass::Observed).parent(&missing),
        )
        .expect_err("missing parent");
    assert!(matches!(error, LedgerError::NodeNotFound(reference) if reference == missing));

    let error = ledger
        .append_node(
            NodeDraft::new(NodeKind::Symbol, "x", EvidenceClass::Observed).parent(&runs_on.id),
        )
        .expect_err("edge id is not a node");
    assert!(matches!(error, LedgerError::NodeNotFound(_)));

    let error = ledger
        .append_edge(EdgeDraft::new(
            &host.id,
            &missing,
            "connects",
            EvidenceClass::Observed,
        ))
        .expect_err("missing edge endpoint");
    assert!(matches!(error, LedgerError::NodeNotFound(_)));

    let error = ledger
        .append_node(NodeDraft::new(
            NodeKind::Symbol,
            "   ",
            EvidenceClass::Observed,
        ))
        .expect_err("empty label");
    assert!(matches!(error, LedgerError::InvalidDraft(_)));

    let error = ledger
        .append_edge(EdgeDraft::new(
            &host.id,
            &service.id,
            "  ",
            EvidenceClass::Observed,
        ))
        .expect_err("empty relation");
    assert!(matches!(error, LedgerError::InvalidDraft(_)));

    assert_eq!(
        ledger.len().expect("len"),
        5,
        "rejected drafts must not append"
    );
    assert!(ledger.verify().expect("verify").valid);

    // The DAG is carried in snapshots and proofs exactly as stored.
    let earlier = ledger.checkout(&service.id).expect("checkout at service");
    assert_eq!(earlier.node_count(), 2);
    assert_eq!(earlier.nodes[&service.id].parents, vec![host.id.clone()]);
    assert_eq!(earlier.edge_count(), 0);
}

#[test]
fn checkout_accepts_hashes_prefixes_timestamps_rfc3339_and_empty_head() {
    let ledger = Ledger::in_memory().expect("ledger");
    let first = host(&ledger, "host-a", T0);
    let second = ledger
        .append_node(
            NodeDraft::new(NodeKind::Service, "svc-b", EvidenceClass::Observed).at(T0 + 1_000_000),
        )
        .expect("second");
    let edge = ledger
        .append_edge(
            EdgeDraft::new(&second.id, &first.id, "runs_on", EvidenceClass::Inferred)
                .at(T0 + 2_500_000),
        )
        .expect("edge");
    let third = host(&ledger, "host-c", T0 + 5_000_000);

    // Empty target and a full head id select the same snapshot.
    let head = ledger.checkout("").expect("empty target");
    let head_by_id = ledger.checkout(&third.id).expect("head id");
    assert_eq!(head, head_by_id);
    assert_eq!(head.head, third.id);
    assert_eq!(head.as_of_us, T0 + 5_000_000);
    assert_eq!(head.record_count(), 4);
    assert_eq!(ledger.checkout("   ").expect("whitespace"), head);

    // Full id, unique prefix (any case), and explicit selectors.
    // Prefixes are resolved against every record id, including the edge.
    let at_first = ledger.checkout(&first.id).expect("first id");
    assert_eq!(at_first.record_count(), 1);
    assert_eq!(at_first.head, first.id);
    assert_eq!(at_first.as_of_us, T0);
    let early_nodes = [first.clone(), second.clone(), third.clone()];
    let first_prefix = unique_prefix(&early_nodes, &first, &[edge.id.as_str()]);
    for selector in [
        format!("id:{}", first.id),
        format!("blake3:{}", first_prefix),
        first_prefix.clone(),
        first_prefix.to_ascii_uppercase(),
    ] {
        assert_eq!(
            ledger.checkout(&selector).expect("selector"),
            at_first,
            "selector {selector}"
        );
    }

    let second_prefix = unique_prefix(&early_nodes, &second, &[edge.id.as_str()]);
    let at_second = ledger.checkout(&second_prefix).expect("second prefix");
    assert_eq!(at_second.record_count(), 2);
    assert_eq!(at_second.head, second.id);

    let at_edge = ledger.checkout(&edge.id).expect("edge id");
    assert_eq!(at_edge.record_count(), 3);
    assert_eq!(at_edge.head, edge.id);
    assert_eq!(at_edge.edge_count(), 1);

    // Numeric microsecond timestamps.
    let between = ledger
        .checkout(&(T0 + 1_500_000).to_string())
        .expect("numeric between");
    assert_eq!(between.record_count(), 2);
    assert_eq!(between.head, second.id);
    assert_eq!(between.as_of_us, T0 + 1_500_000);

    let at_edge_ts = ledger
        .checkout(&(T0 + 2_500_000).to_string())
        .expect("numeric at edge");
    assert_eq!(at_edge_ts.head, edge.id);

    // RFC 3339 timestamps, with Z and with an explicit offset, plus fractional seconds.
    let rfc = ledger.checkout("2023-11-14T22:13:21Z").expect("rfc3339");
    assert_eq!(rfc.record_count(), 2);
    assert_eq!(rfc.head, second.id);
    assert_eq!(rfc.as_of_us, T0 + 1_000_000);
    let offset = ledger
        .checkout("2023-11-15T01:13:21+03:00")
        .expect("rfc3339 offset");
    assert_eq!(offset, rfc);
    let fractional = ledger
        .checkout("2023-11-14T22:13:22.500000Z")
        .expect("rfc3339 fractional");
    assert_eq!(fractional.head, edge.id);
    assert_eq!(fractional.as_of_us, T0 + 2_500_000);

    // Before the first record and after the last one.
    let before = ledger
        .checkout("2023-11-14T22:13:19Z")
        .expect("before first");
    assert!(before.is_empty());
    assert_eq!(before.head, "");
    assert_eq!(before.as_of_us, T0 - 1_000_000);
    assert!(before.nodes.is_empty() && before.edges.is_empty());
    let future = ledger
        .checkout(&(T0 + 100_000_000).to_string())
        .expect("future");
    assert_eq!(future.head, head.head);
    assert_eq!(future.records, head.records);
    assert_eq!(future.nodes, head.nodes);
    assert_eq!(future.edges, head.edges);
    assert_eq!(future.as_of_us, T0 + 100_000_000);

    // Unknown, malformed, and ambiguous selectors are errors, never guesses.
    assert!(matches!(
        ledger
            .checkout("deadbeefdeadbeef")
            .expect_err("unknown hash"),
        LedgerError::CheckoutNotFound(_)
    ));
    assert!(matches!(
        ledger.checkout("not-a-selector").expect_err("garbage"),
        LedgerError::InvalidCheckoutTarget(_)
    ));
    assert!(matches!(
        ledger.checkout("id:xyz").expect_err("bad explicit hex"),
        LedgerError::InvalidCheckoutTarget(_)
    ));

    // Grow the chain until two record ids share a first hex character
    // (guaranteed by the pigeonhole principle with 17+ records) and check the
    // ambiguity error.
    let mut all_nodes = vec![first.clone(), second.clone(), third.clone()];
    let mut timestamp = T0 + 6_000_000;
    while all_nodes.len() < 20 {
        all_nodes.push(host(
            &ledger,
            &format!("filler-{}", all_nodes.len()),
            timestamp,
        ));
        timestamp += 1_000;
    }
    // Checkout ambiguity is resolved against every record id, including the
    // edge. Counting only node ids made this assertion fail whenever the
    // random edge id shared the colliding first hex character.
    let mut record_ids: Vec<String> = all_nodes.iter().map(|node| node.id.clone()).collect();
    record_ids.push(edge.id.clone());
    let mut buckets: BTreeMap<char, Vec<String>> = BTreeMap::new();
    for id in &record_ids {
        buckets
            .entry(id.chars().next().expect("id char"))
            .or_default()
            .push(id.clone());
    }
    let (prefix, ids) = buckets
        .iter()
        .find(|(_, ids)| ids.len() > 1)
        .map(|(prefix, ids)| (prefix.to_string(), ids.clone()))
        .expect("colliding first hex character");
    match ledger.checkout(&prefix).expect_err("ambiguous prefix") {
        LedgerError::AmbiguousCheckout { candidates, target } => {
            assert_eq!(target, prefix);
            assert_eq!(candidates.len(), ids.len());
            for id in &ids {
                assert!(candidates.contains(id));
            }
        }
        other => panic!("unexpected error: {other}"),
    }

    // A shortest-unique prefix still resolves after the chain grew. Ambiguity
    // is resolved against every record id in the ledger, including the edge
    // appended above (which is not a `LedgerNode` and so is not in
    // `all_nodes`). Omitting it made this test depend on whether the random
    // edge prefix happened to collide with a node prefix.
    let unique = unique_prefix(&all_nodes, &first, &[edge.id.as_str()]);
    let via_prefix = ledger.checkout(&unique).expect("unique prefix");
    assert_eq!(via_prefix.record_count(), 1);
    assert_eq!(via_prefix.head, first.id);
    assert!(ledger.verify().expect("verify").valid);
}

#[test]
fn time_travel_replay_is_deterministic_and_survives_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ledger.sqlite3");

    let ledger = Ledger::open(&db_path).expect("open");
    let root = ledger
        .append_node(
            NodeDraft::new(NodeKind::Host, "root", EvidenceClass::Observed)
                .attribute("zone", "dmz")
                .at(T0),
        )
        .expect("root");
    let binary = ledger
        .append_node(
            NodeDraft::new(NodeKind::Binary, "/usr/sbin/sshd", EvidenceClass::Observed)
                .parent(&root.id)
                .attribute("sha256", "ab".repeat(32))
                .at(T0 + 1_000),
        )
        .expect("binary");
    let edge = ledger
        .append_edge(
            EdgeDraft::new(&binary.id, &root.id, "hosted_on", EvidenceClass::Observed)
                .at(T0 + 2_000),
        )
        .expect("edge");
    let snapshot_at_edge = ledger.checkout("").expect("snapshot at edge");
    let snapshot_between = ledger
        .checkout(&(T0 + 1_500).to_string())
        .expect("snapshot between");
    let snapshot_root = ledger.checkout(&root.id).expect("snapshot root");
    let proof_at_edge = ledger.export_sijill("").expect("proof at edge");
    let public_key = ledger.public_key_hex();

    // Append more history after the saved snapshots were taken.
    let late = ledger
        .append_node(
            NodeDraft::new(NodeKind::Patch, "patch-1", EvidenceClass::Inferred)
                .parent(&binary.id)
                .at(T0 + 9_000),
        )
        .expect("late");
    assert_eq!(late.sequence, 4);
    assert_eq!(edge.sequence, 3);

    // Time travel returns the identical earlier state, never the new record.
    assert_eq!(
        ledger.checkout(&edge.id).expect("recheckout"),
        snapshot_at_edge
    );
    assert_eq!(
        ledger
            .checkout(&(T0 + 1_500).to_string())
            .expect("recheckout between"),
        snapshot_between
    );
    assert_eq!(
        ledger.checkout(&root.id).expect("recheckout root"),
        snapshot_root
    );
    assert_eq!(snapshot_at_edge.record_count(), 3);
    assert_eq!(snapshot_between.record_count(), 2);
    assert_eq!(snapshot_between.head, binary.id);
    assert_eq!(snapshot_between.as_of_us, T0 + 1_500);
    assert_eq!(snapshot_at_edge.record_count(), 3);
    assert_eq!(snapshot_at_edge.node_count(), 2);
    assert_eq!(snapshot_at_edge.edge_count(), 1);
    assert_eq!(snapshot_at_edge.records[2].id(), edge.id);
    assert!(ledger
        .checkout("")
        .expect("head after late")
        .nodes
        .contains_key(&late.id));

    drop(ledger);

    // Reopen: same key, same ids, same replay, same proof snapshot.
    let reopened = Ledger::open(&db_path).expect("reopen");
    assert_eq!(reopened.public_key_hex(), public_key);
    assert_eq!(reopened.head().expect("head"), Some(late.id.clone()));
    assert_eq!(reopened.len().expect("len"), 4);
    let report = reopened.verify().expect("verify reopened");
    assert!(report.valid, "issues: {:?}", report.issues);
    assert_eq!(report.head, late.id);
    assert_eq!(
        reopened.checkout(&edge.id).expect("replay"),
        snapshot_at_edge
    );
    assert_eq!(
        reopened
            .checkout(&(T0 + 1_500).to_string())
            .expect("replay between"),
        snapshot_between
    );
    assert_eq!(
        reopened.checkout("").expect("head replay").record_count(),
        4
    );

    let proof_after_reopen = reopened
        .export_sijill(&edge.id)
        .expect("proof after reopen");
    proof_after_reopen
        .verify_self_consistency()
        .expect("proof verifies");
    proof_after_reopen
        .verify_with_public_key(&reopened.public_key_hex())
        .expect("pinned proof verifies");
    assert_eq!(proof_after_reopen.snapshot, proof_at_edge.snapshot);
    assert_eq!(proof_at_edge.snapshot, snapshot_at_edge);

    // Deterministic sequence replay: order, sequences, links and timestamps are stable.
    let replay = reopened.checkout("").expect("full replay");
    for (index, record) in replay.records.iter().enumerate() {
        assert_eq!(record.sequence(), index as u64 + 1);
    }
    let ids_first: Vec<&str> = snapshot_at_edge
        .records
        .iter()
        .map(LedgerRecord::id)
        .collect();
    let replay_at_edge = reopened.checkout(&edge.id).expect("replay at edge");
    let ids_again: Vec<&str> = replay_at_edge
        .records
        .iter()
        .map(LedgerRecord::id)
        .collect();
    assert_eq!(ids_first, ids_again);

    // Appending after reopen continues the same chain and keeps monotonic time.
    let tail = reopened
        .append_node(
            NodeDraft::new(NodeKind::SkillArtifact, "skill-a", EvidenceClass::Inferred)
                .at(T0 + 10_000),
        )
        .expect("append after reopen");
    assert_eq!(tail.sequence, 5);
    assert_eq!(tail.public_key, public_key);
    assert_eq!(reopened.verify().expect("verify after append").records, 5);
}

#[test]
fn concurrent_appends_produce_one_valid_chain() {
    let ledger = Arc::new(Ledger::in_memory().expect("ledger"));
    let root = host(&ledger, "shared-root", T0);
    let mut handles = Vec::new();
    for worker in 0..8u32 {
        let ledger = Arc::clone(&ledger);
        let root_id = root.id.clone();
        handles.push(std::thread::spawn(move || {
            let mut ids = Vec::new();
            for item in 0..5u32 {
                let node = ledger
                    .append_node(
                        NodeDraft::new(
                            NodeKind::SkillArtifact,
                            format!("w{worker}-i{item}"),
                            EvidenceClass::Observed,
                        )
                        .parent(root_id.clone())
                        .attribute("worker", worker)
                        .attribute("item", item),
                    )
                    .expect("concurrent append");
                ids.push(node.id);
            }
            ids
        }));
    }
    let mut appended = Vec::new();
    for handle in handles {
        appended.extend(handle.join().expect("worker thread"));
    }
    assert_eq!(appended.len(), 40);
    assert_eq!(ledger.len().expect("len"), 41);

    let report = ledger.verify().expect("verify");
    assert!(report.valid, "issues: {:?}", report.issues);
    assert_eq!(report.records, 41);

    let snapshot = ledger.checkout("").expect("checkout");
    let mut sequences: Vec<u64> = snapshot
        .records
        .iter()
        .map(LedgerRecord::sequence)
        .collect();
    sequences.sort_unstable();
    assert_eq!(sequences, (1..=41).collect::<Vec<u64>>());
    let mut seen = std::collections::BTreeSet::new();
    for id in &appended {
        assert!(seen.insert(id.clone()), "duplicate id {id}");
        assert!(snapshot.nodes.contains_key(id));
    }
    for pair in snapshot.records.windows(2) {
        assert!(pair[1].created_at_us() >= pair[0].created_at_us());
        assert_eq!(pair[1].prev_hash(), pair[0].id());
    }
    assert_eq!(snapshot.records[0].prev_hash(), GENESIS_HASH);
}

#[test]
fn in_memory_ledgers_are_isolated_and_ephemeral() {
    let first = Ledger::in_memory().expect("first");
    let second = Ledger::in_memory().expect("second");
    assert_ne!(first.public_key_hex(), second.public_key_hex());
    assert!(first.key_path().is_none());
    assert!(first.db_path().is_none());
    assert_eq!(first.head().expect("head"), None);
    assert!(first.checkout("").expect("checkout").is_empty());

    let node = host(&first, "only-in-first", T0);
    assert_eq!(first.len().expect("len"), 1);
    assert_eq!(second.len().expect("len"), 0);
    assert!(second.verify().expect("second verify").valid);
    assert!(second.checkout(&node.id).is_err());

    // `Ledger::open(":memory:")` follows the same ephemeral path.
    let via_open = Ledger::open(":memory:").expect("open memory");
    assert!(via_open.key_path().is_none());
    assert!(via_open.db_path().is_none());
    assert!(via_open.verify().expect("verify").valid);
}

#[test]
fn rkyv_round_trip_and_public_codec_reject_malformed_bodies() {
    use qat_ledger::{
        decode_record_body, encode_record_body, BodyPayload, RecordBody, BODY_VERSION,
    };

    let body = RecordBody {
        version: BODY_VERSION,
        sequence: 9,
        created_at_us: T0,
        prev_hash: "11".repeat(32),
        public_key: "22".repeat(32),
        payload: BodyPayload::Node {
            kind: NodeKind::SyscallEvent,
            label: "execve".to_string(),
            attributes_json: r#"{"pid":4242,"path":"/usr/bin/curl"}"#.to_string(),
            evidence: EvidenceClass::Observed,
            parents: vec!["33".repeat(32)],
        },
    };
    let encoded = encode_record_body(&body).expect("encode");
    assert!(!encoded.is_empty());
    assert_eq!(decode_record_body(&encoded).expect("decode"), body);
    let again = encode_record_body(&decode_record_body(&encoded).expect("decode again"))
        .expect("re-encode");
    assert_eq!(again, encoded, "rkyv encoding is deterministic");

    let edge_body = RecordBody {
        version: BODY_VERSION,
        sequence: 10,
        created_at_us: T0 + 1,
        prev_hash: "44".repeat(32),
        public_key: "22".repeat(32),
        payload: BodyPayload::Edge {
            from: "55".repeat(32),
            to: "66".repeat(32),
            relation: "spawns".to_string(),
            evidence: EvidenceClass::Inferred,
        },
    };
    let encoded_edge = encode_record_body(&edge_body).expect("encode edge");
    assert_eq!(
        decode_record_body(&encoded_edge).expect("decode edge"),
        edge_body
    );

    assert!(decode_record_body(&[]).is_err());
    assert!(decode_record_body(&encoded[..encoded.len() / 2]).is_err());
    assert!(decode_record_body(&[0xffu8; 64]).is_err());

    let mut unknown_version = body.clone();
    unknown_version.version = BODY_VERSION + 1;
    let encoded_unknown = encode_record_body(&unknown_version).expect("encode unknown");
    assert!(decode_record_body(&encoded_unknown).is_err());
}
