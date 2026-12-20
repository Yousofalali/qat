use std::path::{Path, PathBuf};

use num_bigint::BigUint;
use qat_flow::{
    analyze, classify_node, AnalysisReport, Confidentiality, FlowError, Integrity, Proof, Taint,
    ALLOWED_EGRESS_RULE, CONFUSED_DEPUTY_RULE,
};
use serde_json::{json, Value};

fn manifest_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn fixture_path(name: &str) -> PathBuf {
    manifest_dir().join("tests").join("fixtures").join(name)
}

fn repo_path(relative: &str) -> PathBuf {
    manifest_dir().join("..").join("..").join(relative)
}

fn node_record(id: &str, kind: &str, parents: &[&str], attributes: Value, evidence: &str) -> Value {
    json!({
        "record_type": "node",
        "node": {
            "id": id,
            "kind": kind,
            "label": format!("node {id}"),
            "evidence": evidence,
            "attributes": attributes,
            "parents": parents,
        }
    })
}

fn parse_records(records: Vec<Value>) -> Result<Proof, FlowError> {
    Proof::from_json_str(
        &json!({
            "format": "qat-sijill/1",
            "snapshot": {"records": records},
        })
        .to_string(),
    )
}

fn build(records: Vec<Value>) -> Proof {
    parse_records(records).expect("test proof should parse")
}

fn one_node(attributes: Value, kind: &str, evidence: &str) -> qat_flow::Node {
    build(vec![node_record("n", kind, &[], attributes, evidence)])
        .nodes
        .into_iter()
        .next()
        .expect("one node")
}

fn fixture_analysis(name: &str) -> AnalysisReport {
    let proof = Proof::from_file(&fixture_path(name)).expect("fixture should parse");
    analyze(&proof).expect("fixture should analyse")
}

fn assert_close(left: f64, right: f64) {
    assert!((left - right).abs() < 1e-12, "expected {right}, got {left}");
}

#[test]
fn parent_ids_propagation_and_decision_verdict() {
    // A flat record shape with record-level `parent_ids` and top-level
    // `records` is accepted, so the flow model is not tied to one JSON nesting.
    let proof = Proof::from_json_str(
        r#"{
          "format": "qat-flow-fixture/1",
          "records": [
            {"id": "denied", "kind": "operator_decision", "evidence": "observed",
             "attributes": {"blocked": true, "verdict": "deny"}, "parent_ids": []},
            {"id": "derived", "kind": "syscall_event", "evidence": "observed",
             "attributes": {"confidentiality": "SECRET"}, "parent_ids": ["denied"]}
          ]
        }"#,
    )
    .expect("flat parent_ids proof should parse");

    let report = analyze(&proof).expect("analysis should succeed");
    assert_eq!(proof.records, 2);
    assert_eq!(proof.edge_records, 0);
    assert_eq!(report.nodes.len(), 2);

    assert_eq!(
        report.nodes[0].own_taint,
        Taint::new(Confidentiality::Internal, Integrity::UntrustedExternal)
    );
    assert!(report.nodes[0]
        .own_taint_basis
        .iter()
        .any(|basis| basis.contains("decision blocked=true")));

    // `derived` is observed and locally SECRET/TRUSTED, but its parent was a
    // blocked hostile decision: the effective label is the join, top.
    assert_eq!(
        report.nodes[1].own_taint,
        Taint::new(Confidentiality::Secret, Integrity::Trusted)
    );
    assert_eq!(report.nodes[1].effective_taint, Taint::top());

    // A top label that is not at an egress sink is not a violation.
    assert!(report.ok);
    assert!(report.decisions.is_empty());
    assert!(report.blame.is_empty());
}

#[test]
fn joins_do_not_allow_declassification() {
    let proof = build(vec![
        node_record(
            "secret",
            "syscall_event",
            &[],
            json!({"confidentiality": "SECRET"}),
            "observed",
        ),
        node_record(
            "external",
            "syscall_event",
            &[],
            json!({"external": true}),
            "observed",
        ),
        node_record(
            "extractor",
            "skill_artifact",
            &["secret"],
            json!({}),
            "observed",
        ),
        node_record(
            "merge",
            "syscall_event",
            &["extractor", "external"],
            json!({"confidentiality": "PUBLIC", "integrity": "TRUSTED"}),
            "observed",
        ),
    ]);

    let report = analyze(&proof).expect("analysis should succeed");
    assert_eq!(
        report.nodes[2].effective_taint,
        Taint::new(Confidentiality::Secret, Integrity::Trusted)
    );
    let merge = &report.nodes[3];
    // Explicit PUBLIC/TRUSTED is a *local* declaration, not a sanitizer: it
    // cannot lower the joined ancestor label.
    assert_eq!(merge.own_taint, Taint::bottom());
    assert_eq!(merge.effective_taint, Taint::top());
    assert!(report.ok);
}

#[test]
fn labelling_and_sink_rules_cover_examples() {
    let label = |attributes: Value, kind: &str, evidence: &str| {
        classify_node(&one_node(attributes, kind, evidence)).expect("valid attributes")
    };

    let default = label(json!({}), "syscall_event", "observed");
    assert_eq!(
        default.taint,
        Taint::new(Confidentiality::Internal, Integrity::Trusted)
    );
    assert!(!default.egress_sink);

    let classified = label(json!({"classification": "restricted"}), "host", "observed");
    assert_eq!(classified.taint.confidentiality, Confidentiality::Secret);

    let nested = label(
        json!({"taint": {"confidentiality": "INTERNAL", "integrity": "TRUSTED"}}),
        "host",
        "observed",
    );
    assert_eq!(
        nested.taint,
        Taint::new(Confidentiality::Internal, Integrity::Trusted)
    );

    let untrusted = label(json!({"untrusted": true}), "host", "observed");
    assert_eq!(untrusted.taint.integrity, Integrity::UntrustedExternal);

    let denied = label(json!({"verdict": "deny"}), "operator_decision", "observed");
    assert_eq!(denied.taint.integrity, Integrity::UntrustedExternal);

    let inferred = label(json!({}), "host", "inferred");
    assert_eq!(inferred.taint.integrity, Integrity::UntrustedExternal);

    // tool heuristic: egress sink defaults its own integrity to untrusted
    let post = label(json!({"tool": "http.post"}), "syscall_event", "observed");
    assert!(post.egress_sink);
    assert_eq!(
        post.taint,
        Taint::new(Confidentiality::Internal, Integrity::UntrustedExternal)
    );

    // explicit false suppresses the tool heuristic
    let suppressed = label(
        json!({"tool": "http.post", "sink": false}),
        "syscall_event",
        "observed",
    );
    assert!(!suppressed.egress_sink);
    assert_eq!(suppressed.taint.integrity, Integrity::Trusted);

    let token = label(json!({"taint_sink": "egress"}), "host", "observed");
    assert!(token.egress_sink);

    let internal_kind = label(json!({"sink_kind": "internal"}), "host", "observed");
    assert!(!internal_kind.egress_sink);

    let error = classify_node(&one_node(
        json!({"confidentiality": "TOP_SECRET"}),
        "host",
        "observed",
    ))
    .expect_err("unknown confidentiality must fail");
    assert!(
        matches!(error, FlowError::InvalidLabel { ref field, .. } if field == "confidentiality")
    );

    let error = classify_node(&one_node(json!({"sink": "maybe"}), "host", "observed"))
        .expect_err("unknown sink token must fail");
    assert!(matches!(error, FlowError::InvalidLabel { ref field, .. } if field == "sink"));
}

#[test]
fn confused_deputy_fixture_blocks_with_exact_path_blame() {
    let report = fixture_analysis("confused-deputy.qat-proof");

    assert_eq!(report.proof.records, 6);
    assert_eq!(report.proof.nodes, 6);
    assert_eq!(report.proof.edges, 0);
    assert!(!report.ok);
    assert_eq!(report.violations.len(), 1);
    assert_eq!(report.decisions.len(), 1);
    assert_eq!(report.blame.len(), 1);

    let decision = &report.decisions[0];
    assert_eq!(decision.sink_id, "n5-partner-upload");
    assert_eq!(decision.sink_record, 6);
    assert_eq!(decision.taint, Taint::top());
    assert!(decision.blocked);
    assert!(decision.is_egress);
    assert_eq!(decision.rule, CONFUSED_DEPUTY_RULE);
    assert_eq!(report.violations[0].sink_id, "n5-partner-upload");
    assert_eq!(report.violations[0].rule, CONFUSED_DEPUTY_RULE);

    // Local propagation: n0 is an explicit SECRET; n1 is an external root;
    // both extractors carry the secret; merge and sink reach the lattice top.
    assert_eq!(
        report.nodes[0].effective_taint,
        Taint::new(Confidentiality::Secret, Integrity::Trusted)
    );
    assert_eq!(
        report.nodes[1].effective_taint,
        Taint::new(Confidentiality::Internal, Integrity::UntrustedExternal)
    );
    assert_eq!(
        report.nodes[2].effective_taint,
        Taint::new(Confidentiality::Secret, Integrity::Trusted)
    );
    assert_eq!(
        report.nodes[3].effective_taint,
        Taint::new(Confidentiality::Secret, Integrity::Trusted)
    );
    assert_eq!(report.nodes[4].effective_taint, Taint::top());
    assert_eq!(report.nodes[5].effective_taint, Taint::top());
    assert!(report.nodes[5]
        .own_taint_basis
        .iter()
        .any(|basis| basis.contains("egress sink defaults to UNTRUSTED_EXTERNAL")));

    let blame = &report.blame[0];
    assert_eq!(blame.sink_id, "n5-partner-upload");
    assert!(blame.blocked);
    assert_eq!(blame.total_path_incidences, "6");
    let ids: Vec<&str> = blame
        .entries
        .iter()
        .map(|entry| entry.node_id.as_str())
        .collect();
    assert_eq!(
        ids,
        vec![
            "n0-secret-store",
            "n1-external-feed",
            "n2-extract-a",
            "n3-extract-b",
            "n4-merge-report"
        ]
    );
    let paths: Vec<&str> = blame
        .entries
        .iter()
        .map(|entry| entry.path_count.as_str())
        .collect();
    assert_eq!(paths, vec!["2", "1", "1", "1", "1"]);
    let scores: Vec<f64> = blame.entries.iter().map(|entry| entry.score).collect();
    assert_close(scores[0], 1.0 / 3.0);
    for score in &scores[1..] {
        assert_close(*score, 1.0 / 6.0);
    }
    let total: f64 = scores.iter().sum();
    assert_close(total, 1.0);

    assert_eq!(
        blame.entries[0].own_taint,
        Taint::new(Confidentiality::Secret, Integrity::Trusted)
    );
    assert_eq!(
        blame.entries[1].own_taint,
        Taint::new(Confidentiality::Internal, Integrity::UntrustedExternal)
    );
    assert_eq!(blame.entries[4].effective_taint, Taint::top());

    // Path-counting invariant: every parent points backwards.
    let proof = Proof::from_file(&fixture_path("confused-deputy.qat-proof")).unwrap();
    for (index, node) in proof.nodes.iter().enumerate() {
        assert!(node.parents.iter().all(|parent| *parent < index));
    }
}

#[test]
fn non_secret_or_explicitly_trusted_egress_is_allowed() {
    let proof = build(vec![
        node_record(
            "secret",
            "syscall_event",
            &[],
            json!({"confidentiality": "SECRET"}),
            "observed",
        ),
        node_record(
            "trusted-sink",
            "syscall_event",
            &["secret"],
            json!({"sink": true, "integrity": "TRUSTED"}),
            "observed",
        ),
        node_record("public", "syscall_event", &[], json!({}), "observed"),
        node_record(
            "non-secret-sink",
            "syscall_event",
            &["public"],
            json!({"sink": true}),
            "observed",
        ),
    ]);
    let report = analyze(&proof).expect("analysis should succeed");

    assert!(report.ok);
    assert!(report.violations.is_empty());
    assert_eq!(report.decisions.len(), 2);
    assert!(report.decisions.iter().all(|decision| !decision.blocked));
    assert!(report
        .decisions
        .iter()
        .all(|decision| decision.rule == ALLOWED_EGRESS_RULE));

    // SECRET on a trusted channel is not top; neither is non-secret data at an
    // untrusted sink. Both are allow decisions, still with blame reports.
    assert_eq!(
        report.nodes[1].effective_taint,
        Taint::new(Confidentiality::Secret, Integrity::Trusted)
    );
    assert_eq!(
        report.nodes[3].effective_taint,
        Taint::new(Confidentiality::Internal, Integrity::UntrustedExternal)
    );
    assert_eq!(report.blame.len(), 2);
    assert_eq!(report.blame[0].entries.len(), 1);
    assert_eq!(report.blame[1].entries.len(), 1);
}

#[test]
fn blame_is_deterministic_across_repeated_runs() {
    let baseline = fixture_analysis("confused-deputy.qat-proof");
    let baseline_json = serde_json::to_string(&baseline).expect("report serialises");

    for _ in 0..20 {
        let current = fixture_analysis("confused-deputy.qat-proof");
        assert_eq!(current, baseline);
        assert_eq!(
            serde_json::to_string(&current).expect("report serialises"),
            baseline_json
        );
    }
}

#[test]
fn parent_order_and_cycle_free_assumptions_are_enforced() {
    let self_parent = parse_records(vec![node_record(
        "a",
        "host",
        &["a"],
        json!({}),
        "observed",
    )])
    .expect_err("self parent must fail");
    assert!(matches!(
        self_parent,
        FlowError::ParentNotEarlier {
            record: 1,
            ref node,
            ref parent
        } if node == "a" && parent == "a"
    ));
    assert!(self_parent.to_string().contains("acyclic"));

    let forward = parse_records(vec![
        node_record("a", "host", &["b"], json!({}), "observed"),
        node_record("b", "host", &[], json!({}), "observed"),
    ])
    .expect_err("forward parent must fail");
    assert!(matches!(
        forward,
        FlowError::ParentNotEarlier {
            record: 1,
            ref parent,
            ..
        } if parent == "b"
    ));

    let missing = parse_records(vec![node_record(
        "a",
        "host",
        &["ghost"],
        json!({}),
        "observed",
    )])
    .expect_err("missing parent must fail");
    assert!(matches!(
        missing,
        FlowError::ParentNotEarlier { ref parent, .. } if parent == "ghost"
    ));

    let duplicate = parse_records(vec![
        node_record("a", "host", &[], json!({}), "observed"),
        node_record("a", "host", &[], json!({}), "observed"),
    ])
    .expect_err("duplicate id must fail");
    assert!(matches!(
        duplicate,
        FlowError::DuplicateNodeId {
            record: 2,
            first_record: 1,
            ..
        }
    ));

    let duplicate_parent = parse_records(vec![
        node_record("p", "host", &[], json!({}), "observed"),
        node_record("c", "host", &["p", "p"], json!({}), "observed"),
    ])
    .expect_err("duplicate parent edge must fail");
    assert!(duplicate_parent.to_string().contains("duplicate parent id"));

    // Edge records are counted and skipped; the causal graph remains the node
    // parent DAG. No cycle can be accepted because every parent index is < its
    // child index.
    let with_edge = build(vec![
        json!({"record_type": "edge", "edge": {"id": "e", "from": "a", "to": "b"}}),
        node_record("a", "host", &[], json!({}), "observed"),
        node_record("b", "host", &["a"], json!({}), "observed"),
    ]);
    assert_eq!(with_edge.records, 3);
    assert_eq!(with_edge.edge_records, 1);
    assert_eq!(with_edge.nodes.len(), 2);
    let report = analyze(&with_edge).expect("analysis should succeed");
    assert_eq!(report.proof.edges, 1);
    assert_eq!(report.nodes.len(), 2);
}

#[test]
fn shipped_proofs_are_clean_under_the_documented_rules() {
    let sample = Proof::from_file(&repo_path("docs/wasm/sample.qat-proof"))
        .expect("sample proof should parse");
    let sample_report = analyze(&sample).expect("sample proof should analyse");
    assert_eq!(sample.format, "qat-sijill/1");
    assert_eq!(sample.records, 7);
    assert_eq!(sample.nodes.len(), 4);
    assert_eq!(sample.edge_records, 3);
    assert!(sample_report.ok);
    assert!(sample_report.decisions.is_empty());
    assert!(sample_report.blame.is_empty());
    assert!(sample_report
        .nodes
        .iter()
        .all(|node| node.effective_taint
            == Taint::new(Confidentiality::Internal, Integrity::Trusted)));
    for (index, node) in sample.nodes.iter().enumerate() {
        assert!(node.parents.iter().all(|parent| *parent < index));
    }

    let wargame = Proof::from_file(&repo_path(
        "crates/qat-cli/tests/fixtures/wargame-v1.2.0.qat-proof",
    ))
    .expect("wargame proof should parse");
    let wargame_report = analyze(&wargame).expect("wargame proof should analyse");
    assert_eq!(wargame.format, "qat-sijill/1");
    assert_eq!(wargame.records, 135);
    assert_eq!(wargame.nodes.len(), 135);
    assert_eq!(wargame.edge_records, 0);
    assert!(wargame_report.ok);
    assert!(wargame_report.decisions.is_empty());
    assert!(wargame_report.blame.is_empty());

    // The first hostile blocked decision is an untrusted source. Because the
    // ledger links every following record to its predecessor, that integrity
    // taint joins into all 135 effective labels (an over-approximation: the
    // ledger chain is broader than real data flow). No record is SECRET, so no
    // egress violation follows.
    assert!(wargame.nodes[0]
        .attributes
        .get("blocked")
        .and_then(Value::as_bool)
        .unwrap_or(false));
    assert!(wargame_report.nodes.iter().all(|node| {
        node.effective_taint == Taint::new(Confidentiality::Internal, Integrity::UntrustedExternal)
    }));
    for (index, node) in wargame.nodes.iter().enumerate() {
        assert!(node.parents.iter().all(|parent| *parent < index));
    }
}

#[test]
fn large_path_counts_stay_exact_and_scores_stay_bounded() {
    // Fibonacci DAG: n_i has parents n_(i-1), n_(i-2). Number of paths from n0
    // to the final sink exceeds u64; BigUint keeps it exact and the f64 share
    // is computed from a shared right shift so it cannot overflow to NaN.
    const NODE_COUNT: usize = 110;
    let mut records = Vec::new();
    for index in 0..NODE_COUNT {
        let id = format!("n{index}");
        let parents: Vec<String> = match index {
            0 => Vec::new(),
            1 => vec!["n0".to_string()],
            _ => vec![format!("n{}", index - 1), format!("n{}", index - 2)],
        };
        let attributes = if index == NODE_COUNT - 1 {
            json!({"sink": true})
        } else {
            json!({})
        };
        records.push(json!({
            "record_type": "node",
            "node": {
                "id": id,
                "kind": "syscall_event",
                "label": format!("chain {index}"),
                "evidence": "observed",
                "attributes": attributes,
                "parents": parents,
            }
        }));
    }
    let proof = build(records);
    let report = analyze(&proof).expect("large DAG should analyse");
    assert!(report.ok);
    assert_eq!(report.decisions.len(), 1);
    assert!(!report.decisions[0].blocked);
    let blame = &report.blame[0];
    assert_eq!(blame.entries.len(), NODE_COUNT - 1);

    let n0 = blame
        .entries
        .iter()
        .find(|entry| entry.node_id == "n0")
        .expect("n0 reaches the sink");
    let n0_paths = BigUint::parse_bytes(n0.path_count.as_bytes(), 10)
        .expect("path count is a decimal integer");
    assert!(n0_paths > BigUint::from(u64::MAX));

    let mut total_paths = BigUint::from(0u8);
    for entry in &blame.entries {
        let count = BigUint::parse_bytes(entry.path_count.as_bytes(), 10)
            .expect("path count is a decimal integer");
        assert!(count != BigUint::from(0u8));
        total_paths += count;
        assert!(entry.score.is_finite());
        assert!((0.0..=1.0).contains(&entry.score));
    }
    assert_eq!(total_paths.to_string(), blame.total_path_incidences);
    let total_score: f64 = blame.entries.iter().map(|entry| entry.score).sum();
    assert!((total_score - 1.0).abs() < 1e-9, "score sum {total_score}");
}

#[test]
fn session_flow_record_does_not_rejoin_secret_ancestry() {
    let proof = parse_records(vec![
        node_record(
            "read",
            "operator_decision",
            &[],
            json!({"confidentiality": "SECRET", "sink": false}),
            "observed",
        ),
        node_record(
            "egress",
            "operator_decision",
            &["read"],
            json!({
                "confidentiality": "INTERNAL",
                "integrity": "UNTRUSTED_EXTERNAL",
                "sink": true,
                "taint_flow": {"schema": "qat-taint-flow/1", "blocked": false}
            }),
            "observed",
        ),
    ])
    .expect("parse");
    let report = analyze(&proof).expect("analyse");
    assert!(
        report.ok,
        "a proxy session record must replay from its recorded label: {report:?}"
    );

    let joined = parse_records(vec![
        node_record(
            "read",
            "operator_decision",
            &[],
            json!({"confidentiality": "SECRET", "sink": false}),
            "observed",
        ),
        node_record(
            "egress",
            "operator_decision",
            &["read"],
            json!({
                "confidentiality": "INTERNAL",
                "integrity": "UNTRUSTED_EXTERNAL",
                "sink": true
            }),
            "observed",
        ),
    ])
    .expect("parse");
    let joined_report = analyze(&joined).expect("analyse");
    assert!(
        !joined_report.ok,
        "without a session-flow record, ancestor SECRET still joins"
    );
}
