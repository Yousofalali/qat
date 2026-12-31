//! Tests for multi-agent / pack-hunt composition policy.

use std::fs;
use std::path::PathBuf;

use qat_aegis::{
    compose, AegisPolicy, ComposePolicy, DecisionOutcome, EffectBundle, COMPOSE_POLICY_SCHEMA,
};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/aegis-demo")
}

fn bundle(name: &str) -> EffectBundle {
    let path = fixtures_dir().join(name);
    let text = fs::read_to_string(&path).expect("read fixture");
    serde_json::from_str(&text).expect("parse fixture")
}

fn inputs(pairs: &[(&str, &str)]) -> Vec<(String, EffectBundle)> {
    pairs
        .iter()
        .map(|(label, name)| (label.to_string(), bundle(name)))
        .collect()
}

fn allowed() -> EffectBundle {
    bundle("allowed.aegis.json")
}

#[test]
fn two_committed_transactions_aggregate_and_allow() {
    let report = compose(
        inputs(&[
            ("agent-a", "allowed.aegis.json"),
            ("agent-b", "allowed.aegis.json"),
        ]),
        &ComposePolicy::default(),
        42,
    )
    .unwrap();

    assert_eq!(report.schema, "qat-aegis.composition/1");
    assert_eq!(report.created_at_us, 42);
    assert_eq!(report.aggregate.counted_transactions, 2);
    assert_eq!(report.aggregate.ignored_transactions, 0);
    assert_eq!(report.aggregate.actors, vec!["qat-demo"]);
    assert_eq!(report.aggregate.total_files_changed, 4);
    assert_eq!(report.aggregate.total_bytes_changed, 156);
    assert_eq!(
        report.aggregate.duplicate_paths,
        vec!["docs/new.md", "src/lib.rs"]
    );
    assert_eq!(report.aggregate.unique_paths, 2);
    assert_eq!(report.decision.outcome, DecisionOutcome::Allow);
    assert!(report.decision.reasons.is_empty());
    assert!(report
        .inputs
        .iter()
        .all(|input| input.valid && input.counted));
    assert_eq!(report.policy.schema, COMPOSE_POLICY_SCHEMA);

    let again = compose(
        inputs(&[
            ("agent-a", "allowed.aegis.json"),
            ("agent-b", "allowed.aegis.json"),
        ]),
        &ComposePolicy::default(),
        42,
    )
    .unwrap();
    assert_eq!(report, again);
}

#[test]
fn duplicate_paths_can_be_blocking() {
    let mut policy = ComposePolicy::default();
    policy.reject_duplicate_paths = true;
    let report = compose(
        inputs(&[
            ("agent-a", "allowed.aegis.json"),
            ("agent-b", "allowed.aegis.json"),
        ]),
        &policy,
        0,
    )
    .unwrap();
    assert_eq!(report.decision.outcome, DecisionOutcome::Block);
    assert_eq!(report.decision.reasons, vec!["duplicate_effect_path"]);
}

#[test]
fn max_transactions_counts_committed_inputs() {
    let mut policy = ComposePolicy::default();
    policy.max_transactions = 1;
    let report = compose(
        inputs(&[
            ("agent-a", "allowed.aegis.json"),
            ("agent-b", "allowed.aegis.json"),
        ]),
        &policy,
        0,
    )
    .unwrap();
    assert_eq!(report.decision.outcome, DecisionOutcome::Block);
    assert_eq!(report.decision.reasons, vec!["too_many_transactions"]);
}

#[test]
fn actor_allowlist_is_enforced_for_committed_transactions() {
    let mut policy = ComposePolicy::default();
    policy.allowed_actors = vec!["someone-else".to_string()];
    let report = compose(inputs(&[("agent-a", "allowed.aegis.json")]), &policy, 0).unwrap();
    assert_eq!(report.decision.outcome, DecisionOutcome::Block);
    assert_eq!(report.decision.reasons, vec!["actor_not_allowed:qat-demo"]);
}

#[test]
fn effect_policy_applies_to_the_union() {
    let mut policy = ComposePolicy::default();
    policy.effect_policy.max_bytes_changed = 100;
    let report = compose(
        inputs(&[
            ("agent-a", "allowed.aegis.json"),
            ("agent-b", "allowed.aegis.json"),
        ]),
        &policy,
        0,
    )
    .unwrap();
    assert_eq!(report.decision.outcome, DecisionOutcome::Block);
    assert_eq!(report.decision.reasons, vec!["max_bytes_changed_exceeded"]);

    let mut path_policy = ComposePolicy::default();
    path_policy.effect_policy = AegisPolicy {
        allow_write: vec!["docs/**".to_string()],
        ..AegisPolicy::default()
    };
    let report = compose(
        inputs(&[("agent-a", "allowed.aegis.json")]),
        &path_policy,
        0,
    )
    .unwrap();
    assert_eq!(report.decision.outcome, DecisionOutcome::Block);
    assert_eq!(report.decision.reasons, vec!["write_not_allowed"]);
}

#[test]
fn blocked_bundle_is_valid_but_not_counted() {
    let report = compose(
        inputs(&[("agent-blocked", "blocked.aegis.json")]),
        &ComposePolicy::default(),
        0,
    )
    .unwrap();
    assert_eq!(report.inputs.len(), 1);
    assert!(report.inputs[0].valid);
    assert!(!report.inputs[0].counted);
    assert_eq!(report.inputs[0].counted_reason, "not_committed");
    assert_eq!(report.aggregate.counted_transactions, 0);
    assert_eq!(report.aggregate.ignored_transactions, 1);
    assert_eq!(report.aggregate.total_files_changed, 0);
    assert_eq!(report.decision.outcome, DecisionOutcome::Allow);
}

#[test]
fn invalid_bundle_is_never_counted_and_blocks_by_default() {
    let mut tampered = allowed();
    tampered.receipt.effects[0].path = "docs/forged.md".to_string();
    let report = compose(
        vec![
            ("forged".to_string(), tampered),
            ("honest".to_string(), allowed()),
        ],
        &ComposePolicy::default(),
        0,
    )
    .unwrap();
    assert!(!report.inputs[0].valid);
    assert!(!report.inputs[0].counted);
    assert_eq!(report.inputs[0].counted_reason, "invalid_bundle");
    assert!(report.inputs[1].valid && report.inputs[1].counted);
    assert_eq!(report.aggregate.counted_transactions, 1);
    assert_eq!(report.aggregate.total_files_changed, 2);
    assert_eq!(report.decision.outcome, DecisionOutcome::Block);
    assert!(report
        .decision
        .reasons
        .contains(&"input_bundle_invalid".to_string()));
}

#[test]
fn require_valid_inputs_false_still_does_not_count_invalid_inputs() {
    let mut tampered = allowed();
    tampered.receipt.effects[0].path = "docs/forged.md".to_string();
    let mut policy = ComposePolicy::default();
    policy.require_valid_inputs = false;
    let report = compose(vec![("forged".to_string(), tampered)], &policy, 0).unwrap();
    assert_eq!(report.aggregate.counted_transactions, 0);
    assert_eq!(report.aggregate.total_files_changed, 0);
    assert_eq!(report.decision.outcome, DecisionOutcome::Allow);
}

#[test]
fn empty_composition_is_refused() {
    let error = compose(Vec::new(), &ComposePolicy::default(), 0).unwrap_err();
    assert!(error.to_string().contains("at least one"));
}

#[test]
fn unknown_policy_fields_are_refused() {
    let text = r#"{"schema":"qat-aegis.compose-policy/1","surprise":true}"#;
    assert!(ComposePolicy::from_json(text).is_err());
}

#[test]
fn policy_hash_is_stable_and_changes_with_policy() {
    let base = ComposePolicy::default();
    let mut changed = ComposePolicy::default();
    changed.max_transactions = 2;
    let a = base.hash().unwrap();
    let b = base.hash().unwrap();
    let c = changed.hash().unwrap();
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert!(a.starts_with("sha256:") || a.len() == 64);
}
