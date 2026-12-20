//! Run-label replay, format v2 sections 3 and 11 step 9.
//!
//! A run decided under a policy the bundle or the trust config carries is
//! replayed: each label a record sets is added by a `run.label` before the
//! run's next decision, each add cites a record that sets that label, and a
//! clear is not made by the run's owner or another requester unless it is
//! `self_cleared`.

use std::collections::{BTreeMap, BTreeSet};

use crate::json::{self, Value};
use crate::sha256::hex_digest;

const RUN_LABELS: [&str; 2] = ["secrets_access", "untrusted_content"];

pub struct LabelOutcome {
    pub problem: Option<String>,
    pub self_cleared: bool,
}

pub fn load_policies(
    files: &BTreeMap<String, Vec<u8>>,
    trust_policies: &[String],
) -> BTreeMap<String, Value> {
    let mut policies = BTreeMap::new();
    for (name, bytes) in files {
        let Some(rest) = name.strip_prefix("policies/") else {
            continue;
        };
        let Some(hash) = rest.strip_suffix(".json") else {
            continue;
        };
        if hash != hex_digest(bytes) {
            continue;
        }
        if let Ok(text) = std::str::from_utf8(bytes) {
            if let Ok(value) = json::parse(text) {
                policies.insert(format!("sha256:{hash}"), value);
            }
        }
    }
    for text in trust_policies {
        let hash = hex_digest(text.as_bytes());
        if let Ok(value) = json::parse(text) {
            policies.entry(format!("sha256:{hash}")).or_insert(value);
        }
    }
    policies
}

pub(crate) fn check_run(
    records: &[crate::verify::RecordView],
    policies: &BTreeMap<String, Value>,
) -> LabelOutcome {
    let policy_known = records.iter().any(|record| {
        record.record_type == "policy.decision"
            && record
                .event
                .get("data")
                .and_then(|data| data.get("policy_hash"))
                .and_then(Value::as_str)
                .map(|hash| policies.contains_key(hash))
                .unwrap_or(false)
    });
    if !policy_known {
        return LabelOutcome {
            problem: None,
            self_cleared: records.iter().any(|record| {
                record.record_type == "run.label"
                    && record
                        .event
                        .get("data")
                        .and_then(|data| data.get("self_cleared"))
                        .and_then(Value::as_bool)
                        == Some(true)
            }),
        };
    }
    let mut self_cleared = false;
    let mut carried: BTreeSet<String> = BTreeSet::new();
    let mut pending: BTreeSet<String> = BTreeSet::new();
    let mut owner = String::new();
    let mut requesters: BTreeSet<String> = BTreeSet::new();
    let mut last_decision: Option<usize> = None;

    for (index, record) in records.iter().enumerate() {
        let data = record.event.get("data");
        if record.record_type == "run.registered" {
            if let Some(identity) = identity_of(data.and_then(|data| data.get("identity"))) {
                owner = identity.clone();
                requesters.insert(identity);
            }
            if let Some(caller) = data
                .and_then(|data| data.get("caller"))
                .and_then(Value::as_str)
            {
                requesters.insert(caller.to_string());
            }
        }
        if record.record_type == "run.writer" {
            if let Some(identity) = data
                .and_then(|data| data.get("identity"))
                .and_then(Value::as_str)
            {
                requesters.insert(identity.to_string());
            }
        }
        if record.record_type == "policy.decision" {
            if let Some(caller) = data
                .and_then(|data| data.get("caller"))
                .and_then(Value::as_str)
            {
                requesters.insert(caller.to_string());
            }
        }

        // A decision or the end of the run closes the window for labels the
        // previous records set.
        let closes_window = record.record_type == "policy.decision"
            || record.record_type == "approval.consumed"
            || record.record_type == "run.final"
            || index + 1 == records.len();
        if record.record_type == "policy.decision" || record.record_type == "approval.consumed" {
            if !pending.is_empty() {
                return fail(format!(
                    "label {} was set and no run.label added it before the next decision",
                    pending.iter().next().unwrap()
                ));
            }
        }

        if record.record_type == "run.label" {
            let label = data
                .and_then(|data| data.get("label"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let action = data
                .and_then(|data| data.get("action"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if action == "add" {
                if data.and_then(|data| data.get("inherited")).is_some() {
                    let policy = policy_for(records, index, policies);
                    if let Some(policy) = policy {
                        if !labels_read(policy).contains(label) {
                            return fail(format!(
                                "inherited label {label} is not one the policy reads"
                            ));
                        }
                    }
                    carried.insert(label.to_string());
                    pending.remove(label);
                } else {
                    let source = data
                        .and_then(|data| data.get("source"))
                        .and_then(Value::as_int);
                    let Some(source) = source else {
                        return fail("run.label add has no source".to_string());
                    };
                    let Some(cited) = records.iter().find(|item| item.run_seq == source as u64)
                    else {
                        return fail("run.label cites a record the run does not hold".to_string());
                    };
                    let policy = policy_for(records, index, policies);
                    let set = labels_set_by(cited, records, policy);
                    if !set.contains(label) {
                        return fail(format!(
                            "run.label adds {label}, which the cited record does not set"
                        ));
                    }
                    let app_allowed = data
                        .and_then(|data| data.get("app_allowed"))
                        .and_then(Value::as_bool)
                        == Some(true);
                    let harness = cited.record_type == "ext"
                        && cited
                            .event
                            .get("data")
                            .and_then(|data| data.get("name"))
                            .and_then(Value::as_str)
                            == Some("approval.harness");
                    if harness {
                        let in_place = cited
                            .event
                            .get("data")
                            .and_then(|data| data.get("in_place_of_gap"))
                            .and_then(Value::as_bool)
                            == Some(true);
                        let signer =
                            cited.event.get("source").and_then(Value::as_str) == Some("signer");
                        if !in_place || !signer {
                            return fail(
                                "run.label cites an approval.harness that does not set labels"
                                    .to_string(),
                            );
                        }
                        if !app_allowed {
                            return fail(
                                "run.label citing an in-place approval.harness lacks app_allowed"
                                    .to_string(),
                            );
                        }
                    } else if app_allowed {
                        return fail(
                            "run.label has app_allowed but does not cite an approval.harness"
                                .to_string(),
                        );
                    }
                    if carried.contains(label) {
                        return fail(format!(
                            "run.label adds {label}, which the run already carries"
                        ));
                    }
                    carried.insert(label.to_string());
                    pending.remove(label);
                }
            } else if action == "clear" {
                let other_run = data
                    .and_then(|data| data.get("run_id"))
                    .and_then(Value::as_str)
                    .map(|run_id| run_id != record.run_id)
                    .unwrap_or(false);
                if !other_run && !carried.contains(label) {
                    return fail(format!(
                        "run.label clears {label}, which the run does not carry"
                    ));
                }
                let identity = data
                    .and_then(|data| data.get("identity"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let cleared_self = data
                    .and_then(|data| data.get("self_cleared"))
                    .and_then(Value::as_bool)
                    == Some(true);
                if !other_run && requesters.contains(identity) && !cleared_self {
                    return fail(format!(
                        "run.label clear by {identity}, a requester of the run"
                    ));
                }
                if cleared_self {
                    self_cleared = true;
                }
                if !other_run {
                    carried.remove(label);
                }
            }
        }

        // Record labels this record sets, to be added before the next decision.
        if record.record_type != "run.label" {
            let policy = policy_for(records, index, policies);
            for label in labels_set_by(record, records, policy) {
                if !carried.contains(&label) {
                    pending.insert(label);
                }
            }
        }

        if record.record_type == "policy.decision" {
            if let Some(policy) = policy_of_decision(record, policies) {
                if let Some(problem) = check_decision_rules(record, policy, &carried) {
                    return fail(problem);
                }
            }
            last_decision = Some(index);
        }

        if closes_window && record.record_type == "run.final" && !pending.is_empty() {
            return fail(format!(
                "label {} was set and no run.label added it before the run ended",
                pending.iter().next().unwrap()
            ));
        }
    }
    let _ = (owner, last_decision);
    LabelOutcome {
        problem: None,
        self_cleared,
    }
}

fn fail(problem: String) -> LabelOutcome {
    LabelOutcome {
        problem: Some(problem),
        self_cleared: false,
    }
}

fn identity_of(value: Option<&Value>) -> Option<String> {
    let value = value?;
    let scheme = value.get("scheme").and_then(Value::as_str)?;
    let subject = value.get("subject").and_then(Value::as_str)?;
    Some(format!("{scheme}:{subject}"))
}

fn policy_of_decision<'a>(
    record: &crate::verify::RecordView,
    policies: &'a BTreeMap<String, Value>,
) -> Option<&'a Value> {
    let hash = record
        .event
        .get("data")
        .and_then(|data| data.get("policy_hash"))
        .and_then(Value::as_str)?;
    policies.get(hash)
}

/// The policy of the decision before `index`, or of the next decision when
/// this record sits before any decision.
fn policy_for<'a>(
    records: &[crate::verify::RecordView],
    index: usize,
    policies: &'a BTreeMap<String, Value>,
) -> Option<&'a Value> {
    for record in records[..index].iter().rev() {
        if record.record_type == "policy.decision" {
            if let Some(policy) = policy_of_decision(record, policies) {
                return Some(policy);
            }
        }
    }
    for record in &records[index..] {
        if record.record_type == "policy.decision" {
            if let Some(policy) = policy_of_decision(record, policies) {
                return Some(policy);
            }
        }
    }
    None
}

fn labels_read(policy: &Value) -> BTreeSet<String> {
    let mut labels = BTreeSet::new();
    for rule in rules(policy) {
        if let Some(label) = rule.get("label").and_then(Value::as_str) {
            if RUN_LABELS.contains(&label) {
                labels.insert(label.to_string());
            }
        }
        if let Some(Value::Array(needed)) = rule.get("when").and_then(|when| when.get("run_has")) {
            for item in needed {
                if let Some(label) = item.as_str() {
                    labels.insert(label.to_string());
                }
            }
        }
    }
    labels
}

fn rules(policy: &Value) -> Vec<&Value> {
    let mut out = Vec::new();
    for key in ["allow", "flag", "ask", "deny"] {
        if let Some(Value::Array(items)) = policy.get(key) {
            out.extend(items.iter());
        }
    }
    out
}

fn rule_by_id<'a>(policy: &'a Value, id: &str) -> Option<&'a Value> {
    rules(policy)
        .into_iter()
        .find(|rule| rule.get("id").and_then(Value::as_str) == Some(id))
}

fn labels_set_by(
    record: &crate::verify::RecordView,
    records: &[crate::verify::RecordView],
    policy: Option<&Value>,
) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let Some(policy) = policy else {
        return set;
    };
    let read = labels_read(policy);
    let data = record.event.get("data");
    match record.record_type.as_str() {
        "policy.decision" => {
            let decision = data
                .and_then(|data| data.get("decision"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if decision == "allow" || decision == "flag" {
                set.extend(labels_of_rules(data, policy, &read));
            }
        }
        "approval.consumed" => {
            let approval_id = data
                .and_then(|data| data.get("approval_id"))
                .and_then(Value::as_str);
            if let Some(approval_id) = approval_id {
                if let Some(request) = records.iter().find(|item| {
                    item.record_type == "approval.request"
                        && item
                            .event
                            .get("data")
                            .and_then(|data| data.get("approval_id"))
                            .and_then(Value::as_str)
                            == Some(approval_id)
                }) {
                    set.extend(labels_of_rules(request.event.get("data"), policy, &read));
                }
            }
        }
        "capture.gap" => {
            let kind = data
                .and_then(|data| data.get("kind"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if matches!(
                kind,
                "client_counter_gap" | "signer_unavailable" | "tailer_lost" | "observer_lost"
            ) {
                set.extend(read.iter().cloned());
            }
            if kind == "executed_against_policy" {
                if let Some(decision) = latest_decision(records, record.run_seq) {
                    set.extend(labels_of_rules(decision.event.get("data"), policy, &read));
                }
            }
        }
        "reconcile.hook_missing" => set.extend(read.iter().cloned()),
        "input.observed" => {
            if data
                .and_then(|data| data.get("trust"))
                .and_then(Value::as_str)
                == Some("untrusted")
                && read.contains("untrusted_content")
            {
                set.insert("untrusted_content".to_string());
            }
        }
        "ext" => {
            let name = data
                .and_then(|data| data.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let in_place = data
                .and_then(|data| data.get("in_place_of_gap"))
                .and_then(Value::as_bool)
                == Some(true);
            let signer = record.event.get("source").and_then(Value::as_str) == Some("signer");
            if name == "approval.harness" && in_place && signer {
                if let Some(decision) = latest_decision(records, record.run_seq) {
                    set.extend(labels_of_rules(decision.event.get("data"), policy, &read));
                }
            }
        }
        _ => {}
    }
    set
}

fn labels_of_rules(
    data: Option<&Value>,
    policy: &Value,
    read: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let Some(Value::Array(ids)) = data.and_then(|data| data.get("rule_ids")) else {
        return set;
    };
    for id in ids {
        let Some(id) = id.as_str() else {
            continue;
        };
        if id == "TK-OVERSIZE" {
            set.extend(read.iter().cloned());
            continue;
        }
        if let Some(rule) = rule_by_id(policy, id) {
            if let Some(label) = rule.get("label").and_then(Value::as_str) {
                if RUN_LABELS.contains(&label) {
                    set.insert(label.to_string());
                }
            }
        }
    }
    // A call the policy could not read sets every label the policy reads.
    if ids.iter().any(|id| id.as_str() == Some("TK-OVERSIZE")) {
        set.extend(read.iter().cloned());
    }
    let tool = data
        .and_then(|data| data.get("tool"))
        .and_then(Value::as_str);
    if let (Some(tool), Some(Value::Array(untrusted))) = (tool, policy.get("untrusted")) {
        if untrusted.iter().any(|item| item.as_str() == Some(tool))
            && read.contains("untrusted_content")
        {
            set.insert("untrusted_content".to_string());
        }
    }
    set
}

fn latest_decision<'a>(
    records: &'a [crate::verify::RecordView],
    before: u64,
) -> Option<&'a crate::verify::RecordView> {
    records
        .iter()
        .rev()
        .find(|record| record.record_type == "policy.decision" && record.run_seq < before)
}

fn check_decision_rules(
    record: &crate::verify::RecordView,
    policy: &Value,
    carried: &BTreeSet<String>,
) -> Option<String> {
    let data = record.event.get("data");
    let ids: BTreeSet<&str> = data
        .and_then(|data| data.get("rule_ids"))
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    // Run-condition rules: field labels, no tool, when.run_has met by the labels
    // the run carried.
    for rule in rules(policy) {
        if rule.get("field").and_then(Value::as_str) != Some("labels") {
            continue;
        }
        let Some(Value::Array(needed)) = rule.get("when").and_then(|when| when.get("run_has"))
        else {
            continue;
        };
        let met = needed.iter().all(|item| {
            item.as_str()
                .map(|label| carried.contains(label))
                .unwrap_or(false)
        });
        if !met {
            continue;
        }
        let id = rule.get("id").and_then(Value::as_str).unwrap_or("");
        if !ids.contains(id) {
            return Some(format!(
                "decision at run_seq {} does not name run condition {id}",
                record.run_seq
            ));
        }
    }
    if let Some(Value::Array(named)) = data.and_then(|data| data.get("run_labels")) {
        for item in named {
            let Some(label) = item.as_str() else {
                return Some("run_labels holds a non-string".to_string());
            };
            if !carried.contains(label) {
                return Some(format!(
                    "decision names run label {label}, which the run did not carry"
                ));
            }
        }
    }
    None
}
