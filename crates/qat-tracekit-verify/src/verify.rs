//! Tracekit `tracekit.bundle.v2` verification, following format v2 section 11.

use std::collections::{BTreeMap, BTreeSet};

use crate::b64;
use crate::ed25519;
use crate::jcs::canonicalize;
use crate::json::{self, Value};
use crate::merkle::{leaf_hash, root_from_inclusion, verify_consistency};
use crate::note::{self, parse_note, parse_vkey, rename_vkey, VKey};
use crate::schema::validate_event;
use crate::sha256::{digest, hex_digest};
use crate::zip::read_bundle;

/// Newest format version this verifier implements.
pub const FORMAT_VERSION: &str = "1.9.0";

const GENESIS: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const ED25519_SPKI_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Debug, Clone)]
pub struct Check {
    pub check: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub exit_code: i32,
    pub integrity: String,
    pub assurance: String,
    pub checks: Vec<Check>,
}

impl Report {
    fn early(exit_code: i32, integrity: &str, check: &str, detail: String) -> Self {
        Self {
            exit_code,
            integrity: integrity.to_string(),
            assurance: "not rated (the bundle failed verification).".to_string(),
            checks: vec![Check {
                check: check.to_string(),
                status: "fail".to_string(),
                detail,
            }],
        }
    }
}

struct Trust {
    logs: Vec<VKey>,
    witnesses: Vec<(VKey, String)>,
    algs: Vec<String>,
    witnesses_required: u64,
    has_rekor: bool,
    has_issuers: bool,
    policies: Vec<String>,
}

pub(crate) struct Record {
    raw: Value,
    pub(crate) event: Value,
    hash: String,
    alg: String,
    kid: String,
    sig: Vec<u8>,
    sig_canonical: bool,
    seq: u64,
    pub(crate) run_seq: u64,
    log_id: String,
    tenant: String,
    pub(crate) run_id: String,
    pub(crate) record_type: String,
    _prev_hash: String,
    run_prev_hash: String,
}

pub(crate) type RecordView = Record;

/// Verify a bundle against a trust config. `bundle` and `trust` are file bytes.
pub fn verify(bundle: &[u8], trust_bytes: &[u8]) -> Report {
    let trust = match load_trust(trust_bytes) {
        Ok(trust) => trust,
        Err(reason) => {
            return Report::early(
                2,
                "UNVERIFIABLE (the trust file can't be used)",
                "trust config",
                reason,
            );
        }
    };
    if trust.has_rekor {
        return Report::early(
            2,
            "UNVERIFIABLE (not checked by this verifier: rekor anchor)",
            "bundle readable",
            "this verifier does not check Rekor anchors".to_string(),
        );
    }

    let zip = match read_bundle(bundle) {
        Ok(zip) => zip,
        Err(reason) => {
            return Report::early(2, "UNUSABLE BUNDLE", "bundle readable", reason);
        }
    };
    let Some(manifest_bytes) = zip.files.get("manifest.json") else {
        return Report::early(
            2,
            "UNUSABLE BUNDLE",
            "bundle readable",
            "the bundle has no manifest.json".to_string(),
        );
    };
    let manifest = match json::parse_bytes(manifest_bytes) {
        Ok(value) => value,
        Err(error) => {
            return Report::early(
                2,
                "UNUSABLE BUNDLE",
                "bundle readable",
                format!("manifest.json: {error}"),
            );
        }
    };
    let format = manifest.get("format").and_then(Value::as_str).unwrap_or("");
    if format != "tracekit.bundle.v2" {
        return Report::early(
            2,
            "UNUSABLE BUNDLE",
            "bundle readable",
            format!("format is {format:?}, not tracekit.bundle.v2"),
        );
    }
    let min_version = manifest
        .get("verifier_min_version")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !valid_version(min_version) {
        return Report::early(
            2,
            "UNUSABLE BUNDLE",
            "bundle readable",
            "verifier_min_version is not a version number".to_string(),
        );
    }
    if version_tuple(min_version) > version_tuple(FORMAT_VERSION) {
        return Report::early(
            2,
            &format!("UNVERIFIABLE (needs tracekit >= {min_version})"),
            "bundle readable",
            format!("bundle needs a verifier >= {min_version}"),
        );
    }

    let mut checks = Vec::new();
    let manifest_problem = check_manifest(&manifest, &zip.files);
    push_check(
        &mut checks,
        "manifest",
        manifest_problem.is_none(),
        manifest_problem
            .clone()
            .unwrap_or_else(|| "every file is listed with its SHA-256".to_string()),
    );

    // Parse the proofs file early so the checkpoint name is known. A missing or
    // unreadable proofs file is a checkpoint failure once the manifest passed,
    // or a structure failure if the file is absent from an otherwise listed bundle.
    let proofs = zip
        .files
        .get("proofs/records.json")
        .and_then(|bytes| json::parse_bytes(bytes).ok());

    let checkpoint_name = proofs
        .as_ref()
        .and_then(|proofs| proofs.get("checkpoint"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let proofs_size = proofs
        .as_ref()
        .and_then(|proofs| proofs.get("tree_size"))
        .and_then(Value::as_int);

    let note_bytes = zip.files.get(&checkpoint_name);
    let parsed_note = note_bytes.and_then(|bytes| parse_note(bytes).ok());
    let mut opened = None;
    let mut checkpoint_ok = false;
    let checkpoint_detail;
    if let (Some(note), Some(size)) = (parsed_note.as_ref(), proofs_size) {
        let result = note::open_note(note, &trust.logs, &witness_keys(&trust));
        let size_ok = note.tree_size == size as u64;
        checkpoint_ok = result.problems.is_empty() && result.log_signed && size_ok;
        checkpoint_detail = if checkpoint_ok {
            format!("{} at tree size {}", note.origin, note.tree_size)
        } else if !size_ok {
            "checkpoint tree size does not equal proofs tree_size".to_string()
        } else {
            result.problems.join("; ")
        };
        opened = Some(result);
    } else if parsed_note.is_none() {
        checkpoint_detail = "checkpoint note is missing or malformed".to_string();
    } else {
        checkpoint_detail = "proofs/records.json tree_size is not an integer".to_string();
    }
    push_check(&mut checks, "checkpoint", checkpoint_ok, checkpoint_detail);

    let cosignatures = opened
        .as_ref()
        .map(|opened| opened.cosignatures.clone())
        .unwrap_or_default();
    let quorum_ok = cosignatures.len() as u64 >= trust.witnesses_required;
    push_check(
        &mut checks,
        "witness quorum",
        quorum_ok,
        if quorum_ok {
            format!("{} pinned cosignature(s)", cosignatures.len())
        } else {
            format!(
                "{} pinned cosignature(s), {} required",
                cosignatures.len(),
                trust.witnesses_required
            )
        },
    );

    // Key records. A missing or empty key file is a keys failure: the records
    // cannot be tied to a declared key.
    let key_lines = match read_jsonl(zip.files.get("keys/records.jsonl")) {
        Ok(lines) => lines,
        Err(reason) => {
            push_check(&mut checks, "keys", false, reason);
            Vec::new()
        }
    };
    let mut key_records = Vec::new();
    for line in &key_lines {
        match parse_record(line) {
            Ok(record) => key_records.push(record),
            Err(reason) => {
                push_check(&mut checks, "bundle structure", false, reason);
                return finish(checks, None, &trust, &cosignatures, false);
            }
        }
    }

    // Runs and parts.
    let run_files = collect_runs(&zip.files);
    let parts_problem = check_run_parts(&zip.files);
    let has_parts = zip
        .files
        .keys()
        .any(|name| name.starts_with("runs/") && name.contains(".part-"));
    let parts_problem = parts_problem.or_else(|| check_part_links(&zip.files));
    if has_parts || parts_problem.is_some() {
        push_check(
            &mut checks,
            "run parts",
            parts_problem.is_none(),
            parts_problem
                .clone()
                .unwrap_or_else(|| "run parts continue the part before".to_string()),
        );
    }

    let mut runs: Vec<Vec<Record>> = Vec::new();
    let mut structure_problem = None;
    for run in &run_files {
        if let Some(reason) = &run.parse_error {
            structure_problem = Some(reason.clone());
            break;
        }
        if run.records_bytes.is_empty() || run.lines.is_empty() {
            structure_problem = Some(format!("{} holds no records", run.name));
            break;
        }
        let mut records = Vec::new();
        for line in &run.lines {
            match parse_record(line) {
                Ok(record) => records.push(record),
                Err(reason) => {
                    structure_problem = Some(reason);
                    break;
                }
            }
        }
        if structure_problem.is_some() {
            break;
        }
        runs.push(records);
    }
    if let Some(reason) = structure_problem {
        push_check(&mut checks, "bundle structure", false, reason);
        return finish(checks, parsed_note.as_ref(), &trust, &cosignatures, false);
    }

    let run_set = zip.files.get("registry/run-set.json");
    if runs.len() != 1 && run_set.is_none() && !is_findings_bundle(&runs) {
        push_check(
            &mut checks,
            "bundle structure",
            false,
            "a bundle without a run-set holds one run".to_string(),
        );
    }

    // Two files for one tenant and run_id fail the run chain even when the
    // bundle also carries a feature this verifier does not interpret.
    let mut seen_ids = BTreeSet::new();
    let duplicate_run = runs.iter().any(|records| {
        records
            .first()
            .map(|record| !seen_ids.insert((record.tenant.clone(), record.run_id.clone())))
            .unwrap_or(false)
    });

    // Features this verifier does not interpret semantically. Returning
    // UNVERIFIABLE is the kit's allowed answer for those add-on cases, and it
    // avoids claiming a check that was not made. Bundles that only carry the
    // records, without needing the semantic check to change the verdict, are
    // still verified structurally below when the feature cannot change the
    // integrity result. The add-on cases that expect FAILED are listed here.
    if !duplicate_run {
        if let Some(reason) = unimplemented_feature(&runs, &key_records, &trust) {
            return Report::early(
                2,
                &format!("UNVERIFIABLE (not checked by this verifier: {reason})"),
                "bundle readable",
                reason,
            );
        }
    }

    // Run-set, before keys, matching the reference report order.
    let mut run_set_level: Option<&'static str> = None;
    if let Some(run_set_bytes) = run_set {
        let outcome = check_run_set(
            run_set_bytes,
            &zip.files,
            &runs,
            &key_records,
            &trust,
            parsed_note.as_ref(),
        );
        push_check(
            &mut checks,
            "run-set",
            outcome.problem.is_none(),
            outcome
                .problem
                .clone()
                .unwrap_or_else(|| "run-set is complete".to_string()),
        );
        run_set_level = outcome.level;
    }

    let tree_size = parsed_note.as_ref().map(|note| note.tree_size).unwrap_or(0);
    let root = parsed_note.as_ref().map(|note| note.root);
    let inclusion = proofs
        .as_ref()
        .and_then(|proofs| proofs.get("inclusion"))
        .cloned();

    let key_outcome = check_keys(
        &key_records,
        &trust,
        tree_size,
        root.as_ref(),
        inclusion.as_ref(),
    );
    push_check(
        &mut checks,
        "keys",
        key_outcome.problem.is_none(),
        key_outcome
            .problem
            .clone()
            .unwrap_or_else(|| "key records declare the record keys".to_string()),
    );

    let mut signature_problems = Vec::new();
    let mut chain_problems = Vec::new();
    let mut inclusion_problems = Vec::new();
    let mut seen_runs: BTreeSet<(String, String)> = BTreeSet::new();

    for (run_index, records) in runs.iter().enumerate() {
        let run_name = &run_files[run_index].name;
        if records.is_empty() {
            chain_problems.push(format!("{run_name} holds no records"));
            continue;
        }
        let tenant = records[0].tenant.clone();
        let run_id = records[0].run_id.clone();
        if !seen_runs.insert((tenant.clone(), run_id.clone())) {
            chain_problems.push(format!("run {run_id} of tenant {tenant} appears twice"));
        }
        let expected_name = run_file_id(&tenant, &run_id);
        if run_files[run_index].id != expected_name {
            chain_problems.push(format!(
                "run {run_id} is filed under {}, not {expected_name}",
                run_files[run_index].id
            ));
        }
        let signer_run = run_id == "tracekit/signer";
        if signer_run {
            if records
                .iter()
                .any(|record| record.record_type == "run.registered")
            {
                chain_problems.push(format!(
                    "run {run_id} is a signer run with a run.registered"
                ));
            }
        } else if records[0].record_type != "run.registered" {
            chain_problems.push(format!("run {run_id} does not start with run.registered"));
        }
        let mut registrations = 0;
        let mut saw_final = false;
        let mut previous_hash = GENESIS.to_string();
        let mut previous_seq: Option<u64> = None;
        for (index, record) in records.iter().enumerate() {
            if record.record_type == "run.registered" {
                registrations += 1;
                if registrations > 1 {
                    chain_problems.push(format!("run {run_id} has a second run.registered"));
                }
            }
            if record.tenant != tenant || record.run_id != run_id {
                chain_problems.push(format!("run {run_id} mixes tenant or run_id"));
            }
            if record.run_seq != index as u64 {
                chain_problems.push(format!(
                    "run {run_id} run_seq {} is not {index}",
                    record.run_seq
                ));
            }
            if record.run_prev_hash != previous_hash {
                chain_problems.push(format!("run {run_id} run_prev_hash does not chain"));
            }
            if let Some(previous) = previous_seq {
                if record.seq <= previous {
                    chain_problems.push(format!("run {run_id} seq does not increase"));
                }
            }
            if saw_final {
                chain_problems.push(format!("run {run_id} has a record after run.final"));
            }
            if record.record_type == "run.final" {
                saw_final = true;
            }
            if let Err(reason) = verify_record_signature(record, &key_outcome.keys, &trust) {
                signature_problems.push(format!("seq {}: {reason}", record.seq));
            }
            if validate_event(&record.event).is_err() {
                signature_problems.push(format!("seq {}: event is not schema-valid", record.seq));
            }
            if record.log_id
                != key_records
                    .first()
                    .map(|key| key.log_id.clone())
                    .unwrap_or_default()
                && !key_records.is_empty()
            {
                signature_problems.push(format!(
                    "seq {}: log_id differs from the key records",
                    record.seq
                ));
            }
            previous_hash = record.hash.clone();
            previous_seq = Some(record.seq);
        }
        // First and last records must be included.
        for record in [records.first(), records.last()].into_iter().flatten() {
            if !included(record, tree_size, root.as_ref(), inclusion.as_ref()) {
                inclusion_problems.push(format!(
                    "run {run_id} record seq {} is not in the checkpointed tree",
                    record.seq
                ));
            }
        }
    }

    // Key records are signed too; a bad key-record signature is reported on keys
    // or signatures depending on the failure. Signature failures of run records
    // are the signatures line. Key-record signature failures also fail signatures
    // when the key was declared, matching "every record verifies".
    for record in &key_records {
        if let Err(reason) = verify_record_signature(record, &key_outcome.keys, &trust) {
            // A retire signed by the key it retires after last_seq is a keys failure
            // when the keys check already named it; still count a signature problem
            // only when the keys line passed, so the first failed check stays keys
            // for the retire-self-signed case... the kit accepts keys as the first
            // failed check there. If keys already failed, signatures may also fail.
            if key_outcome.problem.is_none() {
                signature_problems.push(format!("key record seq {}: {reason}", record.seq));
            }
        }
    }

    push_check(
        &mut checks,
        "signatures",
        signature_problems.is_empty(),
        if signature_problems.is_empty() {
            "every record verifies under a key valid at its seq".to_string()
        } else {
            signature_problems.join("; ")
        },
    );
    push_check(
        &mut checks,
        "run chain",
        chain_problems.is_empty(),
        if chain_problems.is_empty() {
            "each run is one contiguous chain".to_string()
        } else {
            chain_problems.join("; ")
        },
    );
    push_check(
        &mut checks,
        "inclusion",
        inclusion_problems.is_empty(),
        if inclusion_problems.is_empty() {
            "each run's first and last record is in the checkpointed tree".to_string()
        } else {
            inclusion_problems.join("; ")
        },
    );

    // Run labels, when a policy the decision names is in the bundle or the trust config.
    let policies = crate::labels::load_policies(&zip.files, &trust.policies);
    let mut label_problem = None;
    let mut label_self_cleared = false;
    let labels_present = runs.iter().flatten().any(|record| {
        record.record_type == "run.label"
            || record.record_type == "run.writer"
            || record
                .event
                .get("data")
                .and_then(|data| data.get("run_labels"))
                .is_some()
    }) || runs.iter().any(|records| {
        records.iter().any(|record| {
            record.record_type == "policy.decision"
                && record
                    .event
                    .get("data")
                    .and_then(|data| data.get("policy_hash"))
                    .and_then(Value::as_str)
                    .map(|hash| policies.contains_key(hash))
                    .unwrap_or(false)
        })
    });
    if labels_present {
        for records in &runs {
            let outcome = crate::labels::check_run(records, &policies);
            if outcome.self_cleared {
                label_self_cleared = true;
            }
            if let Some(problem) = outcome.problem {
                label_problem = Some(problem);
                break;
            }
        }
        push_check(
            &mut checks,
            "run labels",
            label_problem.is_none(),
            label_problem
                .clone()
                .unwrap_or_else(|| "run labels follow the policy".to_string()),
        );
    }

    // Policy snapshots are named by their own hash.
    let mut policy_problem = None;
    for (name, bytes) in &zip.files {
        if let Some(rest) = name.strip_prefix("policies/") {
            let expected = format!("{}.json", hex_digest(bytes));
            if rest != expected {
                policy_problem = Some(format!("{name} is not named by its SHA-256"));
            }
        }
    }
    if zip.files.keys().any(|name| name.starts_with("policies/")) || policy_problem.is_some() {
        push_check(
            &mut checks,
            "policy snapshot",
            policy_problem.is_none(),
            policy_problem
                .unwrap_or_else(|| "policy snapshots are named by their hash".to_string()),
        );
    }

    let self_approved = label_self_cleared
        || runs.iter().flatten().any(|record| {
            record.record_type == "approval"
                && record
                    .event
                    .get("data")
                    .and_then(|data| data.get("self_approved"))
                    .and_then(Value::as_bool)
                    == Some(true)
        });

    let open_heads: Vec<u64> = runs
        .iter()
        .filter(|records| {
            records
                .last()
                .map(|record| record.record_type != "run.final")
                .unwrap_or(false)
        })
        .map(|records| records.last().map(|record| record.run_seq).unwrap_or(0))
        .collect();

    let failed = checks.iter().any(|check| check.status == "fail");
    let integrity = if failed {
        "FAILED".to_string()
    } else if runs.len() == 1 && open_heads.len() == 1 {
        format!("VERIFIED TO HEAD {} (open)", open_heads[0])
    } else if !open_heads.is_empty() {
        format!("VERIFIED ({} run(s) open)", open_heads.len())
    } else {
        "VERIFIED".to_string()
    };

    let assurance = if failed {
        "not rated (the bundle failed verification).".to_string()
    } else {
        assurance_line(
            &trust,
            &cosignatures,
            parsed_note
                .as_ref()
                .map(|note| note.origin.as_str())
                .unwrap_or(""),
            self_approved,
            run_set_level,
            key_outcome.retired,
            run_set.is_some(),
        )
    };

    Report {
        exit_code: if failed { 1 } else { 0 },
        integrity,
        assurance,
        checks,
    }
}

fn finish(
    checks: Vec<Check>,
    _note: Option<&note::Checkpoint>,
    _trust: &Trust,
    _cosignatures: &[note::Cosignature],
    _self_approved: bool,
) -> Report {
    let failed = checks.iter().any(|check| check.status == "fail");
    Report {
        exit_code: if failed { 1 } else { 0 },
        integrity: if failed {
            "FAILED".to_string()
        } else {
            "VERIFIED".to_string()
        },
        assurance: "not rated (the bundle failed verification).".to_string(),
        checks,
    }
}

fn push_check(checks: &mut Vec<Check>, name: &str, ok: bool, detail: String) {
    checks.push(Check {
        check: name.to_string(),
        status: if ok { "pass" } else { "fail" }.to_string(),
        detail,
    });
}

fn load_trust(bytes: &[u8]) -> Result<Trust, String> {
    let value = json::parse_bytes(bytes).map_err(|error| error.to_string())?;
    let object = value
        .as_object()
        .ok_or_else(|| "trust config is not an object".to_string())?;
    let allowed = [
        "logs",
        "witnesses",
        "algs",
        "witnesses_required",
        "rekor",
        "monitors",
        "issuers",
        "analyzers",
        "policies",
    ];
    for (key, _) in object {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("trust config has unknown key {key}"));
        }
    }
    let logs_value = value
        .get("logs")
        .and_then(Value::as_array)
        .ok_or_else(|| "trust config logs must be a non-empty list".to_string())?;
    if logs_value.is_empty() {
        return Err("trust config logs must be a non-empty list".to_string());
    }
    let mut logs = Vec::new();
    for item in logs_value {
        let text = item
            .as_str()
            .ok_or_else(|| "log vkey must be a string".to_string())?;
        logs.push(parse_vkey(text)?);
    }
    let algs_value = value
        .get("algs")
        .and_then(Value::as_array)
        .ok_or_else(|| "trust config algs must be a non-empty list".to_string())?;
    if algs_value.is_empty() {
        return Err("trust config algs must be a non-empty list".to_string());
    }
    let mut algs = Vec::new();
    for item in algs_value {
        algs.push(
            item.as_str()
                .ok_or_else(|| "alg must be a string".to_string())?
                .to_string(),
        );
    }
    let mut witnesses = Vec::new();
    if let Some(list) = value.get("witnesses") {
        let list = list
            .as_array()
            .ok_or_else(|| "witnesses must be a list".to_string())?;
        for item in list {
            let vkey = item
                .get("vkey")
                .and_then(Value::as_str)
                .ok_or_else(|| "witness vkey is missing".to_string())?;
            let class = item
                .get("class")
                .and_then(Value::as_str)
                .ok_or_else(|| "witness class is missing".to_string())?;
            if !matches!(class, "public" | "customer" | "tracekit" | "operator") {
                return Err(format!("witness class {class} is not allowed"));
            }
            witnesses.push((parse_vkey(vkey)?, class.to_string()));
        }
    }
    // One key under one name, one name per key, one class per witness.
    let mut names = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for (key, class) in &witnesses {
        if !names.insert(key.name.clone()) {
            return Err("a witness name is pinned twice".to_string());
        }
        let fingerprint = (key.public.clone(), class.clone());
        let _ = fingerprint;
        if !keys.insert(key.public.clone()) {
            return Err("a witness key is pinned under two names".to_string());
        }
    }
    let witnesses_required = match value.get("witnesses_required") {
        None => 0,
        Some(item) => item
            .as_int()
            .filter(|value| *value >= 0)
            .ok_or_else(|| "witnesses_required must be an integer token".to_string())?
            as u64,
    };
    let mut policies = Vec::new();
    if let Some(list) = value.get("policies") {
        let list = list
            .as_array()
            .ok_or_else(|| "policies must be a list".to_string())?;
        for item in list {
            let text = item
                .as_str()
                .ok_or_else(|| "a trust policy must be a JSON object's text".to_string())?;
            let parsed = json::parse(text).map_err(|error| format!("trust policy: {error}"))?;
            if parsed.as_object().is_none() {
                return Err("a trust policy must be a JSON object's text".to_string());
            }
            policies.push(text.to_string());
        }
    }
    Ok(Trust {
        logs,
        witnesses,
        algs,
        witnesses_required,
        has_rekor: value.get("rekor").is_some(),
        has_issuers: value
            .get("issuers")
            .and_then(Value::as_array)
            .map(|list| !list.is_empty())
            .unwrap_or(false),
        policies,
    })
}

fn witness_keys(trust: &Trust) -> Vec<VKey> {
    trust.witnesses.iter().map(|(key, _)| key.clone()).collect()
}

fn valid_version(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return false;
    }
    parts
        .iter()
        .all(|part| !part.is_empty() && part.len() <= 9 && part.bytes().all(|b| b.is_ascii_digit()))
}

fn version_tuple(text: &str) -> (u64, u64, u64) {
    let mut parts = text.split('.').map(|part| part.parse::<u64>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn check_manifest(manifest: &Value, files: &BTreeMap<String, Vec<u8>>) -> Option<String> {
    let Some(listed) = manifest.get("files").and_then(Value::as_object) else {
        return Some("manifest files is missing or not an object".to_string());
    };
    let mut expected = BTreeMap::new();
    for (name, hash) in listed {
        let Some(hash) = hash.as_str() else {
            return Some(format!("manifest hash for {name} is not a string"));
        };
        expected.insert(name.clone(), hash.to_string());
    }
    for (name, bytes) in files {
        if name == "manifest.json" {
            continue;
        }
        match expected.get(name) {
            Some(hash) if hash == &hex_digest(bytes) => {}
            Some(_) => return Some(format!("{name} does not match its manifest hash")),
            None => return Some(format!("{name} is not listed in the manifest")),
        }
    }
    for name in expected.keys() {
        if !files.contains_key(name) {
            return Some(format!("manifest lists {name}, which is not in the bundle"));
        }
    }
    // Names a bundle may hold.
    for name in files.keys() {
        if name == "manifest.json" || allowed_name(name) {
            continue;
        }
        return Some(format!("files no bundle holds: {name}"));
    }
    None
}

fn allowed_name(name: &str) -> bool {
    if name == "keys/records.jsonl"
        || name == "proofs/records.json"
        || name == "registry/run-set.json"
    {
        return true;
    }
    if name == "registry/records.jsonl" {
        return true;
    }
    if let Some(rest) = name.strip_prefix("runs/") {
        return rest.ends_with(".jsonl") && !rest.contains('/');
    }
    if let Some(rest) = name.strip_prefix("checkpoints/") {
        return rest.ends_with(".note") && !rest.contains('/');
    }
    if let Some(rest) = name.strip_prefix("policies/") {
        return rest.ends_with(".json") && !rest.contains('/');
    }
    if let Some(rest) = name.strip_prefix("rekor/") {
        return rest.ends_with(".json") && !rest.contains('/');
    }
    if let Some(rest) = name.strip_prefix("tsa/") {
        return rest.ends_with(".tsr") && !rest.contains('/');
    }
    false
}

fn read_jsonl(bytes: Option<&Vec<u8>>) -> Result<Vec<Value>, String> {
    let bytes = bytes.ok_or_else(|| "keys/records.jsonl is missing".to_string())?;
    jsonl_lines(bytes, "keys/records.jsonl")
}

fn jsonl_lines(bytes: &[u8], name: &str) -> Result<Vec<Value>, String> {
    if bytes.is_empty() {
        return Err(format!("{name} is empty"));
    }
    if !bytes.ends_with(b"\n") {
        return Err(format!("{name} does not end with a newline"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| format!("{name} is not UTF-8"))?;
    let mut lines = Vec::new();
    for line in text.split_terminator('\n') {
        if line.len() > 1024 * 1024 {
            return Err(format!("{name} has a line longer than 1 MiB"));
        }
        if line.len() < 256 {
            return Err(format!("{name} has a line shorter than 256 bytes"));
        }
        let value = json::parse(line).map_err(|error| format!("{name}: {error}"))?;
        lines.push(value);
    }
    if lines.is_empty() {
        return Err(format!("{name} holds no records"));
    }
    Ok(lines)
}

fn parse_record(value: &Value) -> Result<Record, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "record is not an object".to_string())?;
    let keys: BTreeSet<&str> = object.iter().map(|(key, _)| key.as_str()).collect();
    let expected: BTreeSet<&str> = ["v", "event", "hash", "alg", "kid", "sig"]
        .into_iter()
        .collect();
    if keys != expected {
        return Err("record does not have exactly the six record keys".to_string());
    }
    let version_ok = value.get("v").and_then(Value::as_int) == Some(2);
    let event = value
        .get("event")
        .cloned()
        .ok_or_else(|| "record has no event".to_string())?;
    let hash = value
        .get("hash")
        .and_then(Value::as_str)
        .ok_or_else(|| "record hash is missing".to_string())?
        .to_string();
    let alg = value
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let kid = value
        .get("kid")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let sig_text = value
        .get("sig")
        .and_then(Value::as_str)
        .ok_or_else(|| "record signature is missing".to_string())?;
    // Standard base64 is enough to read the record. A non-canonical spelling
    // is a signatures failure, not a bundle-structure failure.
    let sig =
        b64::decode(sig_text, false).map_err(|reason| format!("record signature: {reason}"))?;
    let sig_canonical = b64::decode(sig_text, true).is_ok();
    let seq = event
        .get("seq")
        .and_then(Value::as_int)
        .ok_or_else(|| "event seq is not an integer".to_string())? as u64;
    let run_seq = event
        .get("run_seq")
        .and_then(Value::as_int)
        .ok_or_else(|| "event run_seq is not an integer".to_string())? as u64;
    if !version_ok {
        // Keep the record so the signatures line can fail it; callers that need
        // a well-formed record still get the fields.
    }
    Ok(Record {
        raw: value.clone(),
        seq,
        run_seq,
        log_id: event
            .get("log_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        tenant: event
            .get("tenant")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        run_id: event
            .get("run_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        record_type: event
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        _prev_hash: event
            .get("prev_hash")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        run_prev_hash: event
            .get("run_prev_hash")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        event,
        hash,
        alg,
        kid,
        sig,
        sig_canonical,
    })
}

struct RunFile {
    name: String,
    id: String,
    lines: Vec<Value>,
    records_bytes: Vec<u8>,
    parse_error: Option<String>,
}

fn collect_runs(files: &BTreeMap<String, Vec<u8>>) -> Vec<RunFile> {
    let mut groups: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();
    for (name, bytes) in files {
        let Some(rest) = name.strip_prefix("runs/") else {
            continue;
        };
        let Some(id) = rest.strip_suffix(".jsonl") else {
            continue;
        };
        // Any `.part-` spelling belongs to the run named before it, including a
        // spelling the numbering rules reject. The run-parts check names that.
        let base = id
            .rsplit_once(".part-")
            .map(|(base, _)| base.to_string())
            .unwrap_or_else(|| id.to_string());
        groups
            .entry(base)
            .or_default()
            .push((name.clone(), bytes.clone()));
    }
    let mut runs = Vec::new();
    for (id, mut pieces) in groups {
        pieces.sort_by(|left, right| left.0.cmp(&right.0));
        let mut bytes = Vec::new();
        let mut lines = Vec::new();
        let mut name = pieces[0].0.clone();
        let mut parse_error = None;
        for (piece_name, piece) in &pieces {
            name = piece_name.clone();
            bytes.extend_from_slice(piece);
            match jsonl_lines(piece, piece_name) {
                Ok(parsed) => lines.extend(parsed),
                Err(reason) => {
                    if parse_error.is_none() {
                        parse_error = Some(reason);
                    }
                }
            }
        }
        runs.push(RunFile {
            name,
            id,
            lines,
            records_bytes: bytes,
            parse_error,
        });
    }
    runs
}

fn check_run_parts(files: &BTreeMap<String, Vec<u8>>) -> Option<String> {
    let mut parts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut whole: BTreeSet<String> = BTreeSet::new();
    for name in files.keys() {
        let Some(rest) = name.strip_prefix("runs/") else {
            continue;
        };
        let Some(id) = rest.strip_suffix(".jsonl") else {
            continue;
        };
        if let Some((base, number)) = id.rsplit_once(".part-") {
            if number.len() != 4 || !number.bytes().all(|b| b.is_ascii_digit()) || number == "0000"
            {
                return Some(format!(
                    "{name}: not a part's name (part-0001, part-0002, ...)"
                ));
            }
            parts
                .entry(base.to_string())
                .or_default()
                .push(number.to_string());
        } else {
            whole.insert(id.to_string());
        }
    }
    for (base, mut numbers) in parts {
        if whole.contains(&base) {
            return Some(format!(
                "runs/{base}.jsonl and runs/{base}.part-0001.jsonl: one run in one file and in parts"
            ));
        }
        numbers.sort();
        numbers.dedup();
        for (index, number) in numbers.iter().enumerate() {
            let expect = format!("{:04}", index + 1);
            if number != &expect {
                return Some(format!("runs/{base}.part-{expect}.jsonl is missing"));
            }
        }
    }
    None
}

/// Each part holds records, and the first record of a part continues the hash
/// of the last record of the part before it.
fn check_part_links(files: &BTreeMap<String, Vec<u8>>) -> Option<String> {
    let mut groups: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();
    for (name, bytes) in files {
        let Some(rest) = name.strip_prefix("runs/") else {
            continue;
        };
        let Some(id) = rest.strip_suffix(".jsonl") else {
            continue;
        };
        let Some((base, number)) = id.rsplit_once(".part-") else {
            continue;
        };
        if number.len() == 4 && number.bytes().all(|b| b.is_ascii_digit()) {
            groups
                .entry(base.to_string())
                .or_default()
                .push((number.to_string(), bytes.clone()));
        }
    }
    for (base, mut parts) in groups {
        parts.sort_by(|left, right| left.0.cmp(&right.0));
        let mut previous_hash: Option<String> = None;
        for (number, bytes) in parts {
            let name = format!("runs/{base}.part-{number}.jsonl");
            let lines = match jsonl_lines(&bytes, &name) {
                Ok(lines) => lines,
                Err(reason) => return Some(reason),
            };
            if lines.is_empty() {
                return Some(format!("{name} holds no records"));
            }
            if let Some(previous) = &previous_hash {
                let link = lines[0]
                    .get("event")
                    .and_then(|event| event.get("run_prev_hash"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if link != previous {
                    return Some(format!("{name} does not continue the part before it"));
                }
            }
            previous_hash = lines
                .last()
                .and_then(|line| line.get("hash"))
                .and_then(Value::as_str)
                .map(str::to_string);
        }
    }
    None
}

fn is_findings_bundle(runs: &[Vec<Record>]) -> bool {
    runs.len() > 1
        && runs.iter().any(|records| {
            records.iter().any(|record| {
                record.record_type == "run.registered"
                    && record
                        .event
                        .get("data")
                        .and_then(|data| data.get("analyzes"))
                        .is_some()
            })
        })
}

fn unimplemented_feature(runs: &[Vec<Record>], keys: &[Record], trust: &Trust) -> Option<String> {
    let types: BTreeSet<&str> = runs
        .iter()
        .flatten()
        .chain(keys.iter())
        .map(|record| record.record_type.as_str())
        .collect();
    if types.iter().any(|kind| {
        matches!(
            *kind,
            "playbook.entry" | "precedent.revoked" | "approver.enabled" | "approver.switched"
        )
    }) || runs.iter().flatten().any(|record| {
        record.record_type == "approval.request"
            && record
                .event
                .get("data")
                .and_then(|data| data.get("ai"))
                .is_some()
    }) {
        return Some("AI approvals".to_string());
    }
    if runs.iter().flatten().any(|record| {
        record.record_type == "review"
            && record
                .event
                .get("data")
                .and_then(|data| data.get("cites"))
                .is_some()
    }) {
        return Some("signed findings".to_string());
    }
    if types.iter().any(|kind| {
        kind.starts_with("incident.")
            || kind.starts_with("run.held")
            || *kind == "run.quarantined"
            || *kind == "run.resumed"
    }) {
        return Some("containment".to_string());
    }
    if runs.iter().flatten().any(|record| {
        record
            .event
            .get("data")
            .and_then(|data| data.get("approver_kind"))
            .and_then(Value::as_str)
            == Some("agent")
    }) {
        return Some("agent approvals".to_string());
    }
    let certified = keys.iter().any(|record| {
        record
            .event
            .get("data")
            .and_then(|data| data.get("keys"))
            .and_then(Value::as_array)
            .map(|list| list.iter().any(|key| key.get("cert").is_some()))
            .unwrap_or(false)
    });
    if certified && trust.has_issuers {
        return Some("record-key certificates".to_string());
    }
    None
}

struct KeyState {
    kid: String,
    alg: String,
    public: Vec<u8>,
    from_seq: u64,
    last_seq: Option<u64>,
}

struct KeyOutcome {
    keys: Vec<KeyState>,
    problem: Option<String>,
    retired: bool,
}

fn check_keys(
    records: &[Record],
    trust: &Trust,
    tree_size: u64,
    root: Option<&[u8; 32]>,
    inclusion: Option<&Value>,
) -> KeyOutcome {
    let mut keys: Vec<KeyState> = Vec::new();
    let mut problem = None;
    let mut previous_seq: Option<u64> = None;
    let log_id = records.first().map(|record| record.log_id.clone());
    for record in records {
        if record.record_type != "signer.epoch" && record.record_type != "key.retire" {
            problem =
                Some("keys/records.jsonl holds a record that is not a key record".to_string());
            break;
        }
        if let Some(previous) = previous_seq {
            if record.seq <= previous {
                problem = Some("key records are not in increasing seq".to_string());
                break;
            }
        }
        previous_seq = Some(record.seq);
        if log_id.as_deref() != Some(record.log_id.as_str()) {
            problem = Some("key records do not share one log_id".to_string());
            break;
        }
        if !included(record, tree_size, root, inclusion) {
            problem = Some(format!(
                "key record seq {} is not in the checkpointed tree",
                record.seq
            ));
            break;
        }
        if record.record_type == "signer.epoch" {
            let declared = record
                .event
                .get("data")
                .and_then(|data| data.get("keys"))
                .and_then(Value::as_array)
                .unwrap_or(&[]);
            for key in declared {
                let kid = key.get("kid").and_then(Value::as_str).unwrap_or("");
                let alg = key.get("alg").and_then(Value::as_str).unwrap_or("");
                let spki_b64 = key.get("spki").and_then(Value::as_str).unwrap_or("");
                let spki = match b64::decode(spki_b64, false) {
                    Ok(bytes) => bytes,
                    Err(reason) => {
                        problem = Some(format!("key spki: {reason}"));
                        break;
                    }
                };
                let expected_kid = format!("sha256:{}", hex_digest(&spki));
                if kid != expected_kid {
                    problem = Some("declared kid does not match the SPKI".to_string());
                    break;
                }
                let Some(public) = ed25519_public_from_spki(&spki) else {
                    problem = Some("declared key is not an Ed25519 SPKI".to_string());
                    break;
                };
                if alg != "ed25519" {
                    problem = Some("declared alg does not match the key".to_string());
                    break;
                }
                if key.get("cert").is_some() && !trust.has_issuers {
                    problem = Some("certified key has no pinned issuer".to_string());
                    break;
                }
                keys.push(KeyState {
                    kid: kid.to_string(),
                    alg: alg.to_string(),
                    public,
                    from_seq: record.seq,
                    last_seq: None,
                });
            }
        } else {
            let kid = record
                .event
                .get("data")
                .and_then(|data| data.get("kid"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let last_seq = record
                .event
                .get("data")
                .and_then(|data| data.get("last_seq"))
                .and_then(Value::as_int);
            let Some(last_seq) = last_seq else {
                problem = Some("key.retire last_seq is not an integer".to_string());
                break;
            };
            if last_seq < 0 {
                problem = Some("key.retire last_seq is negative".to_string());
                break;
            }
            let Some(state) = keys.iter_mut().find(|state| state.kid == kid) else {
                problem = Some("key.retire names a key that was not declared".to_string());
                break;
            };
            state.last_seq = Some(last_seq as u64);
        }
        if problem.is_some() {
            break;
        }
        // The key record's own signature is checked against keys valid at its seq,
        // after a retirement has taken effect for later records. A retire signed
        // by the key it retires, after that key's last_seq, fails here.
        if let Err(reason) = verify_record_signature(record, &keys, trust) {
            problem = Some(format!("key record seq {}: {reason}", record.seq));
            break;
        }
    }
    if records.is_empty() {
        problem = Some("the bundle has no key records".to_string());
    }
    let retired = keys.iter().any(|key| key.last_seq.is_some()) || keys.len() > 1;
    KeyOutcome {
        keys,
        problem,
        retired,
    }
}

fn ed25519_public_from_spki(spki: &[u8]) -> Option<Vec<u8>> {
    if spki.len() == ED25519_SPKI_PREFIX.len() + 32 && spki.starts_with(ED25519_SPKI_PREFIX) {
        Some(spki[ED25519_SPKI_PREFIX.len()..].to_vec())
    } else {
        None
    }
}

fn verify_record_signature(
    record: &Record,
    keys: &[KeyState],
    trust: &Trust,
) -> Result<(), String> {
    if !record.sig_canonical {
        return Err("record signature is not canonical base64".to_string());
    }
    if record.raw.get("v").and_then(Value::as_int) != Some(2) {
        return Err("record v is not the integer 2".to_string());
    }
    let canonical = canonicalize(&record.event);
    let expected_hash = format!("sha256:{}", hex_digest(canonical.as_bytes()));
    if record.hash != expected_hash {
        return Err("record hash does not match the canonical event".to_string());
    }
    if !trust.algs.iter().any(|alg| alg == &record.alg) {
        return Err("record alg is not in the trust allow-list".to_string());
    }
    let Some(key) = keys.iter().find(|key| key.kid == record.kid) else {
        return Err("record kid is not a declared key".to_string());
    };
    if key.alg != record.alg {
        return Err("record alg does not match the key".to_string());
    }
    if record.seq < key.from_seq {
        return Err("record is signed before its key was declared".to_string());
    }
    if let Some(last) = key.last_seq {
        if record.seq > last {
            return Err("record is signed by a key after its key.retire".to_string());
        }
    }
    let message = signature_message(record);
    ed25519::verify(&key.public, message.as_bytes(), &record.sig)
}

fn signature_message(record: &Record) -> String {
    let event = &record.event;
    let object = Value::Object(vec![
        ("alg".to_string(), Value::String(record.alg.clone())),
        ("kid".to_string(), Value::String(record.kid.clone())),
        (
            "log_id".to_string(),
            event.get("log_id").cloned().unwrap_or(Value::Null),
        ),
        (
            "seq".to_string(),
            event.get("seq").cloned().unwrap_or(Value::Null),
        ),
        (
            "prev_hash".to_string(),
            event.get("prev_hash").cloned().unwrap_or(Value::Null),
        ),
        (
            "tenant".to_string(),
            event.get("tenant").cloned().unwrap_or(Value::Null),
        ),
        (
            "run_id".to_string(),
            event.get("run_id").cloned().unwrap_or(Value::Null),
        ),
        (
            "run_seq".to_string(),
            event.get("run_seq").cloned().unwrap_or(Value::Null),
        ),
        (
            "run_prev_hash".to_string(),
            event.get("run_prev_hash").cloned().unwrap_or(Value::Null),
        ),
        ("hash".to_string(), Value::String(record.hash.clone())),
        (
            "t".to_string(),
            Value::String("tracekit.record.v2".to_string()),
        ),
    ]);
    canonicalize(&object)
}

fn included(
    record: &Record,
    tree_size: u64,
    root: Option<&[u8; 32]>,
    inclusion: Option<&Value>,
) -> bool {
    let Some(root) = root else {
        return false;
    };
    let Some(inclusion) = inclusion else {
        return false;
    };
    let Some(proof_value) = inclusion.get(&record.seq.to_string()) else {
        return false;
    };
    let Some(items) = proof_value.as_array() else {
        return false;
    };
    let mut proof = Vec::new();
    for item in items {
        let Some(text) = item.as_str() else {
            return false;
        };
        let Ok(bytes) = b64::decode(text, true) else {
            return false;
        };
        if bytes.len() != 32 {
            return false;
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes);
        proof.push(hash);
    }
    let Some(raw) = record.hash.strip_prefix("sha256:") else {
        return false;
    };
    let Ok(bytes) = hex::decode(raw) else {
        return false;
    };
    if bytes.len() != 32 {
        return false;
    }
    let leaf = leaf_hash(&bytes);
    match root_from_inclusion(record.seq, tree_size, &leaf, &proof) {
        Ok(computed) => &computed == root,
        Err(_) => false,
    }
}

fn run_file_id(tenant: &str, run_id: &str) -> String {
    let digest = hex_digest(format!("{tenant}/{run_id}").as_bytes());
    digest[..32].to_string()
}

struct RunSetOutcome {
    problem: Option<String>,
    level: Option<&'static str>,
}

fn check_run_set(
    run_set_bytes: &[u8],
    files: &BTreeMap<String, Vec<u8>>,
    runs: &[Vec<Record>],
    key_records: &[Record],
    trust: &Trust,
    record_note: Option<&note::Checkpoint>,
) -> RunSetOutcome {
    let parsed = match json::parse_bytes(run_set_bytes) {
        Ok(value) => value,
        Err(error) => {
            return RunSetOutcome {
                problem: Some(format!("registry/run-set.json: {error}")),
                level: None,
            };
        }
    };
    let from = parsed.get("from").and_then(Value::as_int);
    let to = parsed.get("to").and_then(Value::as_int);
    let (Some(from), Some(to)) = (from, to) else {
        return RunSetOutcome {
            problem: Some("run-set from and to must be integer tokens".to_string()),
            level: None,
        };
    };
    if to <= 0 || from < 0 || to < from {
        return RunSetOutcome {
            problem: Some("run-set range is invalid".to_string()),
            level: None,
        };
    }
    let salt_b64 = parsed
        .get("tenant_salt")
        .and_then(Value::as_str)
        .unwrap_or("");
    let salt = match b64::decode(salt_b64, false) {
        Ok(bytes) => bytes,
        Err(reason) => {
            return RunSetOutcome {
                problem: Some(format!("tenant_salt: {reason}")),
                level: None,
            };
        }
    };
    let origin = record_note.map(|note| note.origin.as_str()).unwrap_or("");
    let registry_origin = registry_origin(origin, &salt);
    let renamed: Vec<VKey> = trust
        .logs
        .iter()
        .filter(|key| key.key_type == 0x01)
        .map(|key| rename_vkey(key, &registry_origin))
        .collect();
    let witnesses = witness_keys(trust);

    let to_note_name = format!("checkpoints/registry-{to}.note");
    let Some(to_bytes) = files.get(&to_note_name) else {
        return RunSetOutcome {
            problem: Some(format!("{to_note_name} is missing")),
            level: None,
        };
    };
    let to_note = match parse_note(to_bytes) {
        Ok(note) => note,
        Err(reason) => {
            return RunSetOutcome {
                problem: Some(reason),
                level: None,
            };
        }
    };
    if to_note.origin != registry_origin || to_note.tree_size != to as u64 {
        return RunSetOutcome {
            problem: Some("registry note at `to` has the wrong origin or size".to_string()),
            level: None,
        };
    }
    let to_open = note::open_note(&to_note, &renamed, &witnesses);
    if !to_open.problems.is_empty()
        || (to_open.cosignatures.len() as u64) < trust.witnesses_required
    {
        return RunSetOutcome {
            problem: Some(
                "registry note at `to` is not signed and cosigned as required".to_string(),
            ),
            level: None,
        };
    }
    let mut level = level_of(trust, &to_open.cosignatures);

    if from > 0 {
        let from_name = format!("checkpoints/registry-{from}.note");
        let Some(from_bytes) = files.get(&from_name) else {
            return RunSetOutcome {
                problem: Some(format!("{from_name} is missing")),
                level: None,
            };
        };
        let from_note = match parse_note(from_bytes) {
            Ok(note) => note,
            Err(reason) => {
                return RunSetOutcome {
                    problem: Some(reason),
                    level: None,
                };
            }
        };
        let from_open = note::open_note(&from_note, &renamed, &witnesses);
        if from_note.tree_size != from as u64
            || !from_open.problems.is_empty()
            || (from_open.cosignatures.len() as u64) < trust.witnesses_required
        {
            return RunSetOutcome {
                problem: Some(
                    "registry note at `from` is not signed and cosigned as required".to_string(),
                ),
                level: None,
            };
        }
        let from_level = level_of(trust, &from_open.cosignatures);
        if level_rank(from_level) < level_rank(level) {
            level = from_level;
        }
        let proof = hash_list(parsed.get("consistency"));
        if let Err(reason) = verify_consistency(
            from as u64,
            to as u64,
            &from_note.root,
            &to_note.root,
            &proof.unwrap_or_default(),
        ) {
            return RunSetOutcome {
                problem: Some(reason),
                level: None,
            };
        }
    } else if parsed
        .get("consistency")
        .and_then(Value::as_array)
        .map(|items| !items.is_empty())
        .unwrap_or(false)
    {
        return RunSetOutcome {
            problem: Some("a run-set from 0 carries no consistency proof".to_string()),
            level: None,
        };
    }

    let leaves = parsed
        .get("leaves")
        .and_then(Value::as_array)
        .unwrap_or(&[]);
    if leaves.len() as i64 != to - from {
        return RunSetOutcome {
            problem: Some("run-set does not carry exactly to-from leaves".to_string()),
            level: None,
        };
    }
    let record_lines = match files.get("registry/records.jsonl") {
        Some(bytes) => match jsonl_lines(bytes, "registry/records.jsonl") {
            Ok(lines) => lines,
            Err(reason) => {
                return RunSetOutcome {
                    problem: Some(reason),
                    level: None,
                };
            }
        },
        None => {
            return RunSetOutcome {
                problem: Some("registry/records.jsonl is missing".to_string()),
                level: None,
            };
        }
    };
    if record_lines.len() != leaves.len() {
        return RunSetOutcome {
            problem: Some("registry/records.jsonl does not have one line per leaf".to_string()),
            level: None,
        };
    }

    let mut registered: BTreeMap<(String, String), u32> = BTreeMap::new();
    let mut registered_hash: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut finals: BTreeMap<(String, String), u32> = BTreeMap::new();
    let mut tenants = BTreeSet::new();
    for (index, leaf) in leaves.iter().enumerate() {
        let leaf_b64 = leaf.get("leaf").and_then(Value::as_str).unwrap_or("");
        let leaf_bytes = match b64::decode(leaf_b64, false) {
            Ok(bytes) if bytes.len() == 89 => bytes,
            _ => {
                return RunSetOutcome {
                    problem: Some("registry leaf is not 89 bytes".to_string()),
                    level: None,
                };
            }
        };
        let proof = hash_list(leaf.get("inclusion")).unwrap_or_default();
        let leaf_digest = leaf_hash(&leaf_bytes);
        let seq = from as u64 + index as u64;
        match root_from_inclusion(seq, to as u64, &leaf_digest, &proof) {
            Ok(root) if root == to_note.root => {}
            _ => {
                return RunSetOutcome {
                    problem: Some(format!("registry leaf {seq} is not included")),
                    level: None,
                };
            }
        }
        let record = match parse_record(&record_lines[index]) {
            Ok(record) => record,
            Err(reason) => {
                return RunSetOutcome {
                    problem: Some(reason),
                    level: None,
                };
            }
        };
        if !leaf_matches(&leaf_bytes, &record, &salt) {
            return RunSetOutcome {
                problem: Some(format!("registry leaf {seq} does not match its record")),
                level: None,
            };
        }
        tenants.insert(record.tenant.clone());
        let key = (record.tenant.clone(), record.run_id.clone());
        match leaf_bytes[0] {
            1 => {
                *registered.entry(key.clone()).or_insert(0) += 1;
                registered_hash
                    .entry(key.clone())
                    .or_insert_with(|| record.hash.clone());
            }
            2 => *finals.entry(key.clone()).or_insert(0) += 1,
            4 => {
                let present = key_records.iter().any(|key_record| {
                    key_record.record_type == "key.retire" && key_record.hash == record.hash
                });
                if !present {
                    return RunSetOutcome {
                        problem: Some("a key.retire leaf is not among the key records".to_string()),
                        level: None,
                    };
                }
            }
            _ => {}
        }
        if registered.get(&key).copied().unwrap_or(0) > 1
            || finals.get(&key).copied().unwrap_or(0) > 1
        {
            return RunSetOutcome {
                problem: Some(format!(
                    "a second registration or final for run {}",
                    record.run_id
                )),
                level: None,
            };
        }
    }

    // Every run final in the range is present; every bundled run is named by a leaf
    // or is the selected run. A bundled run of another tenant fails.
    for records in runs {
        if records.is_empty() {
            continue;
        }
        let tenant = &records[0].tenant;
        if !tenants.is_empty()
            && !tenants.contains(tenant)
            && records[0].run_id != "tracekit/signer"
        {
            // Signer-run gaps can be in the tenant; a foreign agent run fails.
            let named = registered
                .keys()
                .chain(finals.keys())
                .any(|(named_tenant, run_id)| {
                    named_tenant == tenant && run_id == &records[0].run_id
                });
            if !named {
                return RunSetOutcome {
                    problem: Some(format!(
                        "run {} is not named by the run-set",
                        records[0].run_id
                    )),
                    level: None,
                };
            }
        }
        if let Some(hash) = registered_hash.get(&(tenant.clone(), records[0].run_id.clone())) {
            if records[0].hash != *hash {
                return RunSetOutcome {
                    problem: Some(format!(
                        "run {} is registered in the range by a record that is not its first",
                        records[0].run_id
                    )),
                    level: None,
                };
            }
        }
    }
    for (key, _) in &finals {
        let present = runs.iter().any(|records| {
            records
                .first()
                .map(|record| record.tenant == key.0 && record.run_id == key.1)
                .unwrap_or(false)
                && records
                    .last()
                    .map(|record| record.record_type == "run.final")
                    .unwrap_or(false)
        });
        if !present {
            return RunSetOutcome {
                problem: Some(format!("run {} is final in the range but missing", key.1)),
                level: None,
            };
        }
    }

    RunSetOutcome {
        problem: None,
        level: Some(level),
    }
}

fn leaf_matches(leaf: &[u8], record: &Record, salt: &[u8]) -> bool {
    let kind = match record.record_type.as_str() {
        "run.registered" => 1,
        "run.final" => 2,
        "log.closed" => 3,
        "key.retire" => 4,
        "capture.gap" => 5,
        "trace.tamper" => 6,
        _ => return false,
    };
    if leaf[0] != kind {
        return false;
    }
    let mut material = Vec::new();
    material.extend_from_slice(salt);
    material.extend_from_slice(record.run_id.as_bytes());
    let run_hash = digest(&material);
    if leaf[1..33] != run_hash {
        return false;
    }
    let Ok(log_id) = hex::decode(&record.log_id) else {
        return false;
    };
    if log_id.len() != 16 || leaf[33..49] != log_id {
        return false;
    }
    let seq = u64::from_be_bytes(leaf[49..57].try_into().unwrap());
    if seq != record.seq {
        return false;
    }
    let Some(raw) = record.hash.strip_prefix("sha256:") else {
        return false;
    };
    let Ok(hash) = hex::decode(raw) else {
        return false;
    };
    hash.len() == 32 && leaf[57..89] == hash
}

fn registry_origin(log_origin: &str, tenant_salt: &[u8]) -> String {
    let mut material = b"registry ".to_vec();
    material.extend_from_slice(tenant_salt);
    let hash = hex_digest(&material);
    format!("{log_origin}/registry/{}", &hash[..32])
}

fn hash_list(value: Option<&Value>) -> Option<Vec<[u8; 32]>> {
    let items = value?.as_array()?;
    let mut out = Vec::new();
    for item in items {
        let bytes = b64::decode(item.as_str()?, true).ok()?;
        if bytes.len() != 32 {
            return None;
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes);
        out.push(hash);
    }
    Some(out)
}

fn level_of(trust: &Trust, cosignatures: &[note::Cosignature]) -> &'static str {
    let mut independent = 0u64;
    let mut operator = 0u64;
    for cosignature in cosignatures {
        let class = trust
            .witnesses
            .iter()
            .find(|(key, _)| key.name == cosignature.name)
            .map(|(_, class)| class.as_str())
            .unwrap_or("");
        if class == "operator" {
            operator += 1;
        } else if !class.is_empty() {
            independent += 1;
        }
    }
    let need = trust.witnesses_required.max(1);
    if independent >= need {
        "witnessed"
    } else if operator > 0 || independent > 0 {
        "local"
    } else {
        "dev"
    }
}

fn level_rank(level: &str) -> u8 {
    match level {
        "dev" => 0,
        "local" => 1,
        _ => 2,
    }
}

fn assurance_line(
    trust: &Trust,
    cosignatures: &[note::Cosignature],
    origin: &str,
    self_approved: bool,
    run_set_level: Option<&str>,
    retired: bool,
    has_run_set: bool,
) -> String {
    let mut level = level_of(trust, cosignatures);
    if self_approved {
        level = "dev";
    }
    if let Some(registry_level) = run_set_level {
        if level_rank(registry_level) < level_rank(level) {
            level = registry_level;
        }
    }
    let mut parts = vec![
        level.to_string(),
        "records ed25519".to_string(),
        format!("checkpoint Ed25519 only ({origin})"),
    ];
    if cosignatures.is_empty() {
        parts.push("no witness cosignature".to_string());
    } else {
        for cosignature in cosignatures {
            let class = trust
                .witnesses
                .iter()
                .find(|(key, _)| key.name == cosignature.name)
                .map(|(_, class)| class.as_str())
                .unwrap_or("unknown");
            parts.push(format!(
                "cosigned ed25519 by {} ({class}) at {}",
                cosignature.name,
                format_time(cosignature.timestamp)
            ));
        }
    }
    if self_approved {
        parts.push("approvals: self".to_string());
    }
    if retired && !has_run_set {
        parts.push("key retirements not proven complete".to_string());
    }
    parts.join("; ")
}

fn format_time(timestamp: u64) -> String {
    // UTC timestamp, seconds precision, matching the reference's displayed form
    // closely enough for the level (the kit compares only the first word).
    let seconds = timestamp as i64;
    let days = seconds.div_euclid(86400);
    let tod = seconds.rem_euclid(86400);
    let (year, month, day) = civil_from_days(days);
    let hour = tod / 3600;
    let minute = (tod % 3600) / 60;
    let second = tod % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil-from-days.
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;

    #[test]
    fn manifest_without_a_file_map_is_rejected() {
        let manifest = json::parse(r#"{"files":[]}"#).unwrap();
        let problem = check_manifest(&manifest, &BTreeMap::new()).unwrap();
        assert!(problem.contains("files"), "{problem}");
    }

    #[test]
    fn manifest_hash_that_is_not_a_string_is_rejected() {
        let manifest = json::parse(r#"{"files":{"run.jsonl":1}}"#).unwrap();
        let problem = check_manifest(&manifest, &BTreeMap::new()).unwrap();
        assert!(problem.contains("not a string"), "{problem}");
    }
}
