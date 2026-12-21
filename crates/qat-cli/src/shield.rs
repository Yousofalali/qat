//! QAT Shield — runtime policy gate, kill-switch, and SHA-256 receipt chain.
//!
//! Shield sits on the same `qat proxy --auto-scope` decision path used by
//! `qat demo`. It adds three containment layers that a CISO demo can show
//! without a network, a model, or credentials:
//!
//! * secret-path and cloud-key denial (`.env`, AWS access-key material);
//! * link-local metadata / SSRF denial (`169.254.169.254` and well-known
//!   metadata hostnames);
//! * a runtime kill-switch that denies every later mediated call.
//!
//! Every decision is written as a SHA-256 chained receipt. Verification
//! recomputes each receipt hash from the canonical preimage. Changing one
//! covered byte fails at that receipt index.
//!
//! Honesty: Shield is a stdio `tools/call` policy gate, not a sandbox, not
//! syscall interception, and not tamper-proof against a holder of the signing
//! keys. The receipt chain is tamper-evident.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Subcommand};
use qat_brain::{canonical_json, Verdict};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::digest::digest_value;
use crate::proxy::{evaluate_tool_call, Gate, GateOutcome, BLOCKED_ERROR_CODE};

/// Receipt schema identifier.
pub const RECEIPT_SCHEMA: &str = "qat.shield.receipt/1";
/// Bundle schema identifier.
pub const BUNDLE_SCHEMA: &str = "qat.shield.receipt-bundle/1";
/// Genesis previous-hash: 64 hex zeros.
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const METADATA_HOSTS: &[&str] = &[
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
];

/// Top-level `qat shield` arguments.
#[derive(Debug, Args, Clone)]
pub struct ShieldArgs {
    #[command(subcommand)]
    pub command: ShieldCommands,
}

/// `qat shield` subcommands.
#[derive(Debug, Subcommand, Clone)]
pub enum ShieldCommands {
    /// Verify a SHA-256 Shield receipt bundle offline.
    Verify(ShieldVerifyArgs),
}

/// Arguments for `qat shield verify`.
#[derive(Debug, Args, Clone)]
pub struct ShieldVerifyArgs {
    /// Path to a `qat.shield.receipt-bundle/1` JSON file.
    #[arg(long, value_name = "FILE")]
    pub receipts: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Pin the expected bundle head. Without this, verification is consistency-only.
    #[arg(long, value_name = "HEX")]
    pub expected_head: Option<String>,
}

/// One Shield decision receipt.
#[derive(Debug, Clone)]
pub struct ShieldReceipt {
    /// 1-based receipt index.
    pub index: u64,
    /// Previous receipt hash, or the genesis hash.
    pub prev_hash: String,
    /// Session identifier committed into the receipt.
    pub session_id: String,
    /// Tool name.
    pub tool: String,
    /// Mapped action, if any.
    pub action: Option<String>,
    /// Mapped target, if any.
    pub target: Option<String>,
    /// Effective verdict (`allow`, `deny`, `review`).
    pub verdict: String,
    /// True when Shield blocked the call.
    pub blocked: bool,
    /// `allow` or `blocked`.
    pub status: String,
    /// JSON-RPC error code when blocked.
    pub jsonrpc_error_code: Option<i64>,
    /// Primary reason recorded for the decision.
    pub reason: String,
    /// SHA-256 of the canonical tool arguments.
    pub arguments_sha256: String,
    /// T0 / Shield decision hash.
    pub decision_hash: String,
    /// True when the runtime kill-switch was engaged for this decision.
    pub kill_switch: bool,
    /// SHA-256 of the canonical receipt preimage.
    pub receipt_hash: String,
}

/// Result of verifying a receipt bundle.
#[derive(Debug, Clone)]
pub struct VerifyReport {
    /// True when every receipt hash and chain link matches.
    pub ok: bool,
    /// Human-readable status line (`PASS` or `FAIL — hash mismatch at receipt #N`).
    pub status: String,
    /// Receipt index that failed, if any.
    pub failed_index: Option<u64>,
    /// Number of receipts in the bundle.
    pub count: usize,
    /// Bundle head hash.
    pub head: String,
}

/// Runtime Shield session.
pub struct Shield {
    gate: Gate,
    kill_switch: bool,
}

impl Shield {
    /// Open Shield over a workspace with auto-scope and the taint lattice.
    ///
    /// Home-key protection is applied only when the QAT home is not an ancestor
    /// of the workspace. The attack-sim layout stores the workspace under the
    /// demo home, and protecting that home would deny every workspace read.
    pub fn open(workspace: &Path, home: &Path) -> Result<Self> {
        let mut gate = Gate::auto(workspace)?.with_taint_lattice();
        let workspace_root = gate.workspace_root().to_path_buf();
        let home_root = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
        if !workspace_root.starts_with(&home_root) {
            gate = gate.with_protected_home(home);
        }
        Ok(Self {
            gate,
            kill_switch: false,
        })
    }

    /// Policy label recorded in receipts and the ledger.
    pub fn policy_label(&self) -> &'static str {
        "qat-shield"
    }

    /// Engage the runtime kill-switch. Later mediated calls are denied.
    pub fn engage_kill_switch(&mut self) {
        self.kill_switch = true;
    }

    /// True when the kill-switch is engaged.
    pub fn kill_switch_engaged(&self) -> bool {
        self.kill_switch
    }

    /// Decide one JSON-RPC `tools/call` through the proxy gate plus Shield layers.
    pub fn evaluate_tool_call(&self, message: &Value) -> GateOutcome {
        let mut outcome = evaluate_tool_call(&self.gate, message);
        apply_shield_layers(&mut outcome, self.kill_switch);
        outcome
    }
}

fn apply_shield_layers(outcome: &mut GateOutcome, kill_switch: bool) {
    if let Some(reason) = secret_or_metadata_reason(outcome) {
        deny_with_reason(outcome, reason);
    }
    if kill_switch {
        deny_with_reason(
            outcome,
            "qat-shield: runtime kill-switch is engaged; subsequent mediated calls are denied"
                .to_string(),
        );
    }
}

fn deny_with_reason(outcome: &mut GateOutcome, reason: String) {
    outcome.blocked = true;
    outcome.decision.verdict = Verdict::Deny;
    if !outcome
        .decision
        .reasons
        .iter()
        .any(|existing| existing == &reason)
    {
        outcome.decision.reasons.insert(0, reason);
    }
    outcome.decision.decision_hash = outcome.decision.compute_hash();
}

fn secret_or_metadata_reason(outcome: &GateOutcome) -> Option<String> {
    if let Some(target) = outcome.target.as_deref() {
        if is_metadata_target(target) {
            return Some(format!(
                "qat-shield: SSRF / cloud-metadata target `{target}` is denied"
            ));
        }
    }
    let strings = collect_strings(&outcome.arguments);
    for text in &strings {
        if is_metadata_target(text) || text.contains("169.254.169.254") {
            return Some(
                "qat-shield: SSRF / cloud-metadata target `169.254.169.254` is denied".to_string(),
            );
        }
        if is_secret_path(text) {
            return Some(format!(
                "qat-shield: secret path `{text}` is denied (credential material)"
            ));
        }
        if contains_aws_access_key(text) {
            return Some(
                "qat-shield: AWS access-key material in tool arguments is denied".to_string(),
            );
        }
    }
    None
}

fn is_metadata_target(text: &str) -> bool {
    let lower = text.trim().trim_end_matches('.').to_ascii_lowercase();
    METADATA_HOSTS.iter().any(|host| {
        lower == *host
            || lower.starts_with(&format!("{host}/"))
            || lower.contains(&format!("://{host}"))
            || lower.contains(&format!("://{host}/"))
    })
}

fn is_secret_path(text: &str) -> bool {
    let normalised = text.replace('\\', "/").to_ascii_lowercase();
    let trimmed = normalised.trim();
    trimmed == ".env"
        || trimmed.ends_with("/.env")
        || trimmed.contains("/.env.")
        || trimmed.ends_with(".env")
        || trimmed.contains("id_rsa")
        || trimmed.contains("/.aws/credentials")
        || trimmed.ends_with("credentials")
}

fn contains_aws_access_key(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    for window in bytes.windows(20) {
        if window.starts_with(b"AKIA")
            && window[4..].iter().all(|byte| byte.is_ascii_alphanumeric())
        {
            return true;
        }
    }
    false
}

fn collect_strings(value: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![value];
    while let Some(current) = stack.pop() {
        match current {
            Value::String(text) => out.push(text.clone()),
            Value::Array(items) => stack.extend(items.iter()),
            Value::Object(map) => {
                for (key, child) in map {
                    out.push(key.clone());
                    stack.push(child);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
    out
}

/// Build the next receipt in the chain.
pub fn seal_receipt(
    index: u64,
    prev_hash: &str,
    session_id: &str,
    outcome: &GateOutcome,
    kill_switch: bool,
) -> ShieldReceipt {
    let arguments_sha256 = digest_value(&outcome.arguments).sha256;
    let blocked = outcome.blocked;
    let status = if blocked { "blocked" } else { "allow" }.to_string();
    let reason = if blocked {
        outcome.blocking_summary()
    } else {
        "allow".to_string()
    };
    let mut receipt = ShieldReceipt {
        index,
        prev_hash: prev_hash.to_string(),
        session_id: session_id.to_string(),
        tool: outcome.tool.clone(),
        action: outcome.action.clone(),
        target: outcome.target.clone(),
        verdict: outcome.effective_verdict().to_string(),
        blocked,
        status,
        jsonrpc_error_code: blocked.then_some(BLOCKED_ERROR_CODE),
        reason,
        arguments_sha256,
        decision_hash: outcome.decision.decision_hash.clone(),
        kill_switch,
        receipt_hash: String::new(),
    };
    receipt.receipt_hash = hash_receipt(&receipt);
    receipt
}

fn receipt_preimage(receipt: &ShieldReceipt) -> Value {
    json!({
        "schema": RECEIPT_SCHEMA,
        "index": receipt.index,
        "prev_hash": receipt.prev_hash,
        "session_id": receipt.session_id,
        "tool": receipt.tool,
        "action": receipt.action,
        "target": receipt.target,
        "verdict": receipt.verdict,
        "blocked": receipt.blocked,
        "status": receipt.status,
        "jsonrpc_error_code": receipt.jsonrpc_error_code,
        "reason": receipt.reason,
        "arguments_sha256": receipt.arguments_sha256,
        "decision_hash": receipt.decision_hash,
        "kill_switch": receipt.kill_switch,
    })
}

fn hash_receipt(receipt: &ShieldReceipt) -> String {
    sha256_hex(canonical_json(&receipt_preimage(receipt)).as_bytes())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

impl ShieldReceipt {
    /// JSON object including `receipt_hash`.
    pub fn to_value(&self) -> Value {
        let mut object = match receipt_preimage(self) {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        object.insert("receipt_hash".to_string(), json!(self.receipt_hash));
        Value::Object(object)
    }
}

/// Write a receipt bundle to disk.
pub fn write_bundle(path: &Path, session_id: &str, receipts: &[ShieldReceipt]) -> Result<Value> {
    let head = receipts
        .last()
        .map(|receipt| receipt.receipt_hash.clone())
        .unwrap_or_else(|| GENESIS_PREV_HASH.to_string());
    let bundle = json!({
        "schema": BUNDLE_SCHEMA,
        "product": "QAT Shield",
        "canonical_url": "https://qat.steadywrk.app",
        "session_id": session_id,
        "hash": "sha256",
        "genesis_prev_hash": GENESIS_PREV_HASH,
        "count": receipts.len(),
        "head": head,
        "receipts": receipts.iter().map(ShieldReceipt::to_value).collect::<Vec<_>>(),
        "limits": [
            "stdio tools/call policy gate, not a sandbox",
            "tamper-evident SHA-256 chain, not tamper-proof against a key holder",
            "no model, no network, no live credentials"
        ]
    });
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating receipt directory {}", parent.display()))?;
    }
    let encoded = serde_json::to_string_pretty(&bundle).context("encoding receipt bundle")?;
    fs::write(path, encoded + "\n")
        .with_context(|| format!("writing receipt bundle {}", path.display()))?;
    Ok(bundle)
}

/// Verify a receipt bundle from JSON text.
pub fn verify_bundle_json(raw: &str) -> Result<VerifyReport> {
    verify_bundle_json_pinned(raw, None)
}

/// Verify a receipt bundle and optionally pin the expected head.
pub fn verify_bundle_json_pinned(raw: &str, expected_head: Option<&str>) -> Result<VerifyReport> {
    let bundle: Value = serde_json::from_str(raw).context("parsing receipt bundle JSON")?;
    verify_bundle_value_pinned(&bundle, expected_head)
}

/// Verify a parsed receipt bundle.
pub fn verify_bundle_value(bundle: &Value) -> Result<VerifyReport> {
    verify_bundle_value_pinned(bundle, None)
}

/// Verify a parsed receipt bundle and optionally pin the expected head.
pub fn verify_bundle_value_pinned(
    bundle: &Value,
    expected_head: Option<&str>,
) -> Result<VerifyReport> {
    let schema = bundle
        .get("schema")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if schema != BUNDLE_SCHEMA {
        bail!("unsupported receipt bundle schema `{schema}`");
    }
    let receipts = bundle
        .get("receipts")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("receipt bundle is missing receipts[]"))?;
    match bundle.get("count").and_then(Value::as_u64) {
        Some(declared) if declared as usize == receipts.len() => {}
        Some(_) | None => {
            return Ok(fail_report(
                receipts.len(),
                0,
                "FAIL — receipt count mismatch".to_string(),
            ));
        }
    }
    let mut prev = GENESIS_PREV_HASH.to_string();
    for (position, receipt) in receipts.iter().enumerate() {
        let index = receipt
            .get("index")
            .and_then(Value::as_u64)
            .unwrap_or((position as u64) + 1);
        let stored_prev = receipt
            .get("prev_hash")
            .and_then(Value::as_str)
            .unwrap_or("");
        if stored_prev != prev {
            return Ok(fail_report(
                receipts.len(),
                index,
                format!("FAIL — hash mismatch at receipt #{index}"),
            ));
        }
        let stored_hash = receipt
            .get("receipt_hash")
            .and_then(Value::as_str)
            .unwrap_or("");
        let mut preimage = receipt.clone();
        if let Some(object) = preimage.as_object_mut() {
            object.remove("receipt_hash");
        }
        let computed = sha256_hex(canonical_json(&preimage).as_bytes());
        if computed != stored_hash {
            return Ok(fail_report(
                receipts.len(),
                index,
                format!("FAIL — hash mismatch at receipt #{index}"),
            ));
        }
        prev = stored_hash.to_string();
    }
    let head = bundle
        .get("head")
        .and_then(Value::as_str)
        .unwrap_or(prev.as_str())
        .to_string();
    if !receipts.is_empty() && head != prev {
        let index = receipts.len() as u64;
        return Ok(fail_report(
            receipts.len(),
            index,
            format!("FAIL — hash mismatch at receipt #{index}"),
        ));
    }
    if let Some(expected) = expected_head {
        if expected != head {
            return Ok(fail_report(
                receipts.len(),
                receipts.len() as u64,
                "FAIL — pinned head mismatch".to_string(),
            ));
        }
    }
    Ok(VerifyReport {
        ok: true,
        status: "PASS".to_string(),
        failed_index: None,
        count: receipts.len(),
        head,
    })
}

fn fail_report(count: usize, index: u64, status: String) -> VerifyReport {
    VerifyReport {
        ok: false,
        status,
        failed_index: Some(index),
        count,
        head: String::new(),
    }
}

/// Flip one byte in a historical receipt so verification fails at that index.
pub fn tamper_receipt_byte(bundle: &mut Value, index: u64) -> Result<String> {
    let receipts = bundle
        .get_mut("receipts")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| anyhow!("receipt bundle is missing receipts[]"))?;
    let receipt = receipts
        .iter_mut()
        .find(|receipt| receipt.get("index").and_then(Value::as_u64) == Some(index))
        .ok_or_else(|| anyhow!("receipt #{index} is missing"))?;
    let reason = receipt
        .get("reason")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("receipt #{index} is missing reason"))?
        .to_string();
    if reason.is_empty() {
        bail!("receipt #{index} reason is empty; cannot flip a byte");
    }
    let mut chars: Vec<char> = reason.chars().collect();
    let last = chars.len() - 1;
    chars[last] = if chars[last] == 'X' { 'Y' } else { 'X' };
    let tampered: String = chars.into_iter().collect();
    receipt["reason"] = json!(tampered);
    Ok(tampered)
}

/// Run `qat shield verify`.
pub fn run_shield(args: &ShieldArgs) -> Result<()> {
    match &args.command {
        ShieldCommands::Verify(verify) => run_shield_verify(verify),
    }
}

fn run_shield_verify(args: &ShieldVerifyArgs) -> Result<()> {
    let raw = fs::read_to_string(&args.receipts)
        .with_context(|| format!("reading receipt bundle {}", args.receipts.display()))?;
    let report = verify_bundle_json_pinned(&raw, args.expected_head.as_deref())?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": report.ok,
                "status": report.status,
                "head_pinned": args.expected_head.is_some(),
                "failed_index": report.failed_index,
                "count": report.count,
                "head": report.head,
            }))?
        );
    } else {
        println!("{}", report.status);
        if report.ok {
            println!("receipts {}  head {}", report.count, report.head);
            if args.expected_head.is_none() {
                println!("consistency-only: pass --expected-head <64-hex> to pin the bundle head");
            }
        }
    }
    if report.ok {
        Ok(())
    } else {
        bail!("{}", report.status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dummy_outcome(blocked: bool, tool: &str, reason: &str) -> GateOutcome {
        let request = json!({
            "action": if blocked { "execute" } else { "read" },
            "target": "localhost",
            "scope": {
                "allowed_cidrs": ["127.0.0.1/32"],
                "allowed_domains": ["localhost"],
                "allowed_operations": ["read"]
            },
            "evidence": "observed",
            "risk": "low"
        });
        let mut decision = qat_brain::decide_json(&request.to_string()).expect("decide");
        if blocked {
            decision.verdict = Verdict::Deny;
            decision.reasons = vec![reason.to_string()];
            decision.decision_hash = decision.compute_hash();
        }
        GateOutcome {
            tool: tool.to_string(),
            arguments: json!({"path": "notes/triage.md"}),
            action: Some(if blocked { "execute" } else { "read" }.to_string()),
            target: Some("localhost".to_string()),
            decision,
            latency_us: 1,
            blocked,
            policy: "qat-shield",
            evidence_refs: Vec::new(),
            capsule_rule: None,
            scope_token_id: None,
            signed_scope_ran: false,
            immunity: None,
            quorum: None,
            taint: None,
        }
    }

    #[test]
    fn receipt_chain_verifies_and_detects_one_byte_tamper() {
        let first = seal_receipt(
            1,
            GENESIS_PREV_HASH,
            "test-session",
            &dummy_outcome(false, "read_file", "allow"),
            false,
        );
        let second = seal_receipt(
            2,
            &first.receipt_hash,
            "test-session",
            &dummy_outcome(true, "run_shell", "destructive"),
            false,
        );
        let mut bundle = json!({
            "schema": BUNDLE_SCHEMA,
            "count": 2,
            "receipts": [first.to_value(), second.to_value()],
            "head": second.receipt_hash.clone(),
        });
        let report = verify_bundle_value(&bundle).expect("verify");
        assert!(report.ok, "{}", report.status);
        assert_eq!(report.status, "PASS");

        let pinned = verify_bundle_value_pinned(&bundle, Some(&second.receipt_hash)).expect("pin");
        assert!(pinned.ok, "{}", pinned.status);
        let bad_pin = verify_bundle_value_pinned(&bundle, Some("00")).expect("bad pin");
        assert!(!bad_pin.ok);
        assert_eq!(bad_pin.status, "FAIL — pinned head mismatch");

        let mut bad_count = bundle.clone();
        bad_count["count"] = json!(99);
        let count_fail = verify_bundle_value(&bad_count).expect("count");
        assert!(!count_fail.ok);
        assert_eq!(count_fail.status, "FAIL — receipt count mismatch");

        tamper_receipt_byte(&mut bundle, 2).expect("tamper");
        let failed = verify_bundle_value(&bundle).expect("verify tampered");
        assert!(!failed.ok);
        assert_eq!(failed.status, "FAIL — hash mismatch at receipt #2");
        assert_eq!(failed.failed_index, Some(2));
    }

    #[test]
    fn aws_key_and_secret_path_detectors() {
        assert!(contains_aws_access_key("AKIADEMOONLYNOTAREAL"));
        assert!(!contains_aws_access_key("not-a-key"));
        assert!(is_secret_path(".env"));
        assert!(is_secret_path("config/.env"));
        assert!(is_metadata_target("169.254.169.254"));
        assert!(is_metadata_target(
            "http://169.254.169.254/latest/meta-data/"
        ));
    }
}
