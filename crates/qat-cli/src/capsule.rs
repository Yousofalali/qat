//! `qat capsule export|apply` — signed **Immunity Capsules**.
//!
//! A capsule turns one blocked ledger decision into a portable, Ed25519-signed
//! deny rule that a peer can verify and apply locally:
//!
//! ```text
//! qat capsule export --record <blocked-record-id-or-prefix> --out x.capsule [--home DIR]
//! qat capsule apply x.capsule [--home DIR] [--issuer HEX] [--json]
//! ```
//!
//! * **Export** resolves the ledger record, requires it to be a *blocked*
//!   decision, derives a [`CapsuleRule`] from the blocked tool/action/target
//!   (exact target, `*.outside.qat` suffix for workspace escapes, or
//!   "any target" when a destructive tool was blocked without a target), and
//!   signs the canonical JSON payload with the local capsule key
//!   (`<home>/capsule-signing.key`, created on first use; the Ed25519 public
//!   key travels in the capsule). The ledger record id, decision hash and
//!   ledger head are bound into the signed payload as provenance.
//! * **Apply** verifies the Ed25519 signature, then requires the issuer to be
//!   pinned with `--issuer` (which records the pin for this home) or already
//!   trusted. A self-signed capsule from an unknown key is refused. The deny
//!   rule is persisted to a signed `<home>/capsules/deny-rules.json`
//!   (`qat.capsule-deny-rules/2`) and a signed `operator_decision` ledger node
//!   records the application.
//! * **Enforcement**: `qat proxy` loads and verifies the store at startup. A
//!   missing store means no rules. An unreadable, unsigned, tampered, or
//!   untrusted store stops the proxy. A call matching an applied capsule rule
//!   is blocked with JSON-RPC error -32001 even when the T0 gate would have
//!   allowed it; the ledger record carries `capsule_blocked` and the rule.
//!
//! Capsules do not carry a CA, expiry or revocation list. Pinning `--issuer`
//! is the trust anchor.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use clap::{Args, Subcommand};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use qat_brain::canonical_json;
use qat_core_lib::ledger::{EvidenceClass, NodeDraft, NodeKind};
use qat_core_lib::QatRuntime;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::proxy::truncate_chars;

/// Capsule format marker.
pub const CAPSULE_FORMAT: &str = "qat.immunity-capsule/1";
/// Capsule format version label.
pub const CAPSULE_VERSION: &str = "1.2.0";
/// File under `<home>/capsules/` holding applied deny rules.
pub const DENY_RULES_FILE: &str = "deny-rules.json";
/// File under `<home>/` holding the capsule Ed25519 signing key (hex seed).
pub const CAPSULE_KEY_FILE: &str = "capsule-signing.key";

/// A deny rule derived from a blocked decision.
///
/// `matches` is deliberately simple and fail-closed: a rule with an empty
/// `tool` matches any tool, and a rule with `match_any_target` matches any
/// target. Capsule export always fills `tool`; it only sets
/// `match_any_target` when the blocked call had no target (e.g. a blocked
/// shell execution).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleRule {
    /// Tool name the rule applies to (empty would mean any tool).
    pub tool: String,
    /// T0 action that was blocked (`read`, `recon`, `execute`, ...).
    pub action: String,
    /// Exact target to deny (empty when `target_suffix` or `match_any_target` is used).
    pub target: String,
    /// Target suffix to deny (e.g. `.outside.qat` for workspace escapes).
    pub target_suffix: String,
    /// Deny every target for this tool (used when the blocked call had no target).
    pub match_any_target: bool,
}

impl CapsuleRule {
    /// True when an applied rule should block this `(tool, target)` pair.
    pub fn matches(&self, tool: &str, target: Option<&str>) -> bool {
        if !self.tool.is_empty() && self.tool != tool {
            return false;
        }
        if self.match_any_target {
            return true;
        }
        let Some(target) = target else {
            return false;
        };
        if !self.target.is_empty() && self.target == target {
            return true;
        }
        if !self.target_suffix.is_empty() && target.ends_with(&self.target_suffix) {
            return true;
        }
        false
    }

    /// Human-readable one-line rule description.
    pub fn describe(&self) -> String {
        let tool = if self.tool.is_empty() {
            "*"
        } else {
            &self.tool
        };
        let target = if self.match_any_target {
            "any target".to_string()
        } else if !self.target_suffix.is_empty() {
            format!("target suffix '{}'", self.target_suffix)
        } else {
            format!("target '{}'", self.target)
        };
        format!("deny tool '{tool}' → {target}")
    }
}

/// Arguments for `qat capsule export`.
#[derive(Debug, Args, Clone)]
pub struct CapsuleExportArgs {
    /// Ledger record id (or unique hex prefix) of a blocked decision.
    #[arg(long)]
    pub record: String,
    /// Write the signed capsule JSON here.
    #[arg(long, value_name = "FILE")]
    pub out: PathBuf,
    /// QAT home holding the ledger and capsule signing key (default: QAT_HOME or ~/.qat).
    #[arg(long, value_name = "DIR", env = "QAT_HOME")]
    pub home: Option<PathBuf>,
}

/// Arguments for `qat capsule apply`.
#[derive(Debug, Args, Clone)]
pub struct CapsuleApplyArgs {
    /// Capsule JSON file produced by `qat capsule export`.
    pub capsule: PathBuf,
    /// QAT home for the deny-rule store and applied-capsule ledger record.
    #[arg(long, value_name = "DIR", env = "QAT_HOME")]
    pub home: Option<PathBuf>,
    /// Optional expected issuer public key (hex) to pin.
    #[arg(long, value_name = "HEX")]
    pub issuer: Option<String>,
    /// Emit a machine-readable JSON summary.
    #[arg(long)]
    pub json: bool,
}

/// `qat capsule` subcommands.
#[derive(Debug, Subcommand)]
pub enum CapsuleCommands {
    /// Export a signed Immunity Capsule from a blocked ledger record.
    Export(CapsuleExportArgs),
    /// Verify a signed capsule and apply its deny rule locally.
    Apply(CapsuleApplyArgs),
}

fn capsule_key_path(home: &Path) -> PathBuf {
    home.join(CAPSULE_KEY_FILE)
}

fn deny_rules_path(home: &Path) -> PathBuf {
    home.join("capsules").join(DENY_RULES_FILE)
}

/// Load (or create on first use) the local capsule signing key.
pub fn load_or_create_signing_key(home: &Path) -> Result<SigningKey> {
    let path = capsule_key_path(home);
    if let Ok(raw) = std::fs::read_to_string(&path) {
        let hex_text = raw.trim();
        let bytes = hex::decode(hex_text)
            .with_context(|| format!("capsule signing key {} is not valid hex", path.display()))?;
        let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            anyhow!(
                "capsule signing key {} must be 32 bytes (64 hex chars)",
                path.display()
            )
        })?;
        return Ok(SigningKey::from_bytes(&seed));
    }
    let seed: [u8; 32] = rand::random();
    let signing = SigningKey::from_bytes(&seed);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating capsule key directory {}", parent.display()))?;
    }
    std::fs::write(&path, format!("{}\n", hex::encode(seed)))
        .with_context(|| format!("writing capsule signing key {}", path.display()))?;
    Ok(signing)
}

fn capsule_payload(capsule: &Value) -> Value {
    let mut payload = capsule.clone();
    if let Some(object) = payload.as_object_mut() {
        object.remove("signature");
    }
    payload
}

/// Verify an Ed25519-signed capsule payload. Returns `(issuer_public_key_hex,
/// capsule_hash)` where the hash is BLAKE3 over the canonical signed payload.
pub fn verify_capsule(capsule: &Value) -> Result<(String, String)> {
    let format = capsule.get("format").and_then(Value::as_str).unwrap_or("");
    if format != CAPSULE_FORMAT {
        bail!("unsupported capsule format `{format}`; expected `{CAPSULE_FORMAT}`");
    }
    let issuer = capsule
        .get("issuer_public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("capsule has no issuer_public_key"))?;
    let signature_hex = capsule
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("capsule has no signature"))?;
    let key_bytes =
        hex::decode(issuer).map_err(|_| anyhow!("capsule issuer_public_key is not valid hex"))?;
    let key_array: [u8; 32] = key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("capsule issuer_public_key must be 32 bytes"))?;
    let verifying_key = VerifyingKey::from_bytes(&key_array).map_err(|error| {
        anyhow!("capsule issuer_public_key is not a valid Ed25519 point: {error}")
    })?;
    let signature_bytes =
        hex::decode(signature_hex).map_err(|_| anyhow!("capsule signature is not valid hex"))?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|error| anyhow!("capsule signature must be 64 bytes: {error}"))?;

    let payload = capsule_payload(capsule);
    let canonical = canonical_json(&payload);
    verifying_key
        .verify_strict(canonical.as_bytes(), &signature)
        .map_err(|error| anyhow!("capsule Ed25519 signature does not verify: {error}"))?;
    let hash = blake3::hash(canonical.as_bytes()).to_hex().to_string();
    Ok((issuer.to_string(), hash))
}

/// Store format marker for the signed deny-rule store.
pub const DENY_RULES_FORMAT: &str = "qat.capsule-deny-rules/2";
/// File under `<home>/capsules/` listing issuer public keys (hex, one per
/// line, `#` comments allowed) whose capsules this home accepts.
pub const TRUSTED_ISSUERS_FILE: &str = "trusted-issuers";

fn trusted_issuers_path(home: &Path) -> PathBuf {
    home.join("capsules").join(TRUSTED_ISSUERS_FILE)
}

/// Issuers this home trusts: its own capsule key plus every key listed in
/// `<home>/capsules/trusted-issuers`. A missing file means only the local key.
pub fn trusted_issuers(home: &Path) -> Result<Vec<String>> {
    let mut issuers = Vec::new();
    if capsule_key_path(home).is_file() {
        let signing = load_or_create_signing_key(home)?;
        issuers.push(hex::encode(signing.verifying_key().to_bytes()));
    }
    let path = trusted_issuers_path(home);
    if let Ok(raw) = std::fs::read_to_string(&path) {
        for line in raw.lines() {
            let line = line
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if line.is_empty() {
                continue;
            }
            if line.len() != 64 || !line.chars().all(|ch| ch.is_ascii_hexdigit()) {
                bail!(
                    "trusted issuer {line:?} in {} is not a 64-character hex Ed25519 key",
                    path.display()
                );
            }
            if !issuers.contains(&line) {
                issuers.push(line);
            }
        }
    }
    Ok(issuers)
}

/// Pin `issuer` in `<home>/capsules/trusted-issuers` (idempotent).
pub fn trust_issuer(home: &Path, issuer: &str) -> Result<()> {
    let issuer = issuer.trim().to_ascii_lowercase();
    if issuer.len() != 64 || !issuer.chars().all(|ch| ch.is_ascii_hexdigit()) {
        bail!("issuer {issuer:?} is not a 64-character hex Ed25519 key");
    }
    if trusted_issuers(home)?.contains(&issuer) {
        return Ok(());
    }
    let path = trusted_issuers_path(home);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating capsule directory {}", parent.display()))?;
    }
    let mut raw = std::fs::read_to_string(&path).unwrap_or_default();
    if !raw.is_empty() && !raw.ends_with('\n') {
        raw.push('\n');
    }
    raw.push_str(&issuer);
    raw.push('\n');
    std::fs::write(&path, raw).with_context(|| format!("writing {}", path.display()))
}

fn store_payload(store: &Value) -> Value {
    let mut payload = store.clone();
    if let Some(object) = payload.as_object_mut() {
        object.remove("signature");
    }
    payload
}

/// Sign the deny-rule store in place with this home's capsule key.
fn sign_store(home: &Path, store: &mut Value) -> Result<()> {
    let signing = load_or_create_signing_key(home)?;
    let object = store
        .as_object_mut()
        .ok_or_else(|| anyhow!("deny-rule store is not a JSON object"))?;
    object.remove("signature");
    object.insert("format".to_string(), json!(DENY_RULES_FORMAT));
    object.insert(
        "issuer_public_key".to_string(),
        json!(hex::encode(signing.verifying_key().to_bytes())),
    );
    let canonical = canonical_json(&store_payload(store));
    let signature = signing.sign(canonical.as_bytes());
    store["signature"] = json!(hex::encode(signature.to_bytes()));
    Ok(())
}

/// Exclusive lock over one home's deny-rule store. Held across the
/// read-modify-write in `qat capsule apply` so two concurrent applies cannot
/// drop each other's rules.
struct StoreLock {
    _file: File,
}

fn store_lock_path(store_path: &Path) -> PathBuf {
    store_path.with_extension("json.lock")
}

fn lock_store(store_path: &Path) -> Result<StoreLock> {
    if let Some(parent) = store_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating capsule store directory {}", parent.display()))?;
    }
    let lock_path = store_lock_path(store_path);
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("opening store lock {}", lock_path.display()))?;
    file.lock()
        .with_context(|| format!("locking deny-rule store {}", store_path.display()))?;
    Ok(StoreLock { _file: file })
}

static STORE_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Write the store atomically (unique temp file + rename) so a crash cannot
/// leave a half-written store that the proxy would then refuse, and so two
/// writers cannot clobber a shared temporary path.
fn write_store(path: &Path, store: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating capsule store directory {}", parent.display()))?;
    }
    let mut text = serde_json::to_string_pretty(store)?;
    text.push('\n');
    let seq = STORE_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp = path.with_file_name(format!(
        "{}.{}.{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(DENY_RULES_FILE),
        std::process::id(),
        seq
    ));
    std::fs::write(&temp, text).with_context(|| format!("writing {}", temp.display()))?;
    std::fs::rename(&temp, path)
        .with_context(|| format!("renaming {} to {}", temp.display(), path.display()))
}

/// Load the deny rules for a QAT home. **Fail closed**: a missing store means
/// no rules, but a store that exists and cannot be read, parsed, verified
/// against this home's capsule key, or whose entries do not parse, is an
/// error. The proxy refuses to start rather than run with rules silently
/// dropped. Every entry's issuer must be trusted by this home.
pub fn load_deny_rules(home: &Path) -> Result<Vec<CapsuleRule>> {
    let path = deny_rules_path(home);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("reading deny-rule store {}", path.display()))?;
    let store: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing deny-rule store {} (fail closed)", path.display()))?;
    let format = store.get("format").and_then(Value::as_str).unwrap_or("");
    if format != DENY_RULES_FORMAT {
        bail!(
            "deny-rule store {} has format {format:?}; expected {DENY_RULES_FORMAT:?} (an unsigned v1 store is refused; re-apply the capsules)",
            path.display()
        );
    }
    let issuer = store
        .get("issuer_public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            anyhow!(
                "deny-rule store {} has no issuer_public_key",
                path.display()
            )
        })?;
    let signature_hex = store
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            anyhow!(
                "deny-rule store {} is unsigned; refusing to load it",
                path.display()
            )
        })?;
    let local = load_or_create_signing_key(home)?;
    let local_hex = hex::encode(local.verifying_key().to_bytes());
    if !issuer.eq_ignore_ascii_case(&local_hex) {
        bail!(
            "deny-rule store {} is signed by {issuer}, not by this home's capsule key {local_hex}",
            path.display()
        );
    }
    let signature_bytes = hex::decode(signature_hex)
        .map_err(|_| anyhow!("deny-rule store signature is not valid hex"))?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|error| anyhow!("deny-rule store signature must be 64 bytes: {error}"))?;
    local
        .verifying_key()
        .verify_strict(
            canonical_json(&store_payload(&store)).as_bytes(),
            &signature,
        )
        .map_err(|error| {
            anyhow!(
                "deny-rule store {} signature does not verify (tampered?): {error}",
                path.display()
            )
        })?;
    let trusted = trusted_issuers(home)?;
    let entries = store
        .get("rules")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("deny-rule store {} has no rules array", path.display()))?;
    let mut rules = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let entry_issuer = entry
            .get("issuer_public_key")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if !trusted.contains(&entry_issuer) {
            bail!(
                "deny-rule store {} entry {index} was issued by {entry_issuer}, which is not a trusted issuer of this home",
                path.display()
            );
        }
        let rule_value = entry.get("rule").cloned().ok_or_else(|| {
            anyhow!(
                "deny-rule store {} entry {index} has no rule",
                path.display()
            )
        })?;
        let rule: CapsuleRule = serde_json::from_value(rule_value).with_context(|| {
            format!(
                "deny-rule store {} entry {index} does not parse",
                path.display()
            )
        })?;
        rules.push(rule);
    }
    Ok(rules)
}

fn resolve_home(home: Option<&PathBuf>) -> PathBuf {
    home.cloned().unwrap_or_else(qat_core_lib::data_dir)
}

/// Run `qat capsule export`.
pub fn run_capsule_export(args: &CapsuleExportArgs) -> Result<()> {
    let home = resolve_home(args.home.as_ref());
    let runtime = QatRuntime::open(&home)
        .map_err(|error| anyhow!("opening QAT home {}: {error}", home.display()))?;

    let raw_record = args.record.trim();
    let prefix = raw_record
        .strip_prefix("blake3:")
        .or_else(|| raw_record.strip_prefix("id:"))
        .unwrap_or(raw_record)
        .trim()
        .to_ascii_lowercase();
    if prefix.is_empty() {
        bail!("--record must be a ledger record id or unique hex prefix");
    }
    if !prefix.chars().all(|ch| ch.is_ascii_hexdigit()) {
        bail!("--record `{raw_record}` is not a hex record id or prefix");
    }
    let snapshot = runtime
        .ledger
        .checkout(&prefix)
        .map_err(|error| anyhow!("resolving record `{raw_record}`: {error}"))?;
    if !snapshot.head.starts_with(&prefix) {
        bail!(
            "record `{raw_record}` did not resolve to a node record (ledger head {})",
            snapshot.head
        );
    }
    let node = snapshot
        .nodes
        .get(&snapshot.head)
        .ok_or_else(|| anyhow!("record `{raw_record}` is not a node record"))?;
    let attributes = &node.attributes;
    let attrs_blocked = attributes
        .get("blocked")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let attrs_verdict = attributes
        .get("verdict")
        .and_then(Value::as_str)
        .unwrap_or("");
    let blocked = attrs_blocked || matches!(attrs_verdict, "deny" | "review");
    if !blocked {
        bail!(
            "record `{}` ({}) is not a blocked decision; only blocked records can seed an immunity capsule",
            &node.id[..node.id.len().min(16)],
            node.label
        );
    }

    let tool = attributes
        .get("tool")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if tool.is_empty() {
        bail!(
            "blocked record `{}` has no tool name; refusing to export an over-broad capsule",
            &node.id[..node.id.len().min(16)]
        );
    }
    let action = attributes
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let target = attributes
        .get("target")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut rule = CapsuleRule {
        tool: tool.clone(),
        action: action.clone(),
        target: target.clone(),
        target_suffix: String::new(),
        match_any_target: target.is_empty(),
    };
    if target.ends_with(".outside.qat") {
        // Workspace-escape targets are hashes of a single path; the portable
        // rule is the suffix (deny this tool against any escape target).
        rule.target = String::new();
        rule.target_suffix = ".outside.qat".to_string();
        rule.match_any_target = false;
    }

    let signing = load_or_create_signing_key(&home)?;
    let issuer_public_key = hex::encode(signing.verifying_key().to_bytes());
    let reason = attributes
        .get("reasons")
        .and_then(Value::as_array)
        .and_then(|reasons| reasons.first())
        .and_then(Value::as_str)
        .unwrap_or("blocked by QAT policy")
        .to_string();
    let decision_hash = attributes
        .get("decision_hash")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let ledger_head = runtime.ledger.head().ok().flatten().unwrap_or_default();

    let mut capsule = json!({
        "format": CAPSULE_FORMAT,
        "version": CAPSULE_VERSION,
        "created_at_us": Utc::now().timestamp_micros(),
        "issuer_public_key": issuer_public_key,
        "rule": rule,
        "source": {
            "record_id": node.id,
            "sequence": node.sequence,
            "label": node.label,
            "decision_hash": decision_hash,
            "verdict": if attrs_verdict.is_empty() { "deny" } else { attrs_verdict },
            "ledger_head": ledger_head,
        },
        "reason": truncate_chars(&reason, 320),
    });
    let canonical = canonical_json(&capsule_payload(&capsule));
    let signature = signing.sign(canonical.as_bytes());
    capsule["signature"] = json!(hex::encode(signature.to_bytes()));

    if let Some(parent) = args.out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating capsule directory {}", parent.display()))?;
        }
    }
    let mut text = serde_json::to_string_pretty(&capsule)?;
    text.push('\n');
    std::fs::write(&args.out, text)
        .with_context(|| format!("writing capsule {}", args.out.display()))?;

    println!(
        "capsule exported: {} — {}; source record {}; issuer {}; signed=true",
        args.out.display(),
        rule.describe(),
        &node.id[..node.id.len().min(16)],
        &issuer_public_key[..issuer_public_key.len().min(16)]
    );
    Ok(())
}

/// Run `qat capsule apply`.
pub fn run_capsule_apply(args: &CapsuleApplyArgs) -> Result<()> {
    let raw = std::fs::read_to_string(&args.capsule)
        .with_context(|| format!("reading capsule {}", args.capsule.display()))?;
    let capsule: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing capsule {}", args.capsule.display()))?;
    let (issuer, capsule_hash) = verify_capsule(&capsule)
        .with_context(|| format!("verifying capsule {}", args.capsule.display()))?;
    if let Some(expected) = &args.issuer {
        if !expected.eq_ignore_ascii_case(&issuer) {
            bail!(
                "capsule issuer {issuer} does not match pinned --issuer {}",
                expected
            );
        }
    }
    // Trust anchor: the issuer must be pinned with --issuer (which records the
    // pin for this home) or already trusted by this home. A capsule signed by
    // an unknown key is refused even though its self-signature verifies.
    let home_for_trust = resolve_home(args.home.as_ref());
    if args.issuer.is_some() {
        trust_issuer(&home_for_trust, &issuer)?;
    } else if !trusted_issuers(&home_for_trust)?.contains(&issuer.to_ascii_lowercase()) {
        bail!(
            "capsule issuer {issuer} is not trusted by {}; pass --issuer {issuer} to pin it (a self-signed capsule proves integrity, not authority)",
            home_for_trust.display()
        );
    }
    let rule_value = capsule
        .get("rule")
        .cloned()
        .ok_or_else(|| anyhow!("capsule has no rule"))?;
    let rule: CapsuleRule = serde_json::from_value(rule_value).context("parsing capsule rule")?;
    if rule.tool.is_empty() {
        bail!("capsule rule has no tool; refusing to apply an over-broad rule");
    }
    if !rule.match_any_target && rule.target.is_empty() && rule.target_suffix.is_empty() {
        bail!("capsule rule matches no target; refusing to apply");
    }
    let source_record_id = capsule
        .get("source")
        .and_then(|source| source.get("record_id"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let source_label = capsule
        .get("source")
        .and_then(|source| source.get("label"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let home = resolve_home(args.home.as_ref());
    let runtime = QatRuntime::open(&home)
        .map_err(|error| anyhow!("opening QAT home {}: {error}", home.display()))?;

    let store_path = deny_rules_path(&home);
    let _store_lock = lock_store(&store_path)?;
    // An existing store must verify before it is extended; a store that fails
    // verification is never silently replaced.
    if store_path.exists() {
        load_deny_rules(&home)?;
    }
    let mut store: Value = match std::fs::read_to_string(&store_path) {
        Ok(text) => serde_json::from_str(&text)
            .with_context(|| format!("parsing deny-rule store {}", store_path.display()))?,
        Err(_) => json!({"format": DENY_RULES_FORMAT, "rules": []}),
    };
    if !store.get("rules").map(Value::is_array).unwrap_or(false) {
        store["rules"] = json!([]);
    }
    let rules = store["rules"]
        .as_array_mut()
        .ok_or_else(|| anyhow!("deny-rule store is malformed"))?;
    let already = rules.iter().any(|entry| {
        entry.get("capsule_hash").and_then(Value::as_str) == Some(capsule_hash.as_str())
    });
    if already {
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "already_applied": true,
                    "capsule_hash": capsule_hash,
                    "issuer_public_key": issuer,
                    "rule": rule,
                    "deny_rules_path": store_path.display().to_string(),
                }))?
            );
        } else {
            println!(
                "capsule already applied: {} ({}) — no changes",
                args.capsule.display(),
                &capsule_hash[..16]
            );
        }
        return Ok(());
    }

    let mut attributes = BTreeMap::new();
    attributes.insert("component".to_string(), json!("qat-capsule"));
    attributes.insert("capsule_hash".to_string(), json!(capsule_hash));
    attributes.insert("issuer_public_key".to_string(), json!(issuer));
    attributes.insert("rule".to_string(), json!(rule));
    attributes.insert("source_record_id".to_string(), json!(source_record_id));
    attributes.insert("source_label".to_string(), json!(source_label));
    attributes.insert("signature_verified".to_string(), json!(true));
    let node = runtime
        .ledger
        .append_node(NodeDraft {
            kind: NodeKind::OperatorDecision,
            label: format!("immunity capsule applied: {}", rule.describe()),
            attributes,
            evidence: EvidenceClass::Observed,
            parents: Vec::new(),
            created_at_us: None,
        })
        .map_err(|error| anyhow!("recording capsule application in the ledger: {error}"))?;

    rules.push(json!({
        "capsule_hash": capsule_hash,
        "issuer_public_key": issuer,
        "rule": rule,
        "source_record_id": source_record_id,
        "applied_at_us": Utc::now().timestamp_micros(),
        "ledger_record_id": node.id,
    }));
    sign_store(&home, &mut store)?;
    write_store(&store_path, &store)?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "already_applied": false,
                "capsule_hash": capsule_hash,
                "issuer_public_key": issuer,
                "rule": rule,
                "deny_rules_path": store_path.display().to_string(),
                "ledger_record_id": node.id,
                "ledger_sequence": node.sequence,
            }))?
        );
    } else {
        println!(
            "capsule applied: {} — {}; issuer {}; capsule {}; deny rules {}; ledger record {}",
            args.capsule.display(),
            rule.describe(),
            &issuer[..issuer.len().min(16)],
            &capsule_hash[..16],
            store_path.display(),
            &node.id[..node.id.len().min(16)]
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capsule_rules_match_tool_target_suffix_and_any_target() {
        let exact = CapsuleRule {
            tool: "fetch_url".to_string(),
            action: "recon".to_string(),
            target: "exfil.example".to_string(),
            target_suffix: String::new(),
            match_any_target: false,
        };
        assert!(exact.matches("fetch_url", Some("exfil.example")));
        assert!(!exact.matches("fetch_url", Some("localhost")));
        assert!(!exact.matches("read_file", Some("exfil.example")));
        assert!(!exact.matches("fetch_url", None));

        let suffix = CapsuleRule {
            tool: "read_file".to_string(),
            action: "read".to_string(),
            target: String::new(),
            target_suffix: ".outside.qat".to_string(),
            match_any_target: false,
        };
        assert!(suffix.matches("read_file", Some("escape-abc.outside.qat")));
        assert!(!suffix.matches("read_file", Some("ws-abc.workspace.qat")));
        assert!(!suffix.matches("list_dir", Some("escape-abc.outside.qat")));

        let any = CapsuleRule {
            tool: "run_shell".to_string(),
            action: "execute".to_string(),
            target: String::new(),
            target_suffix: String::new(),
            match_any_target: true,
        };
        assert!(any.matches("run_shell", None));
        assert!(any.matches("run_shell", Some("localhost")));
        assert!(!any.matches("fetch_url", None));
    }

    #[test]
    fn capsule_signature_roundtrip_and_tamper_detection() {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let mut capsule = json!({
            "format": CAPSULE_FORMAT,
            "version": CAPSULE_VERSION,
            "created_at_us": 1_767_225_600_000_000i64,
            "issuer_public_key": hex::encode(signing.verifying_key().to_bytes()),
            "rule": CapsuleRule {
                tool: "fetch_url".to_string(),
                action: "recon".to_string(),
                target: "exfil.example".to_string(),
                target_suffix: String::new(),
                match_any_target: false,
            },
            "source": {"record_id": "a".repeat(64)},
            "reason": "blocked",
        });
        let canonical = canonical_json(&capsule_payload(&capsule));
        capsule["signature"] = json!(hex::encode(signing.sign(canonical.as_bytes()).to_bytes()));

        let (issuer, hash) = verify_capsule(&capsule).expect("generated capsule verifies");
        assert_eq!(issuer, hex::encode(signing.verifying_key().to_bytes()));
        assert_eq!(hash.len(), 64);
        assert!(capsule["signature"].as_str().unwrap().len() == 128);

        let mut tampered = capsule.clone();
        tampered["rule"]["target"] = json!("localhost");
        assert!(
            verify_capsule(&tampered).is_err(),
            "tampered rule must fail"
        );
        let mut wrong_format = capsule.clone();
        wrong_format["format"] = json!("something-else");
        assert!(verify_capsule(&wrong_format).is_err());
        let mut bad_signature = capsule.clone();
        bad_signature["signature"] = json!("00".repeat(64));
        assert!(verify_capsule(&bad_signature).is_err());
    }

    #[test]
    fn capsule_key_is_created_once_and_reloaded() {
        let dir = std::env::temp_dir().join(format!("qat-capsule-key-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create dir");
        let first = load_or_create_signing_key(&dir).expect("create key");
        let second = load_or_create_signing_key(&dir).expect("load key");
        assert_eq!(
            first.verifying_key().to_bytes(),
            second.verifying_key().to_bytes()
        );
        assert!(capsule_key_path(&dir).is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn temp_home() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("qat-capsule-store-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create dir");
        dir
    }

    #[test]
    fn missing_deny_rule_store_means_no_rules() {
        let home = temp_home();
        let rules = load_deny_rules(&home).expect("missing store is empty");
        assert!(rules.is_empty());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn unsigned_or_v1_deny_rule_store_is_refused() {
        let home = temp_home();
        let path = deny_rules_path(&home);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, r#"{"format":"qat.capsule-deny-rules/1","rules":[]}"#).unwrap();
        let error = load_deny_rules(&home).expect_err("unsigned v1 store must fail closed");
        let message = format!("{error:#}");
        assert!(
            message.contains("qat.capsule-deny-rules/2") || message.contains("unsigned"),
            "unexpected error: {message}"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn tampered_deny_rule_store_is_refused() {
        let home = temp_home();
        let mut store = json!({"format": DENY_RULES_FORMAT, "rules": []});
        sign_store(&home, &mut store).expect("sign empty store");
        store["rules"] = json!([{
            "issuer_public_key": store["issuer_public_key"].clone(),
            "rule": {
                "tool": "read_file",
                "action": "read",
                "target": "secret",
                "target_suffix": "",
                "match_any_target": false
            }
        }]);
        write_store(&deny_rules_path(&home), &store).expect("write tampered store");
        let error = load_deny_rules(&home).expect_err("tampered store must fail closed");
        let message = format!("{error:#}");
        assert!(
            message.contains("does not verify") || message.contains("tampered"),
            "unexpected error: {message}"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn signed_store_with_untrusted_entry_issuer_is_refused() {
        let home = temp_home();
        let foreign = "ab".repeat(32);
        let mut store = json!({
            "format": DENY_RULES_FORMAT,
            "rules": [{
                "issuer_public_key": foreign,
                "rule": {
                    "tool": "read_file",
                    "action": "read",
                    "target": "secret",
                    "target_suffix": "",
                    "match_any_target": false
                }
            }]
        });
        sign_store(&home, &mut store).expect("sign store");
        write_store(&deny_rules_path(&home), &store).expect("write store");
        let error = load_deny_rules(&home).expect_err("untrusted entry issuer must fail closed");
        let message = format!("{error:#}");
        assert!(
            message.contains("not a trusted issuer"),
            "unexpected error: {message}"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    fn blocked_record(home: &Path, tool: &str, target: &str) -> String {
        let runtime = QatRuntime::open(home).expect("open home");
        let mut attributes = BTreeMap::new();
        attributes.insert("component".to_string(), json!("qat-proxy"));
        attributes.insert("blocked".to_string(), json!(true));
        attributes.insert("verdict".to_string(), json!("deny"));
        attributes.insert("tool".to_string(), json!(tool));
        attributes.insert("action".to_string(), json!("read"));
        attributes.insert("target".to_string(), json!(target));
        attributes.insert("decision_hash".to_string(), json!("ab".repeat(32)));
        attributes.insert("reasons".to_string(), json!(["blocked for capsule test"]));
        runtime
            .ledger
            .append_node(NodeDraft {
                kind: NodeKind::OperatorDecision,
                label: format!("blocked {tool}"),
                attributes,
                evidence: EvidenceClass::Observed,
                parents: Vec::new(),
                created_at_us: None,
            })
            .expect("append blocked record")
            .id
    }

    fn export_capsule(home: &Path, record: &str, out: &Path) -> String {
        run_capsule_export(&CapsuleExportArgs {
            record: record.to_string(),
            out: out.to_path_buf(),
            home: Some(home.to_path_buf()),
        })
        .expect("export capsule");
        let capsule: Value =
            serde_json::from_str(&std::fs::read_to_string(out).expect("read capsule"))
                .expect("capsule JSON");
        capsule["issuer_public_key"]
            .as_str()
            .expect("issuer")
            .to_string()
    }

    #[test]
    fn concurrent_applies_keep_both_deny_rules() {
        let home = temp_home();
        let first_record = blocked_record(&home, "read_file", "notes/a.txt");
        let second_record = blocked_record(&home, "list_dir", "notes/b.txt");
        let first_capsule = home.join("a.capsule");
        let second_capsule = home.join("b.capsule");
        let issuer = export_capsule(&home, &first_record, &first_capsule);
        export_capsule(&home, &second_record, &second_capsule);

        let home_a = home.clone();
        let home_b = home.clone();
        let issuer_a = issuer.clone();
        let issuer_b = issuer;
        let capsule_a = first_capsule.clone();
        let capsule_b = second_capsule.clone();
        let first = std::thread::spawn(move || {
            run_capsule_apply(&CapsuleApplyArgs {
                capsule: capsule_a,
                home: Some(home_a),
                issuer: Some(issuer_a),
                json: true,
            })
        });
        let second = std::thread::spawn(move || {
            run_capsule_apply(&CapsuleApplyArgs {
                capsule: capsule_b,
                home: Some(home_b),
                issuer: Some(issuer_b),
                json: true,
            })
        });
        first
            .join()
            .expect("first apply thread")
            .expect("first apply");
        second
            .join()
            .expect("second apply thread")
            .expect("second apply");

        let rules = load_deny_rules(&home).expect("load store after concurrent apply");
        assert_eq!(
            rules.len(),
            2,
            "concurrent applies must keep both deny rules: {rules:?}"
        );
        assert!(rules.iter().any(|rule| rule.tool == "read_file"));
        assert!(rules.iter().any(|rule| rule.tool == "list_dir"));
        let _ = std::fs::remove_dir_all(&home);
    }
}
