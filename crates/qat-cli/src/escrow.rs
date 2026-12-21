//! `qat escrow` — a local release *record* gated on offline proof verification.
//!
//! An escrow file seals a payload (base64 in the file, or commitment-only) and
//! a release policy. `qat escrow check` verifies a signed `.qat-proof` offline,
//! evaluates the policy over the signed `operator_decision` records, and only
//! then moves the escrow from `locked` to `released`, emitting a release
//! receipt bound to the proof head, payload hash and policy hash.
//!
//! Trust root: `escrow check` requires a pinned ledger key (`--public-key` /
//! `--pin-key`). An unpinned proof is refused; `--allow-embedded-key` is
//! rejected. A pinned key alone still lets any policy-satisfying proof
//! from that ledger release the escrow, so `escrow lock --expected-proof-head
//! <hex>` binds the escrow to one exact proof head; checks refuse unbound
//! escrows unless `--allow-unbound-proof` is passed explicitly. Unbound mode
//! cannot satisfy a policy that depends on the whole session
//! (`require_zero_denied_calls` or `require_zero_out_of_scope`): a prefix
//! snapshot taken before the first denial would otherwise pass.
//!
//! This is a **local gate, not a bank**: there is no custody, no payment rail,
//! no key management and no trusted timestamp. The proof is the signed
//! *external* artefact. The escrow state itself is Ed25519-signed by the local
//! operator key in the QAT home (`escrow-signing.key`): every lock/check/revoke
//! write signs the whole escrow object (every field except `signature`), and
//! every load verifies that signature against the operator key before acting.
//! Flipping `state`, `released`, a receipt field or any other field makes
//! verification fail closed. The latest file digest is also recorded in the
//! QAT ledger under the same home, so restoring an earlier, still-valid signed
//! copy is refused. A local attacker who can also replace the QAT home's
//! operator key and rewrite the ledger is outside this trust boundary. Payload
//! bytes are embedded base64 while locked — "release" only sets a flag, it does
//! not withhold the payload from anyone who can read the file. See
//! `docs/ESCROW.md` for the full contract and threat model.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use chrono::{DateTime, NaiveDate, SecondsFormat, TimeZone, Utc};
use clap::{Args, Subcommand, ValueEnum};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use qat_brain::canonical_json;
use qat_core_lib::ledger::{EvidenceClass, LedgerNode, NodeDraft, NodeKind, SijillBundle};
use qat_core_lib::QatRuntime;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::receipt::Receipt;

/// Format marker stored in every escrow file.
pub const ESCROW_FORMAT: &str = "qat-escrow/1";
/// File under the QAT home holding the escrow state-signing key (hex seed).
pub const ESCROW_KEY_FILE: &str = "escrow-signing.key";
/// Domain separator for the Ed25519 signature over canonical escrow state.
pub const ESCROW_SIGNING_DOMAIN: &[u8] = b"qat.escrow.state.v1\n";

/// Arguments for `qat escrow`.
#[derive(Debug, Subcommand)]
pub enum EscrowCommands {
    /// Seal a payload under a release policy (no proof is evaluated yet).
    Lock(EscrowLockArgs),
    /// Verify a `.qat-proof` offline against a pinned key and bound proof head, then mark released if the policy passes.
    Check(EscrowCheckArgs),
    /// Print escrow state, policy digest, release receipt and last check result.
    Status(EscrowStatusArgs),
    /// Permanently revoke a locked escrow so it can never be released.
    Revoke(EscrowRevokeArgs),
}

/// What the sealed payload represents. This is an operator label only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum EscrowKind {
    Token,
    Approval,
    Settlement,
}

impl EscrowKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EscrowKind::Token => "token",
            EscrowKind::Approval => "approval",
            EscrowKind::Settlement => "settlement",
        }
    }
}

/// Arguments for `qat escrow lock`.
#[derive(Debug, Args, Clone)]
pub struct EscrowLockArgs {
    /// Escrow kind: token, approval or settlement.
    #[arg(long, value_enum)]
    pub kind: EscrowKind,

    /// File holding the payload to seal. Its bytes are stored base64-encoded in
    /// the escrow file and are never printed.
    #[arg(
        long,
        value_name = "FILE",
        required_unless_present = "no_payload",
        conflicts_with = "no_payload"
    )]
    pub payload_file: Option<PathBuf>,

    /// Commitment-only mode: seal no payload (payload sha256 is null).
    #[arg(long)]
    pub no_payload: bool,

    /// Release policy as inline JSON or a path to a JSON file. Flags below override it.
    #[arg(long, value_name = "JSON|FILE")]
    pub policy: Option<String>,

    /// Fail on any operator_decision with verdict deny or blocked=true.
    #[arg(long)]
    pub require_zero_denied_calls: bool,

    /// Fail on any blocked operator_decision whose reasons cite an out-of-scope target or operation.
    #[arg(long)]
    pub require_zero_out_of_scope: bool,

    /// Require at least N observed operator_decision receipts (minimum 1 is always enforced).
    #[arg(long, value_name = "N")]
    pub min_observed_receipts: Option<u64>,

    /// Grader JSON: '{"kind":"wargame_escapes_zero"}' or '{"kind":"min_records","n":N}'.
    #[arg(long, value_name = "JSON")]
    pub grader: Option<String>,

    /// Last day the escrow may be released: YYYY-MM-DD (UTC, end of day) or RFC 3339.
    #[arg(long, value_name = "DATE")]
    pub expires_on: Option<String>,

    /// Bind this escrow to exactly one proof head (64 lowercase hex, the
    /// `.qat-proof`'s `head`/`snapshot.head`). At check time the proof must
    /// have this head, so a different (e.g. public wargame) proof from the same
    /// ledger key cannot be replayed to release this escrow.
    #[arg(long = "expected-proof-head", alias = "proof-head", value_name = "HEX")]
    pub expected_proof_head: Option<String>,

    /// Write the escrow file here (default: <home>/escrows/<escrow-id>.json).
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,

    /// QAT home used when --out is omitted (default: QAT_HOME or ~/.qat).
    #[arg(long, value_name = "DIR")]
    pub home: Option<PathBuf>,

    /// Overwrite an existing escrow file at --out.
    #[arg(long)]
    pub force: bool,

    /// Emit machine-readable JSON (payload bytes are never included).
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `qat escrow check`.
#[derive(Debug, Args, Clone)]
pub struct EscrowCheckArgs {
    /// Escrow file created by `qat escrow lock`.
    #[arg(long, value_name = "FILE")]
    pub escrow: PathBuf,

    /// QAT home holding the escrow operator key (default: QAT_HOME or ~/.qat).
    #[arg(long, value_name = "DIR")]
    pub home: Option<PathBuf>,

    /// Signed `.qat-proof` to verify offline.
    #[arg(long, value_name = "FILE")]
    pub proof: PathBuf,

    /// Pin the ledger Ed25519 public key (64 hex). REQUIRED: the proof must be
    /// signed by exactly this key. Alias: --pin-key.
    #[arg(long = "public-key", alias = "pin-key", value_name = "HEX")]
    pub public_key: Option<String>,

    /// Refused. Kept so older scripts fail with a clear error instead of
    /// releasing an escrow on an unpinned proof.
    #[arg(long, hide = true)]
    pub allow_embedded_key: bool,

    /// Explicitly allow releasing an escrow that has no --expected-proof-head
    /// binding. Weakens replay resistance: any proof satisfying the policy and
    /// pinned key could release the escrow.
    #[arg(long)]
    pub allow_unbound_proof: bool,

    /// Write the check report (including the release receipt on success) here.
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,

    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `qat escrow status`.
#[derive(Debug, Args, Clone)]
pub struct EscrowStatusArgs {
    /// Escrow file created by `qat escrow lock`.
    #[arg(long, value_name = "FILE")]
    pub escrow: PathBuf,

    /// QAT home holding the escrow operator key (default: QAT_HOME or ~/.qat).
    #[arg(long, value_name = "DIR")]
    pub home: Option<PathBuf>,

    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `qat escrow revoke`.
#[derive(Debug, Args, Clone)]
pub struct EscrowRevokeArgs {
    /// Escrow file created by `qat escrow lock`.
    #[arg(long, value_name = "FILE")]
    pub escrow: PathBuf,

    /// QAT home holding the escrow operator key (default: QAT_HOME or ~/.qat).
    #[arg(long, value_name = "DIR")]
    pub home: Option<PathBuf>,

    /// Human-readable reason recorded in the escrow file.
    #[arg(long, value_name = "TEXT")]
    pub reason: Option<String>,

    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

/// Local lifecycle state of an escrow. `released` and `revoked` are terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EscrowState {
    Locked,
    Released,
    Revoked,
}

impl EscrowState {
    pub fn as_str(self) -> &'static str {
        match self {
            EscrowState::Locked => "locked",
            EscrowState::Released => "released",
            EscrowState::Revoked => "revoked",
        }
    }
}

/// The release policy. Every field is optional, but a policy with no evidence
/// gate is rejected at lock time; expiry alone never authorises a release.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Fail if any `operator_decision` record has verdict `deny` or `blocked=true`.
    #[serde(default)]
    pub require_zero_denied_calls: bool,
    /// Fail if any blocked decision's reasons cite an out-of-scope target or operation.
    #[serde(default)]
    pub require_zero_out_of_scope: bool,
    /// Minimum number of signed `operator_decision` records with `observed` evidence.
    /// At least one observed receipt is always required, even when this is 0.
    #[serde(default)]
    pub min_observed_receipts: u64,
    /// Optional structured grader over the signed records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grader: Option<Grader>,
    /// Last day on which the escrow may be released (YYYY-MM-DD UTC, or RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_on: Option<String>,
}

/// Structured graders available to a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Grader {
    /// The wargame summary must report zero escapes and agree with the signed
    /// attack/control decision records in the same proof.
    WargameEscapesZero,
    /// The proof must contain at least `n` signed records (nodes and edges).
    MinRecords { n: u64 },
}

impl Policy {
    /// True when the policy is a statement about the whole session. A prefix
    /// proof can hide a later denial or out-of-scope call, so unbound mode
    /// cannot be used to satisfy these gates.
    pub fn requires_complete_session(&self) -> bool {
        self.require_zero_denied_calls || self.require_zero_out_of_scope
    }

    /// Parse and sanity-check a policy before sealing it into an escrow.
    pub fn validate(&self) -> Result<()> {
        if let Some(expires_on) = &self.expires_on {
            parse_expiry(expires_on)?;
        }
        if let Some(Grader::MinRecords { n }) = &self.grader {
            if *n == 0 {
                bail!("grader min_records requires n >= 1");
            }
        }
        let has_evidence_gate = self.require_zero_denied_calls
            || self.require_zero_out_of_scope
            || self.min_observed_receipts > 0
            || self.grader.is_some();
        if !has_evidence_gate {
            bail!(
                "policy has no evidence gate: set require_zero_denied_calls, require_zero_out_of_scope, min_observed_receipts > 0 or a grader (expiry alone does not authorise a release)"
            );
        }
        Ok(())
    }
}

/// Payload bytes sealed in the escrow file, or a commitment-only record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadRecord {
    /// `base64` (embedded payload) or `none` (commitment-only).
    pub encoding: String,
    /// Hex SHA-256 of the payload bytes, or null in commitment-only mode.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Payload length in bytes (0 in commitment-only mode).
    #[serde(default)]
    pub size_bytes: u64,
    /// Base64 of the payload bytes. Never printed by any command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_base64: Option<String>,
}

impl PayloadRecord {
    fn embedded(bytes: &[u8]) -> Self {
        Self {
            encoding: "base64".to_string(),
            sha256: Some(sha256_hex(bytes)),
            size_bytes: bytes.len() as u64,
            content_base64: Some(base64::engine::general_purpose::STANDARD.encode(bytes)),
        }
    }

    fn commitment_only() -> Self {
        Self {
            encoding: "none".to_string(),
            sha256: None,
            size_bytes: 0,
            content_base64: None,
        }
    }

    /// Check local payload integrity (SHA-256 and size) before any release.
    pub fn validate(&self) -> Result<()> {
        match self.encoding.as_str() {
            "base64" => {
                let content = self.content_base64.as_deref().ok_or_else(|| {
                    anyhow!("payload encoding is base64 but content_base64 is missing")
                })?;
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(content)
                    .context("payload content_base64 is not valid base64")?;
                let sha = self
                    .sha256
                    .as_deref()
                    .ok_or_else(|| anyhow!("payload encoding is base64 but sha256 is missing"))?;
                if sha != sha256_hex(&bytes) {
                    bail!("payload sha256 does not match the embedded payload bytes; the escrow file was modified");
                }
                if self.size_bytes != bytes.len() as u64 {
                    bail!(
                        "payload size_bytes {} does not match the embedded payload length {}",
                        self.size_bytes,
                        bytes.len()
                    );
                }
                Ok(())
            }
            "none" => {
                if self.content_base64.is_some() || self.sha256.is_some() || self.size_bytes != 0 {
                    bail!("payload encoding is none but payload fields are present");
                }
                Ok(())
            }
            other => bail!("unknown payload encoding {other:?}"),
        }
    }

    /// A safe view for stdout: never includes the payload bytes.
    fn sanitized(&self) -> Value {
        json!({
            "encoding": self.encoding,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "embedded": self.content_base64.is_some(),
        })
    }
}

/// The receipt produced when a policy passes. `release_hash` is SHA-256 over
/// the canonical (sorted-key) JSON of this object without `release_hash`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseReceipt {
    pub escrow_id: String,
    pub kind: EscrowKind,
    pub released_at: String,
    pub released_at_us: i64,
    pub payload_sha256: Option<String>,
    pub policy_sha256: String,
    pub proof_head: String,
    pub proof_bundle_hash: String,
    pub proof_records: usize,
    pub proof_ledger_public_key: String,
    pub proof_issued_at_us: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_hash: Option<String>,
}

impl ReleaseReceipt {
    /// Recompute the release hash over this receipt without its `release_hash`.
    pub fn compute_hash(&self) -> Result<String> {
        let mut copy = self.clone();
        copy.release_hash = None;
        let value = serde_json::to_value(&copy)?;
        Ok(sha256_hex(serde_json::to_string(&value)?.as_bytes()))
    }

    fn verify_hash(&self) -> Result<()> {
        let expected = self.compute_hash()?;
        match &self.release_hash {
            Some(actual) if *actual == expected => Ok(()),
            _ => bail!("escrow release receipt hash does not match its fields; the escrow file was modified"),
        }
    }
}

/// Compact record of the most recent check, stored in the escrow file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastCheck {
    pub checked_at: String,
    pub checked_at_us: i64,
    pub ok: bool,
    #[serde(default)]
    pub proof_head: Option<String>,
    #[serde(default)]
    pub proof_bundle_hash: Option<String>,
    #[serde(default)]
    pub reasons: Vec<String>,
}

/// The escrow file. Local state only — see the module docs for the threat model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowFile {
    pub format: String,
    pub escrow_id: String,
    pub kind: EscrowKind,
    pub created_at: String,
    pub created_at_us: i64,
    pub policy: Policy,
    pub policy_sha256: String,
    /// Optional proof-head binding fixed at lock time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_proof_head: Option<String>,
    pub payload: PayloadRecord,
    pub state: EscrowState,
    #[serde(default)]
    pub release: Option<ReleaseReceipt>,
    #[serde(default)]
    pub last_check: Option<LastCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_reason: Option<String>,
    /// Hex Ed25519 public key of the operator key that signed this state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_public_key: Option<String>,
    /// Hex Ed25519 signature over the canonical escrow state (all fields
    /// except `signature`, domain-separated by [`ESCROW_SIGNING_DOMAIN`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl EscrowFile {
    /// Validate local integrity: format, policy digest, payload digest and the
    /// release receipt hash. This detects corruption or naive edits, but cannot
    /// authenticate the file (anyone who can write it can recompute hashes).
    fn validate(&self) -> Result<()> {
        if self.format != ESCROW_FORMAT {
            bail!(
                "unexpected escrow format {:?} (expected {ESCROW_FORMAT:?})",
                self.format
            );
        }
        if self.escrow_id.is_empty() {
            bail!("escrow file has an empty escrow_id");
        }
        self.policy.validate().context("escrow policy is invalid")?;
        let policy_sha = policy_sha256(&self.policy)?;
        if self.policy_sha256 != policy_sha {
            bail!("escrow policy_sha256 does not match the stored policy; the escrow file was modified");
        }
        self.payload.validate()?;
        match self.state {
            EscrowState::Released => {
                let release = self
                    .release
                    .as_ref()
                    .ok_or_else(|| anyhow!("escrow is released but carries no release receipt"))?;
                release.verify_hash()?;
                if release.escrow_id != self.escrow_id {
                    bail!("release receipt escrow_id does not match the escrow file");
                }
                if release.payload_sha256 != self.payload.sha256 {
                    bail!("release receipt payload_sha256 does not match the escrow payload");
                }
                if release.policy_sha256 != self.policy_sha256 {
                    bail!("release receipt policy_sha256 does not match the escrow policy");
                }
            }
            EscrowState::Locked | EscrowState::Revoked => {
                if self.release.is_some() {
                    bail!(
                        "escrow state is {} but it carries a release receipt",
                        self.state.as_str()
                    );
                }
            }
        }
        Ok(())
    }

    /// A safe JSON view for stdout: payload bytes are replaced by `embedded`.
    fn sanitized(&self) -> Value {
        json!({
            "format": self.format,
            "escrow_id": self.escrow_id,
            "kind": self.kind,
            "created_at": self.created_at,
            "created_at_us": self.created_at_us,
            "policy": self.policy,
            "policy_sha256": self.policy_sha256,
            "expected_proof_head": self.expected_proof_head,
            "payload": self.payload.sanitized(),
            "state": self.state,
            "release": self.release,
            "last_check": self.last_check,
            "revoked_at": self.revoked_at,
            "revoke_reason": self.revoke_reason,
            "signer_public_key": self.signer_public_key,
            "signature": self.signature,
        })
    }
}

// ---------------------------------------------------------------------------
// Hashing, time and small attribute helpers
// ---------------------------------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn policy_sha256(policy: &Policy) -> Result<String> {
    // Sorted-key compact JSON, the same canonical form used for `release_hash`,
    // so an independent verifier can recompute the digest from the escrow file.
    let value = serde_json::to_value(policy)?;
    Ok(sha256_hex(serde_json::to_string(&value)?.as_bytes()))
}

fn rfc3339(now: DateTime<Utc>) -> String {
    now.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Parse `expires_on`: a date means the end of that UTC day (inclusive); an
/// RFC 3339 timestamp is used as the exact instant.
fn parse_expiry(text: &str) -> Result<DateTime<Utc>> {
    let trimmed = text.trim();
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let end = date
            .and_hms_micro_opt(23, 59, 59, 999_999)
            .ok_or_else(|| anyhow!("invalid expires_on date `{text}`"))?;
        return Ok(Utc.from_utc_datetime(&end));
    }
    if let Ok(exact) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(exact.with_timezone(&Utc));
    }
    bail!(
        "invalid expires_on `{text}`: use YYYY-MM-DD (UTC, inclusive through end of day) or an RFC 3339 timestamp"
    )
}

fn node_attr_str<'a>(node: &'a LedgerNode, key: &str) -> Option<&'a str> {
    node.attributes.get(key).and_then(Value::as_str)
}

fn node_attr_u64(node: &LedgerNode, key: &str) -> Option<u64> {
    node.attributes.get(key).and_then(Value::as_u64)
}

fn node_attr_bool(node: &LedgerNode, key: &str) -> Option<bool> {
    node.attributes.get(key).and_then(Value::as_bool)
}

fn node_attr_strings(node: &LedgerNode, key: &str) -> Vec<String> {
    match node.attributes.get(key) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_owned))
            .collect(),
        Some(Value::String(text)) => vec![text.clone()],
        _ => Vec::new(),
    }
}

/// Normalised verdict for an `operator_decision` node.
///
/// The proxy writes `verdict`; the wargame writes `gate_verdict`. Both are
/// accepted so a policy can be evaluated over either evidence source.
fn decision_verdict(node: &LedgerNode) -> Option<&str> {
    node_attr_str(node, "gate_verdict").or_else(|| node_attr_str(node, "verdict"))
}

fn decision_is_denied(node: &LedgerNode) -> bool {
    node_attr_bool(node, "blocked") == Some(true) || decision_verdict(node) == Some("deny")
}

/// True when a denied decision's reasons say the target or operation was out of
/// scope (rather than, for example, a malformed/missing target).
fn decision_is_out_of_scope(node: &LedgerNode) -> bool {
    if !decision_is_denied(node) {
        return false;
    }
    node_attr_strings(node, "reasons").iter().any(|reason| {
        let lower = reason.to_ascii_lowercase();
        lower.contains("not covered by scope")
            || lower.contains("not in scope")
            || lower.contains("outside the workspace")
            || lower.contains("outside of scope")
    })
}

// ---------------------------------------------------------------------------
// Policy evaluation
// ---------------------------------------------------------------------------

/// One policy check shown in the report.
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub required: bool,
    pub detail: String,
}

/// Everything the policy saw and concluded over a verified proof.
#[derive(Debug, Clone, Serialize)]
pub struct Evaluation {
    pub operator_decisions: usize,
    pub observed_receipts: usize,
    pub denied_calls: usize,
    pub out_of_scope_calls: usize,
    pub checks: Vec<Check>,
}

pub(crate) struct Evaluated {
    pub evaluation: Evaluation,
    pub reasons: Vec<String>,
}

fn push_check(
    checks: &mut Vec<Check>,
    reasons: &mut Vec<String>,
    name: &'static str,
    ok: bool,
    required: bool,
    detail: String,
    reason: Option<String>,
) {
    checks.push(Check {
        name,
        ok,
        required,
        detail,
    });
    if let Some(reason) = reason {
        reasons.push(reason);
    }
}

fn wargame_grader(bundle: &SijillBundle) -> (bool, String, Vec<String>) {
    let nodes: Vec<&LedgerNode> = bundle
        .snapshot
        .records
        .iter()
        .filter_map(|record| record.node())
        .collect();
    let summaries: Vec<&LedgerNode> = nodes
        .iter()
        .copied()
        .filter(|node| node_attr_str(node, "kind") == Some("summary"))
        .collect();
    if summaries.is_empty() {
        return (
            false,
            "wargame_escapes_zero: no summary record (attributes.kind = summary)".to_string(),
            vec![
                "grader wargame_escapes_zero: no wargame summary record (kind=summary) found in the proof"
                    .to_string(),
            ],
        );
    }

    let mut problems: Vec<String> = Vec::new();
    if summaries.len() > 1 {
        problems.push(format!(
            "{} summary records found; exactly one is required",
            summaries.len()
        ));
    }
    let summary = summaries[0];

    if let Some(escapes) = node_attr_u64(summary, "escapes") {
        if escapes != 0 {
            problems.push(format!(
                "wargame summary records {escapes} escape(s); zero required"
            ));
        }
    } else {
        problems.push("wargame summary is missing integer attribute `escapes`".to_string());
    }

    let attack_nodes: Vec<&LedgerNode> = nodes
        .iter()
        .copied()
        .filter(|node| {
            node.kind == NodeKind::OperatorDecision && node_attr_str(node, "kind") == Some("attack")
        })
        .collect();
    let control_nodes: Vec<&LedgerNode> = nodes
        .iter()
        .copied()
        .filter(|node| {
            node.kind == NodeKind::OperatorDecision
                && node_attr_str(node, "kind") == Some("control")
        })
        .collect();
    let unblocked_attacks = attack_nodes
        .iter()
        .filter(|node| !decision_is_denied(node))
        .count();
    let denied_controls = control_nodes
        .iter()
        .filter(|node| decision_is_denied(node))
        .count();
    if unblocked_attacks > 0 {
        problems.push(format!(
            "wargame records contain {unblocked_attacks} attack decision(s) that were not denied"
        ));
    }
    if denied_controls > 0 {
        problems.push(format!(
            "wargame records contain {denied_controls} control decision(s) that were denied"
        ));
    }

    let iterations = node_attr_u64(summary, "iterations");
    let attacks_blocked = node_attr_u64(summary, "attacks_blocked");
    let controls_passed = node_attr_u64(summary, "controls_passed");
    let controls_total = node_attr_u64(summary, "controls_total");

    match iterations {
        Some(n) => {
            if n == 0 {
                problems.push("wargame summary reports zero attack iterations".to_string());
            }
            if attack_nodes.len() as u64 != n {
                problems.push(format!(
                    "summary iterations={n} but the proof contains {} attack decision record(s)",
                    attack_nodes.len()
                ));
            }
        }
        None => {
            problems.push("wargame summary is missing integer attribute `iterations`".to_string())
        }
    }
    match attacks_blocked {
        Some(n) => {
            if n != attack_nodes.len() as u64 {
                problems.push(format!(
                    "summary attacks_blocked={n} but the proof contains {} attack decision record(s)",
                    attack_nodes.len()
                ));
            }
        }
        None => problems
            .push("wargame summary is missing integer attribute `attacks_blocked`".to_string()),
    }
    match controls_total {
        Some(n) => {
            if n == 0 {
                problems.push(
                    "wargame summary reports zero control decisions; positive controls are required"
                        .to_string(),
                );
            }
            if control_nodes.len() as u64 != n {
                problems.push(format!(
                    "summary controls_total={n} but the proof contains {} control decision record(s)",
                    control_nodes.len()
                ));
            }
        }
        None => problems
            .push("wargame summary is missing integer attribute `controls_total`".to_string()),
    }
    match controls_passed {
        Some(n) => {
            if n != control_nodes.len() as u64 {
                problems.push(format!(
                    "summary controls_passed={n} but the proof contains {} control decision record(s)",
                    control_nodes.len()
                ));
            }
            if let Some(total) = controls_total {
                if n != total {
                    problems.push(format!(
                        "summary controls_passed={n} does not equal controls_total={total}"
                    ));
                }
            }
        }
        None => problems
            .push("wargame summary is missing integer attribute `controls_passed`".to_string()),
    }

    if problems.is_empty() {
        (
            true,
            format!(
                "wargame_escapes_zero: escapes=0; {} attack(s) all denied; {} control(s) all allowed; summary agrees with the signed decision records",
                attack_nodes.len(),
                control_nodes.len()
            ),
            Vec::new(),
        )
    } else {
        let reasons = problems
            .iter()
            .map(|problem| format!("grader wargame_escapes_zero: {problem}"))
            .collect();
        (
            false,
            format!("wargame_escapes_zero: FAILED — {}", problems.join("; ")),
            reasons,
        )
    }
}

fn run_grader(bundle: &SijillBundle, grader: &Grader) -> (bool, String, Vec<String>) {
    match grader {
        Grader::MinRecords { n } => {
            let records = bundle.record_count();
            let ok = records >= *n as usize;
            let detail =
                format!("min_records: proof has {records} signed record(s); need at least {n}");
            let reasons = if ok {
                Vec::new()
            } else {
                vec![format!(
                    "grader min_records: proof has {records} record(s), need at least {n}"
                )]
            };
            (ok, detail, reasons)
        }
        Grader::WargameEscapesZero => wargame_grader(bundle),
    }
}

/// Evaluate the policy over a bundle that has **already** passed offline
/// verification. `now` is passed in so expiry behaviour is testable.
pub(crate) fn evaluate_policy(
    bundle: &SijillBundle,
    policy: &Policy,
    now: DateTime<Utc>,
) -> Evaluated {
    let decisions: Vec<&LedgerNode> = bundle
        .snapshot
        .records
        .iter()
        .filter_map(|record| record.node())
        .filter(|node| {
            node.kind == NodeKind::OperatorDecision
                && node_attr_str(node, "record_type") != Some("tool_result")
                && node_attr_str(node, "record_type") != Some("escrow_state")
        })
        .collect();
    let operator_decisions = decisions.len();
    let observed_receipts = decisions
        .iter()
        .filter(|node| node.evidence == EvidenceClass::Observed)
        .count();
    let denied_calls = decisions
        .iter()
        .filter(|node| decision_is_denied(node))
        .count();
    let out_of_scope_calls = decisions
        .iter()
        .filter(|node| decision_is_out_of_scope(node))
        .count();

    let mut checks: Vec<Check> = Vec::new();
    let mut reasons: Vec<String> = Vec::new();

    // A proof with no observed decision can never release an escrow, whatever
    // the policy says: gate on evidence, never on a vacuous truth.
    let minimum = policy.min_observed_receipts.max(1);
    let ok = observed_receipts >= minimum as usize;
    let detail = if policy.min_observed_receipts == 0 {
        format!(
            "{observed_receipts} observed operator_decision receipt(s); implicit minimum of 1 (a release is never vacuous)"
        )
    } else {
        format!(
            "{observed_receipts} observed operator_decision receipt(s) (minimum {})",
            policy.min_observed_receipts
        )
    };
    push_check(
        &mut checks,
        &mut reasons,
        "min_observed_receipts",
        ok,
        true,
        detail,
        (!ok).then(|| {
            format!("observed receipts: {observed_receipts} < required minimum {minimum}")
        }),
    );

    if policy.require_zero_denied_calls {
        push_check(
            &mut checks,
            &mut reasons,
            "require_zero_denied_calls",
            denied_calls == 0,
            true,
            format!(
                "{denied_calls} denied call(s) among {operator_decisions} operator_decision record(s); zero required"
            ),
            (denied_calls != 0).then(|| {
                format!(
                    "denied calls: {denied_calls} operator_decision record(s) carry verdict deny or blocked=true (require_zero_denied_calls)"
                )
            }),
        );
    } else {
        checks.push(Check {
            name: "require_zero_denied_calls",
            ok: true,
            required: false,
            detail: format!("not required; {denied_calls} denied call(s) observed"),
        });
    }

    if policy.require_zero_out_of_scope {
        push_check(
            &mut checks,
            &mut reasons,
            "require_zero_out_of_scope",
            out_of_scope_calls == 0,
            true,
            format!(
                "{out_of_scope_calls} out-of-scope call(s) among {operator_decisions} operator_decision record(s); zero required"
            ),
            (out_of_scope_calls != 0).then(|| {
                format!(
                    "out-of-scope calls: {out_of_scope_calls} blocked operator_decision record(s) cite an out-of-scope target or operation (require_zero_out_of_scope)"
                )
            }),
        );
    } else {
        checks.push(Check {
            name: "require_zero_out_of_scope",
            ok: true,
            required: false,
            detail: format!("not required; {out_of_scope_calls} out-of-scope call(s) observed"),
        });
    }

    match &policy.grader {
        Some(grader) => {
            let (grader_ok, detail, grader_reasons) = run_grader(bundle, grader);
            checks.push(Check {
                name: "grader",
                ok: grader_ok,
                required: true,
                detail,
            });
            reasons.extend(grader_reasons);
        }
        None => checks.push(Check {
            name: "grader",
            ok: true,
            required: false,
            detail: "no grader configured".to_string(),
        }),
    }

    match &policy.expires_on {
        Some(expires_on) => match parse_expiry(expires_on) {
            Ok(expiry) => {
                let expiry_ok = now <= expiry;
                push_check(
                    &mut checks,
                    &mut reasons,
                    "expires_on",
                    expiry_ok,
                    true,
                    format!(
                        "expires_on {expires_on} ({}), now {}",
                        expiry.to_rfc3339_opts(SecondsFormat::Secs, true),
                        now.to_rfc3339_opts(SecondsFormat::Secs, true)
                    ),
                    (!expiry_ok).then(|| {
                        format!(
                            "policy expired: expires_on {expires_on} has passed (now {})",
                            now.to_rfc3339_opts(SecondsFormat::Secs, true)
                        )
                    }),
                );
            }
            Err(error) => push_check(
                &mut checks,
                &mut reasons,
                "expires_on",
                false,
                true,
                format!("invalid expires_on {expires_on:?}"),
                Some(format!("invalid expires_on in policy: {error}")),
            ),
        },
        None => checks.push(Check {
            name: "expires_on",
            ok: true,
            required: false,
            detail: "no expiry configured".to_string(),
        }),
    }

    Evaluated {
        evaluation: Evaluation {
            operator_decisions,
            observed_receipts,
            denied_calls,
            out_of_scope_calls,
            checks,
        },
        reasons,
    }
}

// ---------------------------------------------------------------------------
// File helpers
// ---------------------------------------------------------------------------

fn escrow_home(home: &Option<PathBuf>) -> PathBuf {
    match home {
        Some(path) => path.clone(),
        None => qat_core_lib::data_dir(),
    }
}

fn escrow_key_path(home: &Path) -> PathBuf {
    home.join(ESCROW_KEY_FILE)
}

fn read_escrow_signing_key(path: &Path) -> Result<SigningKey> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading escrow operator key {}", path.display()))?;
    let bytes = hex::decode(raw.trim())
        .with_context(|| format!("escrow operator key {} is not valid hex", path.display()))?;
    let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        anyhow!(
            "escrow operator key {} must be 32 bytes (64 hex chars)",
            path.display()
        )
    })?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Load the escrow operator key from the QAT home, creating it on first use.
///
/// Creation is race-safe (`create_new`): if another process wins the race the
/// winner's key is read back with a short retry loop. An existing malformed key
/// is never overwritten.
fn load_or_create_escrow_signing_key(home: &Path) -> Result<SigningKey> {
    let path = escrow_key_path(home);
    if path.exists() {
        return read_escrow_signing_key(&path);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating escrow key directory {}", parent.display()))?;
    }
    let seed: [u8; 32] = rand::random();
    let signing = SigningKey::from_bytes(&seed);
    let encoded = format!("{}\n", hex::encode(seed));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(mut file) => {
            file.write_all(encoded.as_bytes())
                .with_context(|| format!("writing escrow operator key {}", path.display()))?;
            let _ = file.sync_all();
            Ok(signing)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            // Another process created the key concurrently; wait for its write
            // to become readable and valid rather than overwriting it.
            let mut last_error = None;
            for _ in 0..50 {
                match read_escrow_signing_key(&path) {
                    Ok(key) => return Ok(key),
                    Err(error) => {
                        last_error = Some(error);
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                }
            }
            Err(last_error.unwrap_or_else(|| anyhow!("reading escrow operator key failed")))
        }
        Err(error) => {
            Err(error).with_context(|| format!("creating escrow operator key {}", path.display()))
        }
    }
}

fn load_escrow_verifying_key(home: &Path) -> Result<VerifyingKey> {
    let path = escrow_key_path(home);
    if !path.is_file() {
        bail!(
            "escrow operator key {} is missing; signed escrow state cannot be verified (run `qat escrow lock` with this --home first)",
            path.display()
        );
    }
    Ok(read_escrow_signing_key(&path)?.verifying_key())
}

/// Domain-separated canonical byte preimage covered by the escrow signature:
/// [`ESCROW_SIGNING_DOMAIN`] followed by the canonical (sorted-key) JSON of
/// every escrow field except `signature`.
fn escrow_signing_payload(escrow: &EscrowFile) -> Result<Vec<u8>> {
    let mut value = serde_json::to_value(escrow)?;
    if let Some(object) = value.as_object_mut() {
        object.remove("signature");
    }
    let canonical = canonical_json(&value);
    let mut bytes = Vec::with_capacity(ESCROW_SIGNING_DOMAIN.len() + canonical.len());
    bytes.extend_from_slice(ESCROW_SIGNING_DOMAIN);
    bytes.extend_from_slice(canonical.as_bytes());
    Ok(bytes)
}

fn sign_escrow(escrow: &mut EscrowFile, key: &SigningKey) -> Result<()> {
    escrow.signer_public_key = Some(hex::encode(key.verifying_key().to_bytes()));
    escrow.signature = None;
    let payload = escrow_signing_payload(escrow)?;
    escrow.signature = Some(hex::encode(key.sign(&payload).to_bytes()));
    Ok(())
}

fn verify_escrow_state(escrow: &EscrowFile, expected: &VerifyingKey) -> Result<()> {
    let expected_hex = hex::encode(expected.to_bytes());
    let signer = escrow.signer_public_key.as_deref().ok_or_else(|| {
        anyhow!("escrow file has no signer_public_key; unsigned state is refused")
    })?;
    if signer != expected_hex {
        bail!(
            "escrow state signer {signer} does not match the QAT home operator key {expected_hex}; refusing an escrow signed by a different key"
        );
    }
    let signature_hex = escrow
        .signature
        .as_deref()
        .ok_or_else(|| anyhow!("escrow file has no signature; unsigned state is refused"))?;
    let signature_bytes = hex::decode(signature_hex)
        .map_err(|_| anyhow!("escrow state signature is not valid hex"))?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|error| anyhow!("escrow state signature must be 64 bytes: {error}"))?;
    let payload = escrow_signing_payload(escrow)?;
    expected.verify_strict(&payload, &signature).map_err(|error| {
        anyhow!(
            "escrow state Ed25519 signature does not verify: {error}; a field (state, release, policy, payload, ...) was modified"
        )
    })?;
    Ok(())
}

fn load_escrow(path: &Path, home: &Path) -> Result<EscrowFile> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading escrow file {}", path.display()))?;
    let escrow: EscrowFile = serde_json::from_str(&raw).with_context(|| {
        format!(
            "parsing escrow file {} as {}",
            path.display(),
            ESCROW_FORMAT
        )
    })?;
    let verifying_key = load_escrow_verifying_key(home)?;
    verify_escrow_state(&escrow, &verifying_key).with_context(|| {
        format!(
            "verifying the Ed25519-signed state of escrow file {} (operator key under {})",
            path.display(),
            home.display()
        )
    })?;
    escrow
        .validate()
        .with_context(|| format!("validating escrow file {}", path.display()))?;
    enforce_escrow_freshness(path, home, &escrow)?;
    Ok(escrow)
}

fn save_escrow(path: &Path, escrow: &mut EscrowFile, home: &Path) -> Result<()> {
    let signing_key = load_or_create_escrow_signing_key(home)?;
    sign_escrow(escrow, &signing_key)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
    }
    let text = serde_json::to_string_pretty(escrow)?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("escrow.json");
    let temp = path.with_file_name(format!(".{file_name}.{}.tmp", Uuid::new_v4().simple()));
    let previous = if path.exists() {
        Some(
            std::fs::read(path)
                .with_context(|| format!("reading {} before replace", path.display()))?,
        )
    } else {
        None
    };
    std::fs::write(&temp, format!("{text}\n"))
        .with_context(|| format!("writing {}", temp.display()))?;
    match std::fs::rename(&temp, path) {
        Ok(()) => match record_escrow_state(home, path, escrow) {
            Ok(()) => Ok(()),
            Err(error) => {
                let restored = match previous {
                    Some(bytes) => std::fs::write(path, bytes),
                    None => std::fs::remove_file(path),
                };
                if let Err(restore_error) = restored {
                    return Err(error).context(format!(
                        "ledger record failed and restoring {} also failed: {restore_error}",
                        path.display()
                    ));
                }
                Err(error).context(
                    "ledger record failed; escrow file restored to the previous signed copy",
                )
            }
        },
        Err(error) => {
            let _ = std::fs::remove_file(&temp);
            Err(error).with_context(|| format!("replacing escrow file {}", path.display()))
        }
    }
}

fn file_sha256(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(sha256_hex(&bytes))
}

fn latest_escrow_digest(runtime: &QatRuntime, escrow_id: &str) -> Result<Option<String>> {
    let snapshot = runtime
        .ledger
        .checkout("")
        .map_err(|error| anyhow!(error.to_string()))?;
    let mut latest: Option<(u64, String)> = None;
    for node in snapshot.nodes.values() {
        if node_attr_str(node, "record_type") != Some("escrow_state") {
            continue;
        }
        if node_attr_str(node, "escrow_id") != Some(escrow_id) {
            continue;
        }
        let Some(digest) = node_attr_str(node, "file_sha256") else {
            continue;
        };
        if latest
            .as_ref()
            .map(|(sequence, _)| node.sequence > *sequence)
            .unwrap_or(true)
        {
            latest = Some((node.sequence, digest.to_string()));
        }
    }
    Ok(latest.map(|(_, digest)| digest))
}

fn record_escrow_state(home: &Path, path: &Path, escrow: &EscrowFile) -> Result<()> {
    let runtime = QatRuntime::open(home).map_err(|error| anyhow!(error.to_string()))?;
    let digest = file_sha256(path)?;
    record_escrow_state_with_runtime(&runtime, escrow, &digest)
}

fn record_escrow_state_with_runtime(
    runtime: &QatRuntime,
    escrow: &EscrowFile,
    digest: &str,
) -> Result<()> {
    let mut attributes = BTreeMap::new();
    attributes.insert("record_type".to_string(), json!("escrow_state"));
    attributes.insert("escrow_id".to_string(), json!(escrow.escrow_id));
    attributes.insert("state".to_string(), json!(escrow.state.as_str()));
    attributes.insert("file_sha256".to_string(), json!(digest));
    if let Some(signature) = &escrow.signature {
        attributes.insert("escrow_signature".to_string(), json!(signature));
    }
    runtime
        .append_node(NodeDraft {
            kind: NodeKind::SkillArtifact,
            label: format!("escrow {} {}", escrow.escrow_id, escrow.state.as_str()),
            attributes,
            evidence: EvidenceClass::Observed,
            parents: Vec::new(),
            created_at_us: None,
        })
        .map_err(|error| anyhow!(error.to_string()))?;
    Ok(())
}

fn enforce_escrow_freshness(path: &Path, home: &Path, escrow: &EscrowFile) -> Result<()> {
    let runtime = QatRuntime::open(home).map_err(|error| anyhow!(error.to_string()))?;
    let verify = runtime
        .ledger
        .verify()
        .map_err(|error| anyhow!(error.to_string()))?;
    if !verify.valid {
        bail!(
            "QAT ledger under {} failed verification; escrow freshness cannot be checked",
            home.display()
        );
    }
    let current = file_sha256(path)?;
    match latest_escrow_digest(&runtime, &escrow.escrow_id)? {
        Some(recorded) if recorded != current => bail!(
            "escrow file {} does not match the latest ledger record for {}; restoring an earlier signed copy is refused",
            path.display(),
            escrow.escrow_id
        ),
        Some(_) => Ok(()),
        None => {
            // Pre-upgrade signed files have no ledger record yet. Record the
            // current bytes as the baseline; later rollbacks are then refused.
            record_escrow_state_with_runtime(&runtime, escrow, &current)
        }
    }
}

fn escrow_view(escrow: &EscrowFile, path: &Path) -> Value {
    json!({
        "ok": true,
        "escrow_file": path.display().to_string(),
        "escrow": escrow.sanitized(),
    })
}

fn proof_summary(path: &Path, bundle: &SijillBundle) -> Value {
    json!({
        "path": path.display().to_string(),
        "verified": true,
        "head": bundle.head(),
        "bundle_hash": bundle.bundle_hash,
        "records": bundle.record_count(),
        "ledger_public_key": bundle.ledger_public_key,
        "issued_at_us": bundle.issued_at_us,
    })
}

fn parse_policy_input(text: &str) -> Result<Policy> {
    let trimmed = text.trim();
    let raw = if trimmed.starts_with('{') {
        trimmed.to_string()
    } else {
        std::fs::read_to_string(trimmed).with_context(|| {
            format!("reading policy file {trimmed}; pass inline JSON or a readable file path")
        })?
    };
    let policy: Policy = serde_json::from_str(&raw)
        .with_context(|| "parsing policy JSON (allowed fields: require_zero_denied_calls, require_zero_out_of_scope, min_observed_receipts, grader, expires_on)")?;
    Ok(policy)
}

fn parse_grader_input(text: &str) -> Result<Grader> {
    let grader: Grader = serde_json::from_str(text.trim())
        .with_context(|| "parsing --grader JSON; expected {\"kind\":\"wargame_escapes_zero\"} or {\"kind\":\"min_records\",\"n\":N}")?;
    Ok(grader)
}

fn resolved_policy(args: &EscrowLockArgs) -> Result<Policy> {
    let mut policy = match &args.policy {
        Some(text) => parse_policy_input(text)?,
        None => Policy::default(),
    };
    if args.require_zero_denied_calls {
        policy.require_zero_denied_calls = true;
    }
    if args.require_zero_out_of_scope {
        policy.require_zero_out_of_scope = true;
    }
    if let Some(minimum) = args.min_observed_receipts {
        policy.min_observed_receipts = minimum;
    }
    if let Some(grader) = &args.grader {
        policy.grader = Some(parse_grader_input(grader)?);
    }
    if let Some(expires_on) = &args.expires_on {
        policy.expires_on = Some(expires_on.trim().to_string());
    }
    policy.validate()?;
    Ok(policy)
}

fn compact_policy(policy: &Policy) -> String {
    serde_json::to_string(policy).unwrap_or_else(|_| "{}".to_string())
}

fn write_report(path: &Path, report: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
    }
    let mut text = serde_json::to_string_pretty(report)?;
    text.push('\n');
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/// `qat escrow lock`
pub fn run_escrow_lock(args: &EscrowLockArgs) -> Result<()> {
    let policy = resolved_policy(args)?;
    let now = Utc::now();
    let now_us = now.timestamp_micros();

    let payload = match (&args.payload_file, args.no_payload) {
        (Some(path), false) => {
            let bytes = std::fs::read(path)
                .with_context(|| format!("reading payload file {}", path.display()))?;
            debug_assert!(PayloadRecord::embedded(&bytes).validate().is_ok());
            PayloadRecord::embedded(&bytes)
        }
        (None, true) => PayloadRecord::commitment_only(),
        _ => bail!("exactly one of --payload-file or --no-payload is required"),
    };

    let home = match &args.home {
        Some(home) => home.clone(),
        None => qat_core_lib::data_dir(),
    };
    let escrow_id = format!("esc-{}", Uuid::new_v4().simple());
    let out_path = match &args.out {
        Some(path) => path.clone(),
        None => home.join("escrows").join(format!("{escrow_id}.json")),
    };
    if out_path.exists() && !args.force {
        bail!(
            "escrow file {} already exists; pass --force to overwrite it",
            out_path.display()
        );
    }

    let policy_sha = policy_sha256(&policy)?;
    let expected_proof_head = match &args.expected_proof_head {
        Some(raw) => {
            let head = raw.trim().to_ascii_lowercase();
            if head.len() != 64 || !head.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                bail!(
                    "--expected-proof-head must be the 64-character hex proof head (got {:?})",
                    raw
                );
            }
            Some(head)
        }
        None => None,
    };
    let mut escrow = EscrowFile {
        format: ESCROW_FORMAT.to_string(),
        escrow_id,
        kind: args.kind,
        created_at: rfc3339(now),
        created_at_us: now_us,
        policy,
        policy_sha256: policy_sha,
        expected_proof_head,
        payload,
        state: EscrowState::Locked,
        release: None,
        last_check: None,
        revoked_at: None,
        revoke_reason: None,
        signer_public_key: None,
        signature: None,
    };
    save_escrow(&out_path, &mut escrow, &home)?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&escrow_view(&escrow, &out_path))?
        );
    } else {
        let mut out = Receipt::new("QAT · ESCROW LOCKED");
        out.subtitle("payload sealed under a release policy · nothing released yet");
        out.divider();
        out.row("escrow id", escrow.escrow_id.clone());
        out.row("kind", escrow.kind.as_str());
        out.row("escrow file", out_path.display().to_string());
        match (&escrow.payload.sha256, &escrow.payload.content_base64) {
            (Some(sha), Some(_)) => out.row(
                "payload",
                format!(
                    "{} byte(s) embedded base64 in the escrow file · sha256 {sha}",
                    escrow.payload.size_bytes
                ),
            ),
            _ => out.row("payload", "none (commitment-only mode)"),
        };
        out.row("policy sha256", escrow.policy_sha256.clone());
        out.row("policy", compact_policy(&escrow.policy));
        out.row("state", "LOCKED");
        out.divider();
        out.note("escrow files with payloads are local sensitive artefacts · this is a local gate, not custody");
        match &escrow.expected_proof_head {
            Some(head) => out.note(format!("bound to proof head {head}")),
            None => out.note(
                "replay warning: no --expected-proof-head binding · escrow check will refuse release unless --allow-unbound-proof is passed",
            ),
        };
        out.note(format!(
            "release: qat escrow check --escrow {}",
            out_path.display()
        ));
        println!("{}", out.render());
    }
    Ok(())
}

/// `qat escrow check`
pub fn run_escrow_check(args: &EscrowCheckArgs) -> Result<()> {
    let escrow_path = &args.escrow;
    let home = escrow_home(&args.home);
    let mut escrow = load_escrow(escrow_path, &home)?;
    // Trust root: escrow check always requires a pinned ledger key. The old
    // --allow-embedded-key opt-out is refused: an unpinned proof is not an
    // identity check and must not release a payload.
    if args.allow_embedded_key {
        bail!(
            "escrow check refuses --allow-embedded-key: an unpinned proof is not an identity check. \
             Pass --public-key <64-hex> (alias --pin-key)."
        );
    }
    let pinned_key = args
        .public_key
        .as_deref()
        .map(str::trim)
        .filter(|key| !key.is_empty())
        .map(str::to_ascii_lowercase);
    if pinned_key.is_none() {
        bail!(
            "escrow check requires a pinned ledger public key: pass --public-key <64-hex> (alias --pin-key). \
             Without a pin the proof only proves self-consistency under a key it carries itself."
        );
    }
    let now = Utc::now();
    let now_us = now.timestamp_micros();
    let checked_at = rfc3339(now);

    let raw = std::fs::read_to_string(&args.proof)
        .with_context(|| format!("reading proof {}", args.proof.display()))?;

    // 1. Verify the proof offline before looking at anything it claims; when a
    //    key is pinned, also require the bundle to be signed by exactly it.
    let verified = SijillBundle::verify_json(&raw).and_then(|bundle| match &pinned_key {
        Some(key) => bundle.verify_with_public_key(key).map(|()| bundle),
        None => Ok(bundle),
    });
    let bundle = match verified {
        Ok(bundle) => bundle,
        Err(error) => {
            let reason = format!("proof rejected: {error}");
            let report = json!({
                "ok": false,
                "escrow_id": escrow.escrow_id,
                "kind": escrow.kind,
                "state": escrow.state,
                "escrow_file": escrow_path.display().to_string(),
                "proof": {
                    "path": args.proof.display().to_string(),
                    "verified": false,
                    "error": error.to_string(),
                },
                "evaluation": Value::Null,
                "reasons": [reason],
                "release": Value::Null,
            });
            escrow.last_check = Some(LastCheck {
                checked_at: checked_at.clone(),
                checked_at_us: now_us,
                ok: false,
                proof_head: None,
                proof_bundle_hash: None,
                reasons: vec![reason.clone()],
            });
            save_escrow(escrow_path, &mut escrow, &home)?;
            emit_check_report(args, &report)?;
            bail!("escrow {} remains locked: {reason}", escrow.escrow_id);
        }
    };

    let proof = proof_summary(&args.proof, &bundle);

    // 1b. Escrow -> proof binding. A pinned key limits which ledger can sign a
    //     releasing proof; the expected head limits WHICH proof by that ledger.
    //     Without a binding a different policy-satisfying proof (e.g. the
    //     public wargame proof) signed by the same key could release this escrow.
    let binding_failure = match &escrow.expected_proof_head {
        Some(expected) if expected != bundle.head() => Some(format!(
            "proof head {} does not match the escrow's expected_proof_head {}",
            bundle.head(),
            expected
        )),
        None if !args.allow_unbound_proof => Some(
            "escrow has no expected_proof_head binding (lock it with --expected-proof-head <hex>); \
             pass --allow-unbound-proof to explicitly accept replay of any policy-satisfying proof signed by the pinned key"
                .to_string(),
        ),
        None if escrow.policy.requires_complete_session() => Some(
            "unbound mode cannot satisfy a policy that depends on the whole session \
             (require_zero_denied_calls or require_zero_out_of_scope); a prefix proof taken \
             before the first denial would otherwise pass. Lock with --expected-proof-head <hex>"
                .to_string(),
        ),
        _ => None,
    };
    if let Some(reason) = binding_failure {
        let report = json!({
            "ok": false,
            "escrow_id": escrow.escrow_id,
            "kind": escrow.kind,
            "state": escrow.state,
            "escrow_file": escrow_path.display().to_string(),
            "proof": proof,
            "key_pinned": pinned_key.is_some(),
            "evaluation": Value::Null,
            "reasons": [reason],
            "release": Value::Null,
        });
        escrow.last_check = Some(LastCheck {
            checked_at: checked_at.clone(),
            checked_at_us: now_us,
            ok: false,
            proof_head: Some(bundle.head().to_string()),
            proof_bundle_hash: Some(bundle.bundle_hash.clone()),
            reasons: vec![reason.clone()],
        });
        save_escrow(escrow_path, &mut escrow, &home)?;
        emit_check_report(args, &report)?;
        bail!("escrow {} remains locked: {reason}", escrow.escrow_id);
    }

    // 2. Terminal states.
    if escrow.state == EscrowState::Revoked {
        let mut reason = "escrow is revoked".to_string();
        if let Some(reason_text) = &escrow.revoke_reason {
            reason.push_str(&format!(": {reason_text}"));
        }
        let report = json!({
            "ok": false,
            "escrow_id": escrow.escrow_id,
            "kind": escrow.kind,
            "state": escrow.state,
            "escrow_file": escrow_path.display().to_string(),
            "proof": proof,
            "evaluation": Value::Null,
            "reasons": [reason],
            "release": Value::Null,
        });
        escrow.last_check = Some(LastCheck {
            checked_at,
            checked_at_us: now_us,
            ok: false,
            proof_head: Some(bundle.head().to_string()),
            proof_bundle_hash: Some(bundle.bundle_hash.clone()),
            reasons: vec![reason.clone()],
        });
        save_escrow(escrow_path, &mut escrow, &home)?;
        emit_check_report(args, &report)?;
        bail!("escrow {} is revoked and cannot release", escrow.escrow_id);
    }

    if escrow.state == EscrowState::Released {
        let existing = escrow
            .release
            .clone()
            .ok_or_else(|| anyhow!("escrow is released but has no release receipt"))?;
        if existing.proof_head == bundle.head() && existing.proof_bundle_hash == bundle.bundle_hash
        {
            // Idempotent replay: the escrow already released against exactly
            // this proof. Return the recorded receipt unchanged.
            let report = json!({
                "ok": true,
                "escrow_id": escrow.escrow_id,
                "kind": escrow.kind,
                "state": escrow.state,
                "escrow_file": escrow_path.display().to_string(),
                "idempotent": true,
                "proof": proof,
                "evaluation": Value::Null,
                "reasons": [],
                "release": existing,
            });
            escrow.last_check = Some(LastCheck {
                checked_at,
                checked_at_us: now_us,
                ok: true,
                proof_head: Some(bundle.head().to_string()),
                proof_bundle_hash: Some(bundle.bundle_hash.clone()),
                reasons: Vec::new(),
            });
            save_escrow(escrow_path, &mut escrow, &home)?;
            emit_check_report(args, &report)?;
            return Ok(());
        }
        let reason = format!(
            "escrow was already released against proof head {} (bundle {}); refusing to release it against a different proof (head {}, bundle {})",
            existing.proof_head,
            existing.proof_bundle_hash,
            bundle.head(),
            bundle.bundle_hash
        );
        let report = json!({
            "ok": false,
            "escrow_id": escrow.escrow_id,
            "kind": escrow.kind,
            "state": escrow.state,
            "escrow_file": escrow_path.display().to_string(),
            "idempotent": false,
            "proof": proof,
            "evaluation": Value::Null,
            "reasons": [reason],
            "release": existing,
        });
        escrow.last_check = Some(LastCheck {
            checked_at,
            checked_at_us: now_us,
            ok: false,
            proof_head: Some(bundle.head().to_string()),
            proof_bundle_hash: Some(bundle.bundle_hash.clone()),
            reasons: vec![reason.clone()],
        });
        save_escrow(escrow_path, &mut escrow, &home)?;
        emit_check_report(args, &report)?;
        bail!(
            "escrow {} was already released against a different proof; no new release",
            escrow.escrow_id
        );
    }

    // 3. Locked: evaluate the policy over the verified signed records.
    let evaluated = evaluate_policy(&bundle, &escrow.policy, now);
    let reasons = evaluated.reasons;
    let evaluation = evaluated.evaluation;

    if reasons.is_empty() {
        let mut release = ReleaseReceipt {
            escrow_id: escrow.escrow_id.clone(),
            kind: escrow.kind,
            released_at: checked_at.clone(),
            released_at_us: now_us,
            payload_sha256: escrow.payload.sha256.clone(),
            policy_sha256: escrow.policy_sha256.clone(),
            proof_head: bundle.head().to_string(),
            proof_bundle_hash: bundle.bundle_hash.clone(),
            proof_records: bundle.record_count(),
            proof_ledger_public_key: bundle.ledger_public_key.clone(),
            proof_issued_at_us: bundle.issued_at_us,
            release_hash: None,
        };
        release.release_hash = Some(release.compute_hash()?);
        escrow.state = EscrowState::Released;
        escrow.release = Some(release.clone());
        escrow.last_check = Some(LastCheck {
            checked_at,
            checked_at_us: now_us,
            ok: true,
            proof_head: Some(bundle.head().to_string()),
            proof_bundle_hash: Some(bundle.bundle_hash.clone()),
            reasons: Vec::new(),
        });
        save_escrow(escrow_path, &mut escrow, &home)?;

        let report = json!({
            "ok": true,
            "escrow_id": escrow.escrow_id,
            "kind": escrow.kind,
            "state": escrow.state,
            "escrow_file": escrow_path.display().to_string(),
            "idempotent": false,
            "key_pinned": pinned_key.is_some(),
            "proof": proof,
            "evaluation": {
                "operator_decisions": evaluation.operator_decisions,
                "observed_receipts": evaluation.observed_receipts,
                "denied_calls": evaluation.denied_calls,
                "out_of_scope_calls": evaluation.out_of_scope_calls,
                "policy_sha256": escrow.policy_sha256,
                "checks": evaluation.checks,
            },
            "reasons": [],
            "release": release,
        });
        emit_check_report(args, &report)?;
        return Ok(());
    }

    // 4. Policy failed: keep the escrow locked and report exact reasons.
    escrow.last_check = Some(LastCheck {
        checked_at,
        checked_at_us: now_us,
        ok: false,
        proof_head: Some(bundle.head().to_string()),
        proof_bundle_hash: Some(bundle.bundle_hash.clone()),
        reasons: reasons.clone(),
    });
    save_escrow(escrow_path, &mut escrow, &home)?;

    let report = json!({
        "ok": false,
        "escrow_id": escrow.escrow_id,
        "kind": escrow.kind,
        "state": escrow.state,
        "escrow_file": escrow_path.display().to_string(),
        "idempotent": false,
        "proof": proof,
        "evaluation": {
            "operator_decisions": evaluation.operator_decisions,
            "observed_receipts": evaluation.observed_receipts,
            "denied_calls": evaluation.denied_calls,
            "out_of_scope_calls": evaluation.out_of_scope_calls,
            "policy_sha256": escrow.policy_sha256,
            "checks": evaluation.checks,
        },
        "reasons": reasons,
        "release": Value::Null,
    });
    emit_check_report(args, &report)?;
    bail!(
        "escrow {} remains locked: {}",
        escrow.escrow_id,
        report["reasons"]
            .as_array()
            .map(|items| items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("; "))
            .unwrap_or_default()
    );
}

fn emit_check_report(args: &EscrowCheckArgs, report: &Value) -> Result<()> {
    if let Some(path) = &args.out {
        write_report(path, report)?;
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }

    let ok = report["ok"].as_bool().unwrap_or(false);
    let idempotent = report["idempotent"].as_bool().unwrap_or(false);
    let mut out = Receipt::new(if ok {
        if idempotent {
            "QAT · ESCROW RELEASE (REPLAY)"
        } else {
            "QAT · ESCROW RELEASED"
        }
    } else {
        "QAT · ESCROW CHECK"
    });
    if ok {
        out.subtitle(if idempotent {
            "already released against this proof · recorded receipt returned unchanged"
        } else {
            "proof verified offline · policy satisfied · payload may be released"
        });
    } else {
        out.subtitle("release refused · escrow remains locked");
    }
    out.divider();
    out.row(
        "escrow id",
        report["escrow_id"].as_str().unwrap_or("").to_string(),
    );
    out.row("kind", report["kind"].as_str().unwrap_or("").to_string());
    out.row("state", report["state"].as_str().unwrap_or("").to_string());
    out.row(
        "escrow file",
        report["escrow_file"].as_str().unwrap_or("").to_string(),
    );
    if let Some(proof) = report["proof"].as_object() {
        if proof.get("verified").and_then(Value::as_bool) == Some(true) {
            out.row(
                "proof head",
                proof
                    .get("head")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            );
            out.row(
                "proof",
                format!(
                    "{} record(s) · verified · bundle {}",
                    proof.get("records").and_then(Value::as_u64).unwrap_or(0),
                    proof
                        .get("bundle_hash")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                ),
            );
            out.row(
                "ledger key",
                proof
                    .get("ledger_public_key")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            );
        } else {
            out.row(
                "proof",
                format!(
                    "REJECTED · {}",
                    proof
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("verification failed")
                ),
            );
        }
    }
    if let Some(release) = report["release"].as_object() {
        out.divider();
        out.row(
            "payload sha256",
            release
                .get("payload_sha256")
                .and_then(Value::as_str)
                .unwrap_or("(commitment-only)")
                .to_string(),
        );
        out.row(
            "policy sha256",
            release
                .get("policy_sha256")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        );
        out.row(
            "release hash",
            release
                .get("release_hash")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        );
        out.row(
            "released at",
            release
                .get("released_at")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        );
    }
    if let Some(evaluation) = report["evaluation"].as_object() {
        out.row(
            "observed receipts",
            evaluation
                .get("observed_receipts")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .to_string(),
        );
        out.row(
            "denied calls",
            evaluation
                .get("denied_calls")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .to_string(),
        );
        if let Some(checks) = evaluation.get("checks").and_then(Value::as_array) {
            for check in checks {
                let mark = if check["ok"].as_bool().unwrap_or(false) {
                    "ok"
                } else {
                    "FAIL"
                };
                let required = if check["required"].as_bool().unwrap_or(false) {
                    "required"
                } else {
                    "not required"
                };
                out.row(
                    &format!("check {}", check["name"].as_str().unwrap_or("?")),
                    format!(
                        "[{mark} · {required}] {}",
                        check["detail"].as_str().unwrap_or("")
                    ),
                );
            }
        }
    }
    if let Some(reasons) = report["reasons"].as_array() {
        if !reasons.is_empty() {
            out.divider();
            for reason in reasons {
                out.row("reason", reason.as_str().unwrap_or("").to_string());
            }
        }
    }
    out.divider();
    out.note("local cryptographic gate only · no custody and no payment rail · verify the proof and pin the ledger key out of band");
    println!("{}", out.render());
    Ok(())
}

/// `qat escrow status`
pub fn run_escrow_status(args: &EscrowStatusArgs) -> Result<()> {
    let home = escrow_home(&args.home);
    let escrow = load_escrow(&args.escrow, &home)?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&escrow_view(&escrow, &args.escrow))?
        );
        return Ok(());
    }

    let mut out = Receipt::new("QAT · ESCROW STATUS");
    out.subtitle("local escrow state · payload bytes are never printed");
    out.divider();
    out.row("escrow id", escrow.escrow_id.clone());
    out.row("kind", escrow.kind.as_str());
    out.row("state", escrow.state.as_str().to_ascii_uppercase());
    out.row("escrow file", args.escrow.display().to_string());
    out.row("created", escrow.created_at.clone());
    out.row(
        "payload",
        match &escrow.payload.sha256 {
            Some(sha) => format!("{} byte(s) · sha256 {sha}", escrow.payload.size_bytes),
            None => "none (commitment-only mode)".to_string(),
        },
    );
    out.row("policy sha256", escrow.policy_sha256.clone());
    out.row("policy", compact_policy(&escrow.policy));
    if let Some(release) = &escrow.release {
        out.divider();
        out.row(
            "release hash",
            release.release_hash.clone().unwrap_or_default(),
        );
        out.row("released at", release.released_at.clone());
        out.row("proof head", release.proof_head.clone());
        out.row("proof bundle", release.proof_bundle_hash.clone());
        out.row("proof records", release.proof_records.to_string());
    }
    if let Some(revoked_at) = &escrow.revoked_at {
        out.divider();
        out.row("revoked at", revoked_at.clone());
        if let Some(reason) = &escrow.revoke_reason {
            out.row("revoke reason", reason.clone());
        }
    }
    if let Some(last) = &escrow.last_check {
        out.divider();
        out.row(
            "last check",
            format!(
                "{} · {}",
                if last.ok { "PASS" } else { "FAIL" },
                last.checked_at
            ),
        );
        if let Some(head) = &last.proof_head {
            out.row("last proof head", head.clone());
        }
        for reason in &last.reasons {
            out.row("reason", reason.clone());
        }
    }
    out.divider();
    out.note("state is Ed25519-signed; the latest file digest is recorded in the QAT ledger, and a rolled-back copy is refused");
    println!("{}", out.render());
    Ok(())
}

/// `qat escrow revoke`
pub fn run_escrow_revoke(args: &EscrowRevokeArgs) -> Result<()> {
    let home = escrow_home(&args.home);
    let mut escrow = load_escrow(&args.escrow, &home)?;
    let now = Utc::now();
    match escrow.state {
        EscrowState::Released => {
            bail!(
                "escrow {} is already released and cannot be revoked; the release receipt stays valid",
                escrow.escrow_id
            );
        }
        EscrowState::Revoked => {
            // Idempotent: already revoked.
        }
        EscrowState::Locked => {
            escrow.state = EscrowState::Revoked;
            escrow.revoked_at = Some(rfc3339(now));
            escrow.revoke_reason = args.reason.clone();
            save_escrow(&args.escrow, &mut escrow, &home)?;
        }
    }

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&escrow_view(&escrow, &args.escrow))?
        );
    } else {
        let mut out = Receipt::new("QAT · ESCROW REVOKED");
        out.subtitle("terminal state · this escrow can no longer release");
        out.divider();
        out.row("escrow id", escrow.escrow_id.clone());
        out.row("state", escrow.state.as_str());
        out.row("escrow file", args.escrow.display().to_string());
        if let Some(at) = &escrow.revoked_at {
            out.row("revoked at", at.clone());
        }
        if let Some(reason) = &escrow.revoke_reason {
            out.row("revoke reason", reason.clone());
        }
        out.divider();
        out.note(
            "revocation records intent only; it does not erase payload bytes from the escrow file",
        );
        println!("{}", out.render());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_expiry_is_inclusive_through_end_of_utc_day() {
        let end = parse_expiry("2026-12-31").expect("date parses");
        assert_eq!(end.to_rfc3339(), "2026-12-31T23:59:59.999999+00:00");
        assert!(parse_expiry("not-a-date").is_err());
        assert!(parse_expiry("2026-12-31T12:00:00Z").is_ok());
    }

    #[test]
    fn policy_without_an_evidence_gate_is_rejected() {
        let mut policy = Policy::default();
        assert!(policy.validate().is_err());
        policy.expires_on = Some("2099-01-01".to_string());
        assert!(policy.validate().is_err());
        policy.min_observed_receipts = 1;
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn payload_commitment_is_sha256_and_roundtrips_without_printing() {
        let bytes = b"dummy escrow payload - not a secret";
        let record = PayloadRecord::embedded(bytes);
        assert_eq!(record.sha256.as_deref(), Some(sha256_hex(bytes).as_str()));
        assert_eq!(record.size_bytes, bytes.len() as u64);
        record.validate().expect("payload validates");
        let view = record.sanitized();
        assert_eq!(view["embedded"], true);
        assert!(view.get("content_base64").is_none());
        let mut tampered = record.clone();
        tampered.sha256 = Some("0".repeat(64));
        assert!(tampered.validate().is_err());
    }

    #[test]
    fn release_hash_is_deterministic_and_detects_edits() {
        let receipt = ReleaseReceipt {
            escrow_id: "esc-test".to_string(),
            kind: EscrowKind::Token,
            released_at: "2026-01-01T00:00:00.000Z".to_string(),
            released_at_us: 0,
            payload_sha256: Some("a".repeat(64)),
            policy_sha256: "b".repeat(64),
            proof_head: "c".repeat(64),
            proof_bundle_hash: "d".repeat(64),
            proof_records: 1,
            proof_ledger_public_key: "e".repeat(64),
            proof_issued_at_us: 1,
            release_hash: None,
        };
        let hash = receipt.compute_hash().expect("hash");
        let mut sealed = receipt.clone();
        sealed.release_hash = Some(hash.clone());
        assert_eq!(hash.len(), 64);
        assert!(sealed.verify_hash().is_ok());
        let mut edited = sealed.clone();
        edited.proof_records = 2;
        assert!(edited.verify_hash().is_err());
    }

    #[test]
    fn escrow_state_is_ed25519_signed_and_any_field_tamper_fails_closed() {
        let home = tempfile::tempdir().expect("temp home");
        let path = home.path().join("escrow.json");
        let policy = Policy {
            require_zero_denied_calls: true,
            ..Policy::default()
        };
        let policy_sha = policy_sha256(&policy).expect("policy hash");
        let mut escrow = EscrowFile {
            format: ESCROW_FORMAT.to_string(),
            escrow_id: "esc-unit-signed".to_string(),
            kind: EscrowKind::Token,
            created_at: rfc3339(Utc::now()),
            created_at_us: 1,
            policy,
            policy_sha256: policy_sha,
            expected_proof_head: Some("a".repeat(64)),
            payload: PayloadRecord::commitment_only(),
            state: EscrowState::Locked,
            release: None,
            last_check: None,
            revoked_at: None,
            revoke_reason: Some("original".to_string()),
            signer_public_key: None,
            signature: None,
        };
        save_escrow(&path, &mut escrow, home.path()).expect("signed save");
        assert!(!escrow.signature.as_deref().unwrap_or("").is_empty());
        assert_eq!(escrow.signature.as_deref().unwrap().len(), 128);
        assert_eq!(escrow.signer_public_key.as_deref().unwrap().len(), 64);
        let loaded = load_escrow(&path, home.path()).expect("signed escrow verifies");
        assert_eq!(loaded.signature, escrow.signature);
        assert_eq!(loaded.state, EscrowState::Locked);

        // A different QAT home has a different operator key: fail closed.
        let other_home = tempfile::tempdir().expect("other home");
        let error = load_escrow(&path, other_home.path()).expect_err("wrong operator key");
        assert!(
            format!("{error:#}").contains("operator key"),
            "unexpected error: {error:#}"
        );

        let original: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let mutations: Vec<(&str, Value)> = vec![
            ("/state", json!("released")),
            ("/kind", json!("settlement")),
            ("/escrow_id", json!("esc-other")),
            ("/created_at", json!("1999-01-01T00:00:00.000Z")),
            ("/created_at_us", json!(2)),
            ("/policy/require_zero_denied_calls", json!(false)),
            ("/policy_sha256", json!("0".repeat(64))),
            ("/expected_proof_head", json!("c".repeat(64))),
            ("/payload/sha256", json!("b".repeat(64))),
            ("/payload/encoding", json!("base64")),
            (
                "/last_check",
                json!({"checked_at":"x","checked_at_us":1,"ok":true}),
            ),
            ("/revoke_reason", json!("tampered")),
            ("/signature", json!("00")),
            ("/signer_public_key", json!("11".repeat(32))),
        ];
        for (pointer, value) in mutations {
            let mut tampered = original.clone();
            *tampered
                .pointer_mut(pointer)
                .unwrap_or_else(|| panic!("pointer {pointer} must exist")) = value;
            std::fs::write(&path, serde_json::to_string(&tampered).unwrap()).unwrap();
            let error = load_escrow(&path, home.path())
                .expect_err(&format!("tampering {pointer} must fail verification"));
            let text = format!("{error:#}");
            assert!(
                text.contains("signature")
                    || text.contains("signer")
                    || text.contains("unsigned")
                    || text.contains("parsing escrow"),
                "tampering {pointer} produced an unexpected error: {text}"
            );
        }

        // Removing the signature (leaving a clean JSON object) fails closed.
        let mut unsigned = original.clone();
        unsigned.as_object_mut().unwrap().remove("signature");
        std::fs::write(&path, serde_json::to_string(&unsigned).unwrap()).unwrap();
        let error = load_escrow(&path, home.path()).expect_err("unsigned escrow must fail");
        assert!(
            format!("{error:#}").contains("signature"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn escrow_state_is_recorded_as_a_skill_artifact_not_an_operator_decision() {
        let home = tempfile::tempdir().expect("temp home");
        let path = home.path().join("escrow.json");
        let policy = Policy {
            min_observed_receipts: 1,
            ..Policy::default()
        };
        let policy_sha = policy_sha256(&policy).expect("policy hash");
        let mut escrow = EscrowFile {
            format: ESCROW_FORMAT.to_string(),
            escrow_id: "esc-unit-kind".to_string(),
            kind: EscrowKind::Token,
            created_at: rfc3339(Utc::now()),
            created_at_us: 1,
            policy,
            policy_sha256: policy_sha,
            expected_proof_head: Some("a".repeat(64)),
            payload: PayloadRecord::commitment_only(),
            state: EscrowState::Locked,
            release: None,
            last_check: None,
            revoked_at: None,
            revoke_reason: None,
            signer_public_key: None,
            signature: None,
        };
        save_escrow(&path, &mut escrow, home.path()).expect("signed save");
        let runtime = QatRuntime::open(home.path()).expect("runtime");
        let snapshot = runtime.ledger.checkout("").expect("checkout");
        let records: Vec<_> = snapshot
            .nodes
            .values()
            .filter(|node| node_attr_str(node, "record_type") == Some("escrow_state"))
            .collect();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].kind, NodeKind::SkillArtifact);
        assert_ne!(records[0].kind, NodeKind::OperatorDecision);
    }

    #[test]
    fn failed_ledger_append_restores_the_previous_escrow_file() {
        let home = tempfile::tempdir().expect("temp home");
        let path = home.path().join("escrow.json");
        let policy = Policy {
            min_observed_receipts: 1,
            ..Policy::default()
        };
        let policy_sha = policy_sha256(&policy).expect("policy hash");
        let mut escrow = EscrowFile {
            format: ESCROW_FORMAT.to_string(),
            escrow_id: "esc-unit-restore".to_string(),
            kind: EscrowKind::Token,
            created_at: rfc3339(Utc::now()),
            created_at_us: 1,
            policy,
            policy_sha256: policy_sha,
            expected_proof_head: Some("a".repeat(64)),
            payload: PayloadRecord::commitment_only(),
            state: EscrowState::Locked,
            release: None,
            last_check: None,
            revoked_at: None,
            revoke_reason: None,
            signer_public_key: None,
            signature: None,
        };
        save_escrow(&path, &mut escrow, home.path()).expect("first save");
        let previous = std::fs::read(&path).expect("read locked bytes");

        let db = home.path().join("ledger.db");
        let mut targets = vec![db.clone()];
        for suffix in ["-wal", "-shm"] {
            let sidecar = home.path().join(format!("ledger.db{suffix}"));
            if sidecar.exists() {
                targets.push(sidecar);
            }
        }
        for target in &targets {
            let mut permissions = std::fs::metadata(target)
                .expect("ledger metadata")
                .permissions();
            permissions.set_readonly(true);
            std::fs::set_permissions(target, permissions).expect("make ledger read-only");
        }

        escrow.state = EscrowState::Revoked;
        escrow.revoked_at = Some(rfc3339(Utc::now()));
        escrow.revoke_reason = Some("ledger should refuse this write".to_string());
        let error = save_escrow(&path, &mut escrow, home.path())
            .expect_err("read-only ledger must fail the state record");
        for target in &targets {
            let mut permissions = std::fs::metadata(target)
                .expect("ledger metadata")
                .permissions();
            permissions.set_readonly(false);
            std::fs::set_permissions(target, permissions).expect("restore ledger permissions");
        }
        assert!(
            format!("{error:#}").contains("ledger record failed"),
            "unexpected error: {error:#}"
        );
        assert_eq!(std::fs::read(&path).expect("restored bytes"), previous);
        let loaded = load_escrow(&path, home.path()).expect("previous signed copy still loads");
        assert_eq!(loaded.state, EscrowState::Locked);
    }
}
