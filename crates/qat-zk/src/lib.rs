//! `qat-zk` — commitment-based selective-disclosure compliance receipts.
//!
//! # What this crate is (and is not)
//!
//! This crate issues and verifies **selective-disclosure compliance receipts**
//! for a `qat-sijill/1` proof bundle. A receipt carries:
//!
//! * the hash of a compliance policy,
//! * salted BLAKE3 commitments to every record,
//! * aggregate counts claimed by the issuer, and
//! * zero or more disclosed record openings.
//!
//! It is **NOT a zero-knowledge proof system**. There is no circuit, no
//! proving key and no soundness argument for hidden records: a verifier who
//! is not given the original proof or openings must trust the issuer for the
//! aggregate counts of undisclosed records. Every receipt is required to set
//! `zero_knowledge: false`, and `verify` rejects a receipt that claims
//! otherwise. See `docs/ZK_STATUS.md` for the full, honest status.
//!
//! What the verifier *does* recompute:
//!
//! * the policy hash,
//! * the commitment root,
//! * every revealed opening (salted BLAKE3 over a canonical record descriptor),
//! * all aggregate counts when every record is disclosed or the source proof
//!   is supplied, and
//! * an optional Ed25519 issuer attestation.
//!
//! Wire formats: `qat-compliance-policy/1`, `qat-zk-receipt/1` and
//! `qat-zk-verify-report/1`.

pub mod commit;

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

/// Format tag of a compliance policy document.
pub const POLICY_FORMAT: &str = "qat-compliance-policy/1";
/// Format tag of a receipt.
pub const RECEIPT_FORMAT: &str = "qat-zk-receipt/1";
/// Format tag of a verification report.
pub const REPORT_FORMAT: &str = "qat-zk-verify-report/1";
/// Receipt kind. Deliberately not called a proof of knowledge.
pub const RECEIPT_KIND: &str = "selective-disclosure-commitment";
/// Commitment scheme identifier.
pub const COMMITMENT_SCHEME: &str = commit::SCHEME;
/// How the per-record salts are derived from the per-receipt seed.
pub const SALT_DERIVATION: &str =
    "salt_i = BLAKE3('qat-zk/v1/salt' || 0x00 || seed[32] || 0x00 || le64(i)); seed is random per run unless --salt-seed is supplied";
/// Verifier name reported in reports.
pub const VERIFIER: &str = "qat-zk/0.1.0";

/// Human-readable disclaimer embedded in every receipt and report.
pub const NOTICE: &str = "This is a commitment-based selective-disclosure compliance receipt, NOT a zero-knowledge proof. Aggregate counts for undisclosed records are issuer claims; the verifier recomputes only revealed record openings and any supplied source proof.";

/// Fixed verifier recipe embedded in every receipt. `verify` rejects a receipt
/// whose recipe does not match this list, so the recipe cannot be tampered
/// with to describe checks that are not actually performed.
pub const VERIFIER_RECIPE: &[&str] = &[
    "1. Recompute policy_hash = BLAKE3('qat-zk/v1/policy' || 0x00 || canonical_json(normalized policy)) and compare it with policy_hash.",
    "2. Require format=qat-zk-receipt/1, kind=selective-disclosure-commitment and zero_knowledge=false.",
    "3. Check that the aggregate claims are arithmetically consistent and satisfy the policy thresholds. These claims are TRUSTED, not proven, for undisclosed records.",
    "4. Recompute records_root = BLAKE3('qat-zk/v1/root' || 0x00 || commitment[0] || 0x00 || ... || commitment[n-1]) over the raw 32-byte commitments in index order.",
    "5. For each disclosure, decode salt (32 bytes) and build descriptor={index,record_type,record}; recompute BLAKE3('qat-hide-commit/1/record' || 0x00 || salt || 0x00 || canonical_json(descriptor)) and compare with commitments[index]. The salt of an undisclosed record is not in the receipt.",
    "6. Recompute disclosed record counts and require they do not exceed the claimed aggregates. If every record is disclosed, recompute all claims and the policy verdict from the opened records.",
    "7. If the original qat-sijill/1 proof is supplied, compare bundle_hash, ledger_public_key and record count, recompute all claims from its records and require the disclosed records to equal the source records. Sijill's own signatures must be verified separately (qat-verify-wasm or `qat proof verify`).",
    "8. Require an issuer attestation and a pinned issuer public key. Recompute the digest BLAKE3('qat-zk/v1/attestation' || 0x00 || canonical_json(receipt without attestation)) and verify the Ed25519 signature. Require the attestation public key to equal the pinned issuer. An unsigned or unpinned receipt is invalid.",
    "9. Report honestly: this is NOT zero-knowledge; compliance of undisclosed records is an issuer attestation unless all records are opened or the source proof is supplied.",
];

const D_POLICY: &[u8] = b"qat-zk/v1/policy";
const D_ROOT: &[u8] = b"qat-zk/v1/root";
const D_SALT: &[u8] = b"qat-zk/v1/salt";
const D_ATTEST: &[u8] = b"qat-zk/v1/attestation";

/// Errors returned by the library.
#[derive(Debug, Error)]
pub enum ZkError {
    /// JSON (de)serialization error.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    /// I/O error.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// Invalid hex input.
    #[error("hex: {0}")]
    Hex(#[from] hex::FromHexError),
    /// Invalid or unsupported input.
    #[error("{0}")]
    Invalid(String),
}

fn default_true() -> bool {
    true
}

/// A compliance policy. The policy applies to the `evidence` and `kind` fields
/// of every record in a `qat-sijill/1` proof.
///
/// * `kind` of a node record is `node.kind`; the kind of an edge record is the
///   literal `"edge"`.
/// * A record is in scope when `allowed_kinds` is empty or contains its kind.
/// * `compliant` = `total_records >= min_records`
///   AND (if `require_all_observed`: `observed_records == total_records`)
///   AND `out_of_scope_records <= max_out_of_scope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Must be [`POLICY_FORMAT`].
    pub format: String,
    /// Stable policy name; bound into the policy hash.
    pub id: String,
    /// Minimum number of records in the trace.
    #[serde(default)]
    pub min_records: u64,
    /// Whether every record must have `evidence == "observed"`.
    #[serde(default = "default_true")]
    pub require_all_observed: bool,
    /// Allowed record kinds (empty = any kind is in scope).
    #[serde(default)]
    pub allowed_kinds: Vec<String>,
    /// Maximum number of out-of-scope records tolerated.
    #[serde(default)]
    pub max_out_of_scope: u64,
}

impl Policy {
    /// Sort and deduplicate `allowed_kinds` so semantically identical policies
    /// hash identically regardless of input order.
    pub fn normalize(&mut self) {
        self.allowed_kinds.sort();
        self.allowed_kinds.dedup();
    }

    /// Validate the policy structure.
    pub fn validate(&self) -> Result<(), ZkError> {
        if self.format != POLICY_FORMAT {
            return Err(ZkError::Invalid(format!(
                "policy format must be `{POLICY_FORMAT}`, found `{}`",
                self.format
            )));
        }
        if self.id.trim().is_empty() || self.id.len() > 128 {
            return Err(ZkError::Invalid(
                "policy id must be a non-empty string of at most 128 bytes".into(),
            ));
        }
        if self.allowed_kinds.iter().any(|kind| kind.trim().is_empty()) {
            return Err(ZkError::Invalid(
                "policy allowed_kinds must not contain empty strings".into(),
            ));
        }
        Ok(())
    }

    /// `BLAKE3('qat-zk/v1/policy' || 0x00 || canonical_json(normalized policy))`.
    pub fn hash(&self) -> String {
        let mut normalized = self.clone();
        normalized.normalize();
        let value = serde_json::to_value(&normalized).expect("policy serializes to JSON");
        hex::encode(hash_parts(D_POLICY, &[canonical_json(&value).as_bytes()]))
    }

    /// Whether a record of the given kind is in scope for this policy.
    pub fn is_in_scope(&self, kind: &str) -> bool {
        self.allowed_kinds.is_empty() || self.allowed_kinds.iter().any(|allowed| allowed == kind)
    }
}

/// Parse and validate a policy from JSON text.
pub fn parse_policy(text: &str) -> Result<Policy, ZkError> {
    let mut policy: Policy = serde_json::from_str(text)?;
    policy.normalize();
    policy.validate()?;
    Ok(policy)
}

/// Aggregate counts and the compliance verdict claimed by the issuer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    /// Total records covered by the receipt.
    pub total_records: u64,
    /// Records with `evidence == "observed"`.
    pub observed_records: u64,
    /// Records with `evidence == "inferred"`.
    pub inferred_records: u64,
    /// Records whose kind is in scope for the policy.
    pub in_scope_records: u64,
    /// Records whose kind is out of scope for the policy.
    pub out_of_scope_records: u64,
    /// `total_records >= policy.min_records`.
    pub meets_min_records: bool,
    /// `observed_records == total_records`.
    pub all_observed: bool,
    /// `out_of_scope_records <= policy.max_out_of_scope`.
    pub within_scope_limit: bool,
    /// Policy compliance under the claimed aggregates.
    pub compliant: bool,
}

/// The `qat-sijill/1` proof this receipt refers to. `bundle_hash` and
/// `ledger_public_key` are references, not re-verified here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRef {
    /// Must be `qat-sijill/1`.
    pub format: String,
    /// `bundle_hash` declared by the source proof (64 hex chars).
    pub bundle_hash: String,
    /// `ledger_public_key` declared by the source proof (64 hex chars).
    pub ledger_public_key: String,
    /// Number of records in the source snapshot.
    pub record_count: u64,
}

/// One revealed record opening. The salt and record are public once disclosed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Disclosure {
    /// Zero-based record index in the Sijill snapshot.
    pub index: u64,
    /// `node` or `edge`.
    pub record_type: String,
    /// 32-byte salt, hex encoded.
    pub salt: String,
    /// The `node` / `edge` payload object exactly as it appears in the proof.
    pub record: Value,
}

/// Optional Ed25519 attestation by the issuer over the whole receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attestation {
    /// Must be `ed25519`.
    pub alg: String,
    /// 32-byte Ed25519 public key, hex encoded.
    pub public_key: String,
    /// 64-byte Ed25519 signature over the raw 32-byte attestation digest.
    pub signature: String,
}

/// A selective-disclosure compliance receipt (`qat-zk-receipt/1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    /// Must be [`RECEIPT_FORMAT`].
    pub format: String,
    /// Must be [`RECEIPT_KIND`].
    pub kind: String,
    /// Always `false`: this is not a zero-knowledge proof.
    pub zero_knowledge: bool,
    /// Fixed disclaimer ([`NOTICE`]).
    pub notice: String,
    /// Issuer-reported creation time (Unix microseconds). Self-reported.
    pub created_at_us: u64,
    /// BLAKE3 hash of the normalized policy.
    pub policy_hash: String,
    /// Policy `id` (also covered by `policy_hash`).
    pub policy_id: String,
    /// Reference to the source Sijill proof.
    pub source: SourceRef,
    /// Issuer-claimed aggregates (trusted unless every record is disclosed or
    /// the source proof is supplied to `verify`).
    pub claims: Claims,
    /// Must be [`COMMITMENT_SCHEME`].
    pub commitment_scheme: String,
    /// Must be [`SALT_DERIVATION`].
    pub salt_derivation: String,
    /// BLAKE3 root over the ordered record commitments.
    pub records_root: String,
    /// One 64-hex commitment per record, in index order.
    pub commitments: Vec<String>,
    /// Revealed record openings (possibly none, possibly all).
    pub disclosures: Vec<Disclosure>,
    /// Optional issuer signature over the canonical receipt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation: Option<Attestation>,
    /// The fixed verifier recipe ([`VERIFIER_RECIPE`]).
    pub verifier_recipe: Vec<String>,
}

/// A record extracted from a Sijill snapshot, or from a disclosure.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordView {
    /// Zero-based index in the snapshot.
    pub index: u64,
    /// `node` or `edge`.
    pub record_type: String,
    /// Node kind, or `"edge"` for edge records.
    pub kind: String,
    /// `observed` or `inferred`.
    pub evidence: String,
    /// The raw node / edge payload object.
    pub payload: Value,
}

/// Report from [`verify_receipt`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    /// [`REPORT_FORMAT`].
    pub schema: String,
    /// [`VERIFIER`].
    pub verifier: String,
    /// One of `invalid`, `verified-against-source`, `verified-full-disclosure`,
    /// `verified-openings-claims-trusted`, `verified-claims-trusted`.
    pub verdict: String,
    /// True only for a verified verdict.
    pub ok: bool,
    /// Always `false`: no zero-knowledge property is claimed or provided.
    pub zero_knowledge: bool,
    /// Fixed disclaimer.
    pub disclaimer: String,
    /// Policy hash recomputed from the supplied policy, when available.
    pub policy_hash: Option<String>,
    /// Checks performed, in order.
    pub checks: Vec<Check>,
    /// Statements actually recomputed by the verifier.
    pub cryptographically_verified: Vec<String>,
    /// Statements the verifier accepts only because the issuer asserts them.
    pub trusted_issuer_claims: Vec<String>,
    /// Statements this receipt/verifier does not establish.
    pub not_verified: Vec<String>,
    /// Number of revealed openings whose commitment was recomputed.
    pub disclosures_verified: usize,
    /// Total record count covered by the receipt.
    pub total_records: Option<u64>,
    /// Attestation information, when the receipt is signed or a key is pinned.
    pub issuer: Option<IssuerInfo>,
    /// Error detail for an invalid verdict.
    pub error: Option<String>,
}

/// One named verification check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Check {
    /// Stable check identifier.
    pub id: String,
    /// Whether the check passed.
    pub ok: bool,
    /// Human-readable detail.
    pub detail: String,
}

/// Summary of the issuer attestation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuerInfo {
    /// Hex Ed25519 public key of the signer.
    pub public_key: String,
    /// Whether an attestation was present.
    pub signed: bool,
    /// Whether its signature verified.
    pub signature_valid: bool,
    /// Whether the key matched the pinned issuer key.
    pub pinned: bool,
}

/// Options for [`prove_from_proof`].
#[derive(Debug, Clone)]
pub struct ProveOptions {
    /// Which records to reveal.
    pub reveal: Reveal,
    /// Optional 32-byte seed for deterministic salts (needed to re-open more
    /// records in a later receipt with the same commitment root).
    pub salt_seed: Option<[u8; 32]>,
    /// Optional 32-byte Ed25519 seed used to attest the receipt.
    pub signing_seed: Option<[u8; 32]>,
    /// Creation timestamp (Unix microseconds).
    pub created_at_us: u64,
}

/// Record selection for disclosure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reveal {
    /// Reveal no records: aggregate claims only.
    None,
    /// Reveal every record: the receipt is fully transparent, definitely not ZK.
    All,
    /// Reveal the listed zero-based record indices.
    Indices(Vec<u64>),
}

impl Reveal {
    /// Parse `none`, `all`, or a comma-separated list of indices.
    pub fn parse(input: &str) -> Result<Self, ZkError> {
        let trimmed = input.trim();
        if trimmed.eq_ignore_ascii_case("none") {
            return Ok(Reveal::None);
        }
        if trimmed.eq_ignore_ascii_case("all") {
            return Ok(Reveal::All);
        }
        if trimmed.is_empty() {
            return Err(ZkError::Invalid(
                "--reveal must be `none`, `all`, or comma-separated record indices".into(),
            ));
        }
        let mut indices = Vec::new();
        for part in trimmed.split(',') {
            let parsed = part.trim().parse::<u64>().map_err(|_| {
                ZkError::Invalid(format!(
                    "invalid --reveal value `{input}`: expected none, all, or comma-separated record indices"
                ))
            })?;
            indices.push(parsed);
        }
        Ok(Reveal::Indices(indices))
    }
}

// ---------------------------------------------------------------------------
// Canonical JSON and hashing
// ---------------------------------------------------------------------------

/// Canonical JSON: compact, object keys sorted by Unicode code point at every
/// level, arrays in given order. Independent of serde_json's `preserve_order`
/// feature so the hash is stable everywhere.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(&number.to_string()),
        Value::String(text) => {
            out.push_str(&serde_json::to_string(text).expect("string serializes"))
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).expect("key serializes"));
                out.push(':');
                write_canonical(&map[*key], out);
            }
            out.push('}');
        }
    }
}

fn hash_parts(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    for part in parts {
        hasher.update(&[0u8]);
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

fn is_hex_len(text: &str, bytes: usize) -> bool {
    text.len() == bytes * 2 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Decode a 32-byte seed from 64 hex chars.
pub fn parse_seed_hex(text: &str) -> Result<[u8; 32], ZkError> {
    let trimmed = text.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ZkError::Invalid(
            "expected a 32-byte Ed25519/salt seed as 64 hex characters".into(),
        ));
    }
    let bytes = hex::decode(trimmed)?;
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

fn descriptor(index: u64, record_type: &str, payload: &Value) -> Value {
    json!({
        "index": index,
        "record_type": record_type,
        "record": payload,
    })
}

/// `salt_i = BLAKE3('qat-zk/v1/salt' || 0x00 || seed || 0x00 || le64(i))`.
pub fn derive_salt(seed: &[u8; 32], index: u64) -> [u8; 32] {
    hash_parts(D_SALT, &[seed, &index.to_le_bytes()])
}

/// Hiding commitment over a record descriptor `{index, record_type, record}`.
///
/// Uses [`commit::SCHEME`]. The salt must stay secret until this record is
/// opened; publishing it lets a holder of candidate records confirm a guess.
pub fn record_commitment(salt: &[u8; 32], record: &Value) -> String {
    let index = record.get("index").and_then(Value::as_u64).unwrap_or(0);
    let record_type = record
        .get("record_type")
        .and_then(Value::as_str)
        .unwrap_or("");
    let payload = record.get("record").cloned().unwrap_or(Value::Null);
    commit::commit_record(salt, index, record_type, &payload)
}

/// BLAKE3 root over ordered 32-byte commitments.
pub fn records_root(commitments: &[String]) -> Result<String, ZkError> {
    let mut parts: Vec<Vec<u8>> = Vec::with_capacity(commitments.len());
    for commitment in commitments {
        if !is_hex_len(commitment, 32) {
            return Err(ZkError::Invalid(format!(
                "commitment `{commitment}` is not 64 hex characters"
            )));
        }
        parts.push(hex::decode(commitment)?);
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    Ok(hex::encode(hash_parts(D_ROOT, &refs)))
}

// ---------------------------------------------------------------------------
// Record extraction and claims
// ---------------------------------------------------------------------------

fn view_from_payload(
    index: u64,
    record_type: &str,
    payload: &Value,
) -> Result<RecordView, ZkError> {
    let object = payload
        .as_object()
        .ok_or_else(|| ZkError::Invalid(format!("record {index}: payload is not a JSON object")))?;
    let evidence = object
        .get("evidence")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            ZkError::Invalid(format!(
                "record {index}: payload has no string `evidence` field"
            ))
        })?;
    if evidence != "observed" && evidence != "inferred" {
        return Err(ZkError::Invalid(format!(
            "record {index}: unsupported evidence class `{evidence}` (expected `observed` or `inferred`)"
        )));
    }
    let kind = match record_type {
        "node" => object
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ZkError::Invalid(format!(
                    "record {index}: node payload has no string `kind` field"
                ))
            })?
            .to_string(),
        "edge" => "edge".to_string(),
        other => {
            return Err(ZkError::Invalid(format!(
                "record {index}: unsupported record_type `{other}` (expected `node` or `edge`)"
            )))
        }
    };
    Ok(RecordView {
        index,
        record_type: record_type.to_string(),
        kind,
        evidence: evidence.to_string(),
        payload: payload.clone(),
    })
}

/// Extract all records from a `qat-sijill/1` proof.
pub fn record_views_from_proof(proof: &Value) -> Result<Vec<RecordView>, ZkError> {
    if proof.get("format").and_then(Value::as_str) != Some("qat-sijill/1") {
        return Err(ZkError::Invalid(
            "source proof is not `qat-sijill/1` (expected a Sijill proof bundle)".into(),
        ));
    }
    let records = proof
        .get("snapshot")
        .and_then(|snapshot| snapshot.get("records"))
        .and_then(Value::as_array)
        .ok_or_else(|| ZkError::Invalid("source proof has no `snapshot.records` array".into()))?;
    let mut views = Vec::with_capacity(records.len());
    for (index, record) in records.iter().enumerate() {
        let record_type = record
            .get("record_type")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ZkError::Invalid(format!("record {index}: missing string `record_type`"))
            })?;
        let payload = record.get(record_type).ok_or_else(|| {
            ZkError::Invalid(format!(
                "record {index}: missing `{record_type}` payload object"
            ))
        })?;
        views.push(view_from_payload(index as u64, record_type, payload)?);
    }
    Ok(views)
}

/// Compute the aggregate claims (including the compliance verdict) for a set
/// of records under a policy. Pure function of the records; no cryptography.
pub fn compute_claims(policy: &Policy, views: &[RecordView]) -> Claims {
    let total_records = views.len() as u64;
    let observed_records = views
        .iter()
        .filter(|view| view.evidence == "observed")
        .count() as u64;
    let inferred_records = total_records - observed_records;
    let in_scope_records = views
        .iter()
        .filter(|view| policy.is_in_scope(&view.kind))
        .count() as u64;
    let out_of_scope_records = total_records - in_scope_records;
    let meets_min_records = total_records >= policy.min_records;
    let all_observed = observed_records == total_records;
    let within_scope_limit = out_of_scope_records <= policy.max_out_of_scope;
    let compliant =
        meets_min_records && (!policy.require_all_observed || all_observed) && within_scope_limit;
    Claims {
        total_records,
        observed_records,
        inferred_records,
        in_scope_records,
        out_of_scope_records,
        meets_min_records,
        all_observed,
        within_scope_limit,
        compliant,
    }
}

// ---------------------------------------------------------------------------
// Attestation
// ---------------------------------------------------------------------------

/// Digest signed by the issuer: `BLAKE3('qat-zk/v1/attestation' || 0x00 ||
/// canonical_json(receipt without attestation))`.
pub fn attestation_digest(receipt: &Receipt) -> [u8; 32] {
    let mut unsigned = receipt.clone();
    unsigned.attestation = None;
    let value = serde_json::to_value(&unsigned).expect("receipt serializes to JSON");
    hash_parts(D_ATTEST, &[canonical_json(&value).as_bytes()])
}

fn sign_receipt(receipt: &mut Receipt, seed: &[u8; 32]) {
    let signing_key = SigningKey::from_bytes(seed);
    let digest = attestation_digest(receipt);
    let signature = signing_key.sign(&digest);
    receipt.attestation = Some(Attestation {
        alg: "ed25519".to_string(),
        public_key: hex::encode(signing_key.verifying_key().to_bytes()),
        signature: hex::encode(signature.to_bytes()),
    });
}

fn verify_attestation(
    receipt: &Receipt,
    pinned_issuer: Option<&str>,
) -> Result<Option<IssuerInfo>, String> {
    match &receipt.attestation {
        None => Err(
            "the receipt carries no issuer attestation; an unsigned receipt is not a pass"
                .to_string(),
        ),
        Some(attestation) => {
            if attestation.alg != "ed25519" {
                return Err(format!(
                    "unsupported attestation algorithm `{}` (expected `ed25519`)",
                    attestation.alg
                ));
            }
            if !is_hex_len(&attestation.public_key, 32) {
                return Err("attestation public_key is not 64 hex characters".into());
            }
            if !is_hex_len(&attestation.signature, 64) {
                return Err("attestation signature is not 128 hex characters".into());
            }
            let public_bytes = hex::decode(&attestation.public_key).map_err(|e| e.to_string())?;
            let mut public_array = [0u8; 32];
            public_array.copy_from_slice(&public_bytes);
            let verifying_key = VerifyingKey::from_bytes(&public_array)
                .map_err(|e| format!("invalid Ed25519 public key: {e}"))?;
            let signature_bytes = hex::decode(&attestation.signature).map_err(|e| e.to_string())?;
            let signature = Signature::from_slice(&signature_bytes)
                .map_err(|e| format!("invalid Ed25519 signature: {e}"))?;
            let digest = attestation_digest(receipt);
            verifying_key
                .verify_strict(&digest, &signature)
                .map_err(|e| format!("Ed25519 attestation does not verify: {e}"))?;
            if let Some(pinned) = pinned_issuer {
                if !pinned.eq_ignore_ascii_case(&attestation.public_key) {
                    return Err(format!(
                        "attested issuer `{}` does not match the pinned issuer `{pinned}`",
                        attestation.public_key
                    ));
                }
            }
            Ok(Some(IssuerInfo {
                public_key: attestation.public_key.clone(),
                signed: true,
                signature_valid: true,
                pinned: pinned_issuer.is_some(),
            }))
        }
    }
}

// ---------------------------------------------------------------------------
// Proving (issuing a receipt)
// ---------------------------------------------------------------------------

/// Issue a selective-disclosure compliance receipt for a verified-looking
/// Sijill proof. Refuses to issue a receipt when the issuer's own records do
/// not satisfy the policy. This function does **not** verify the Sijill
/// signatures; callers should verify the source proof first.
pub fn prove_from_proof(
    proof: &Value,
    policy: &Policy,
    options: &ProveOptions,
) -> Result<Receipt, ZkError> {
    let mut policy = policy.clone();
    policy.normalize();
    policy.validate()?;

    let views = record_views_from_proof(proof)?;
    let claims = compute_claims(&policy, &views);
    if !claims.compliant {
        let mut reasons = Vec::new();
        if !claims.meets_min_records {
            reasons.push(format!(
                "only {} record(s), policy requires at least {}",
                claims.total_records, policy.min_records
            ));
        }
        if policy.require_all_observed && !claims.all_observed {
            reasons.push(format!(
                "{} of {} record(s) are not observed",
                claims.inferred_records, claims.total_records
            ));
        }
        if !claims.within_scope_limit {
            reasons.push(format!(
                "{} out-of-scope record(s), policy allows at most {}",
                claims.out_of_scope_records, policy.max_out_of_scope
            ));
        }
        return Err(ZkError::Invalid(format!(
            "refusing to issue a compliance receipt: policy `{}` is not satisfied by the supplied proof ({})",
            policy.id,
            reasons.join("; ")
        )));
    }

    let source = source_ref_from_proof(proof)?;
    let seed = options.salt_seed.unwrap_or_else(random_seed);

    let mut commitments = Vec::with_capacity(views.len());
    for view in &views {
        let salt = derive_salt(&seed, view.index);
        let desc = descriptor(view.index, &view.record_type, &view.payload);
        commitments.push(record_commitment(&salt, &desc));
    }
    let root = records_root(&commitments)?;

    let mut reveal_indices: Vec<u64> = match &options.reveal {
        Reveal::None => Vec::new(),
        Reveal::All => (0..claims.total_records).collect(),
        Reveal::Indices(indices) => {
            for &index in indices {
                if index >= claims.total_records {
                    return Err(ZkError::Invalid(format!(
                        "cannot reveal record {index}: the source proof has only {} record(s)",
                        claims.total_records
                    )));
                }
            }
            let mut unique = indices.clone();
            unique.sort_unstable();
            unique.dedup();
            unique
        }
    };
    reveal_indices.sort_unstable();

    let mut disclosures = Vec::with_capacity(reveal_indices.len());
    for index in reveal_indices {
        let view = &views[index as usize];
        let salt = derive_salt(&seed, index);
        disclosures.push(Disclosure {
            index,
            record_type: view.record_type.clone(),
            salt: hex::encode(salt),
            record: view.payload.clone(),
        });
    }

    let mut receipt = Receipt {
        format: RECEIPT_FORMAT.to_string(),
        kind: RECEIPT_KIND.to_string(),
        zero_knowledge: false,
        notice: NOTICE.to_string(),
        created_at_us: options.created_at_us,
        policy_hash: policy.hash(),
        policy_id: policy.id.clone(),
        source,
        claims,
        commitment_scheme: COMMITMENT_SCHEME.to_string(),
        salt_derivation: SALT_DERIVATION.to_string(),
        records_root: root,
        commitments,
        disclosures,
        attestation: None,
        verifier_recipe: VERIFIER_RECIPE
            .iter()
            .map(|line| line.to_string())
            .collect(),
    };
    if let Some(seed) = &options.signing_seed {
        sign_receipt(&mut receipt, seed);
    }
    Ok(receipt)
}

fn source_ref_from_proof(proof: &Value) -> Result<SourceRef, ZkError> {
    let bundle_hash = proof
        .get("bundle_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| ZkError::Invalid("source proof has no string `bundle_hash`".into()))?;
    if !is_hex_len(bundle_hash, 32) {
        return Err(ZkError::Invalid(
            "source proof `bundle_hash` is not 64 hex characters".into(),
        ));
    }
    let ledger_public_key = proof
        .get("ledger_public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| ZkError::Invalid("source proof has no string `ledger_public_key`".into()))?;
    if !is_hex_len(ledger_public_key, 32) {
        return Err(ZkError::Invalid(
            "source proof `ledger_public_key` is not 64 hex characters".into(),
        ));
    }
    let views = record_views_from_proof(proof)?;
    Ok(SourceRef {
        format: "qat-sijill/1".to_string(),
        bundle_hash: bundle_hash.to_string(),
        ledger_public_key: ledger_public_key.to_string(),
        record_count: views.len() as u64,
    })
}

fn random_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    seed
}

/// Current wall-clock time in Unix microseconds.
pub fn now_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_micros() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Ctx {
    checks: Vec<Check>,
    policy_hash: Option<String>,
    total_records: Option<u64>,
    disclosures_verified: usize,
    crypto: Vec<String>,
    trusted: Vec<String>,
    not_verified: Vec<String>,
    issuer: Option<IssuerInfo>,
}

impl Ctx {
    fn check(&mut self, id: &str, ok: bool, detail: impl Into<String>) -> bool {
        self.checks.push(Check {
            id: id.to_string(),
            ok,
            detail: detail.into(),
        });
        ok
    }

    fn invalid(mut self, error: impl Into<String>) -> VerifyReport {
        let error = error.into();
        self.checks.push(Check {
            id: "verdict".to_string(),
            ok: false,
            detail: error.clone(),
        });
        VerifyReport {
            schema: REPORT_FORMAT.to_string(),
            verifier: VERIFIER.to_string(),
            verdict: "invalid".to_string(),
            ok: false,
            zero_knowledge: false,
            disclaimer: NOTICE.to_string(),
            policy_hash: self.policy_hash,
            checks: self.checks,
            cryptographically_verified: self.crypto,
            trusted_issuer_claims: self.trusted,
            not_verified: self.not_verified,
            disclosures_verified: self.disclosures_verified,
            total_records: self.total_records,
            issuer: self.issuer,
            error: Some(error),
        }
    }

    fn finish(mut self, verdict: &str, detail: &str) -> VerifyReport {
        self.checks.push(Check {
            id: "verdict".to_string(),
            ok: true,
            detail: detail.to_string(),
        });
        VerifyReport {
            schema: REPORT_FORMAT.to_string(),
            verifier: VERIFIER.to_string(),
            verdict: verdict.to_string(),
            ok: true,
            zero_knowledge: false,
            disclaimer: NOTICE.to_string(),
            policy_hash: self.policy_hash,
            checks: self.checks,
            cryptographically_verified: self.crypto,
            trusted_issuer_claims: self.trusted,
            not_verified: self.not_verified,
            disclosures_verified: self.disclosures_verified,
            total_records: self.total_records,
            issuer: self.issuer,
            error: None,
        }
    }
}

fn recipe_matches(recipe: &[String]) -> bool {
    recipe.len() == VERIFIER_RECIPE.len()
        && recipe
            .iter()
            .zip(VERIFIER_RECIPE.iter())
            .all(|(actual, expected)| actual == expected)
}

fn compare_claims(actual: &Claims, claimed: &Claims) -> bool {
    actual == claimed
}

fn bind_source(proof: &Value, receipt: &Receipt) -> Result<Vec<RecordView>, String> {
    let views = record_views_from_proof(proof).map_err(|error| error.to_string())?;
    if receipt.source.format != "qat-sijill/1" {
        return Err(format!(
            "receipt source.format is `{}`, expected `qat-sijill/1`",
            receipt.source.format
        ));
    }
    if views.len() as u64 != receipt.source.record_count {
        return Err(format!(
            "source proof has {} record(s) but receipt source.record_count is {}",
            views.len(),
            receipt.source.record_count
        ));
    }
    if views.len() as u64 != receipt.claims.total_records {
        return Err(format!(
            "source proof has {} record(s) but receipt claims total_records={}",
            views.len(),
            receipt.claims.total_records
        ));
    }
    let bundle_hash = proof
        .get("bundle_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| "source proof has no string `bundle_hash`".to_string())?;
    if !is_hex_len(bundle_hash, 32) {
        return Err("source proof bundle_hash is not 64 hex characters".into());
    }
    if bundle_hash != receipt.source.bundle_hash {
        return Err(format!(
            "source proof bundle_hash `{bundle_hash}` does not match receipt source.bundle_hash `{}`",
            receipt.source.bundle_hash
        ));
    }
    let ledger_public_key = proof
        .get("ledger_public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| "source proof has no string `ledger_public_key`".to_string())?;
    if ledger_public_key != receipt.source.ledger_public_key {
        return Err(format!(
            "source proof ledger_public_key `{ledger_public_key}` does not match receipt source.ledger_public_key `{}`",
            receipt.source.ledger_public_key
        ));
    }
    Ok(views)
}

/// Verify a receipt offline against a policy. Optionally supply the source
/// `qat-sijill/1` proof (then all counts are recomputed from it and the
/// privacy is gone) and/or pin the issuer's Ed25519 public key.
///
/// This function never panics on malformed receipt contents; structural
/// failures produce a report with `verdict == "invalid"`.
pub fn verify_receipt(
    receipt: &Receipt,
    policy_input: &Policy,
    source_proof: Option<&Value>,
    pinned_issuer: Option<&str>,
) -> VerifyReport {
    let mut ctx = Ctx::default();

    // --- receipt envelope -------------------------------------------------
    if !ctx.check(
        "receipt-format",
        receipt.format == RECEIPT_FORMAT,
        format!("expected `{RECEIPT_FORMAT}`, found `{}`", receipt.format),
    ) {
        return ctx.invalid("unsupported receipt format");
    }
    if !ctx.check(
        "receipt-kind",
        receipt.kind == RECEIPT_KIND,
        format!("expected kind `{RECEIPT_KIND}`, found `{}`", receipt.kind),
    ) {
        return ctx.invalid("unexpected receipt kind");
    }
    if !ctx.check(
        "not-zero-knowledge",
        !receipt.zero_knowledge,
        "receipt must declare zero_knowledge=false; qat-zk receipts are selective-disclosure commitments, not zero-knowledge proofs",
    ) {
        return ctx.invalid("receipt falsely labels itself as zero-knowledge");
    }
    if !ctx.check(
        "notice",
        !receipt.notice.trim().is_empty(),
        "receipt must carry a non-empty disclaimer notice",
    ) {
        return ctx.invalid("receipt is missing its disclaimer notice");
    }
    if !ctx.check(
        "source-reference",
        receipt.source.format == "qat-sijill/1"
            && is_hex_len(&receipt.source.bundle_hash, 32)
            && is_hex_len(&receipt.source.ledger_public_key, 32),
        format!(
            "source reference must be qat-sijill/1 with 64-hex bundle_hash and ledger_public_key (found format `{}`)",
            receipt.source.format
        ),
    ) {
        return ctx.invalid("receipt source reference is malformed");
    }

    // --- policy ------------------------------------------------------------
    let mut policy = policy_input.clone();
    policy.normalize();
    if let Err(error) = policy.validate() {
        ctx.check("policy-format", false, error.to_string());
        return ctx.invalid("supplied policy is invalid");
    }
    ctx.check(
        "policy-format",
        true,
        format!(
            "qat-compliance-policy/1 id=`{}` min_records={} require_all_observed={} allowed_kinds={:?} max_out_of_scope={}",
            policy.id, policy.min_records, policy.require_all_observed, policy.allowed_kinds, policy.max_out_of_scope
        ),
    );
    let computed_policy_hash = policy.hash();
    ctx.policy_hash = Some(computed_policy_hash.clone());
    if !ctx.check(
        "policy-hash",
        computed_policy_hash == receipt.policy_hash,
        format!(
            "recomputed policy hash `{computed_policy_hash}` vs receipt `{}`",
            receipt.policy_hash
        ),
    ) {
        return ctx.invalid("receipt was issued for a different policy (policy_hash mismatch)");
    }
    if !ctx.check(
        "policy-id",
        policy.id == receipt.policy_id,
        format!(
            "policy id `{}` vs receipt `{}`",
            policy.id, receipt.policy_id
        ),
    ) {
        return ctx.invalid("receipt policy_id does not match the supplied policy");
    }
    if !ctx.check(
        "commitment-scheme",
        receipt.commitment_scheme == COMMITMENT_SCHEME,
        format!(
            "expected commitment scheme `{COMMITMENT_SCHEME}`, found `{}`",
            receipt.commitment_scheme
        ),
    ) {
        return ctx.invalid("unsupported commitment scheme");
    }
    if !ctx.check(
        "salt-derivation",
        receipt.salt_derivation == SALT_DERIVATION,
        format!(
            "unexpected salt derivation description `{}`",
            receipt.salt_derivation
        ),
    ) {
        return ctx.invalid("unsupported salt derivation");
    }
    if !ctx.check(
        "verifier-recipe",
        recipe_matches(&receipt.verifier_recipe),
        "embedded verifier recipe must equal the fixed recipe implemented by this verifier",
    ) {
        return ctx.invalid("receipt embeds a modified verifier recipe");
    }
    ctx.crypto
        .push("policy hash (BLAKE3 over canonical JSON of the normalized policy)".to_string());

    // --- claimed aggregates ------------------------------------------------
    let claimed = &receipt.claims;
    let arithmetic_ok = claimed
        .observed_records
        .checked_add(claimed.inferred_records)
        == Some(claimed.total_records)
        && claimed
            .in_scope_records
            .checked_add(claimed.out_of_scope_records)
            == Some(claimed.total_records);
    if !ctx.check(
        "claims-arithmetic",
        arithmetic_ok,
        format!(
            "total={} observed={} inferred={} in_scope={} out_of_scope={}",
            claimed.total_records,
            claimed.observed_records,
            claimed.inferred_records,
            claimed.in_scope_records,
            claimed.out_of_scope_records
        ),
    ) {
        return ctx.invalid("aggregate claims are arithmetically inconsistent");
    }
    if !ctx.check(
        "source-count",
        receipt.source.record_count == claimed.total_records,
        format!(
            "source.record_count={} must equal claims.total_records={}",
            receipt.source.record_count, claimed.total_records
        ),
    ) {
        return ctx.invalid("source.record_count does not match the claimed record total");
    }
    let min_ok = claimed.total_records >= policy.min_records;
    let all_observed = claimed.observed_records == claimed.total_records;
    let within_scope = claimed.out_of_scope_records <= policy.max_out_of_scope;
    let compliant_expected =
        min_ok && (!policy.require_all_observed || all_observed) && within_scope;
    let flags_ok = claimed.meets_min_records == min_ok
        && claimed.all_observed == all_observed
        && claimed.within_scope_limit == within_scope
        && claimed.compliant == compliant_expected;
    if !ctx.check(
        "claims-flags",
        flags_ok,
        format!(
            "flags meet_min_records={} all_observed={} within_scope_limit={} compliant={} vs recomputed {min_ok}/{all_observed}/{within_scope}/{compliant_expected}",
            claimed.meets_min_records,
            claimed.all_observed,
            claimed.within_scope_limit,
            claimed.compliant
        ),
    ) {
        return ctx.invalid("aggregate claim flags are inconsistent with the claimed counts");
    }
    if !ctx.check(
        "claims-satisfy-policy",
        compliant_expected && claimed.compliant,
        format!(
            "issuer-claimed aggregates (total={}, observed={}, in_scope={}, out_of_scope={}) do not satisfy policy `{}` (min_records={}, require_all_observed={}, max_out_of_scope={})",
            claimed.total_records,
            claimed.observed_records,
            claimed.in_scope_records,
            claimed.out_of_scope_records,
            policy.id,
            policy.min_records,
            policy.require_all_observed,
            policy.max_out_of_scope
        ),
    ) {
        return ctx.invalid("issuer's own aggregate claims do not satisfy the policy");
    }

    // --- commitments -------------------------------------------------------
    let total = match usize::try_from(claimed.total_records) {
        Ok(total) => total,
        Err(_) => return ctx.invalid("total_records does not fit in memory"),
    };
    ctx.total_records = Some(claimed.total_records);
    let commitments_ok = receipt.commitments.len() == total
        && receipt
            .commitments
            .iter()
            .all(|commitment| is_hex_len(commitment, 32));
    if !ctx.check(
        "commitments-structure",
        commitments_ok,
        format!(
            "expected {total} 64-hex commitments; found {} entries",
            receipt.commitments.len()
        ),
    ) {
        return ctx.invalid("record commitment list is malformed");
    }
    let computed_root = match records_root(&receipt.commitments) {
        Ok(root) => root,
        Err(error) => {
            ctx.check("records-root", false, error.to_string());
            return ctx.invalid("record commitment root could not be recomputed");
        }
    };
    if !ctx.check(
        "records-root",
        computed_root == receipt.records_root,
        format!(
            "recomputed root `{computed_root}` vs receipt `{}`",
            receipt.records_root
        ),
    ) {
        return ctx.invalid("records_root does not match the commitment list");
    }
    ctx.crypto
        .push("record commitment root (BLAKE3 over the ordered 32-byte commitments)".to_string());

    // --- openings ----------------------------------------------------------
    let mut seen: BTreeMap<u64, ()> = BTreeMap::new();
    let mut disclosed_views: Vec<RecordView> = Vec::with_capacity(receipt.disclosures.len());
    for disclosure in &receipt.disclosures {
        if disclosure.index >= claimed.total_records {
            ctx.check(
                "openings",
                false,
                format!(
                    "disclosure index {} is out of range for {} record(s)",
                    disclosure.index, claimed.total_records
                ),
            );
            return ctx.invalid("disclosure index out of range");
        }
        if seen.insert(disclosure.index, ()).is_some() {
            ctx.check(
                "openings",
                false,
                format!("duplicate disclosure for record {}", disclosure.index),
            );
            return ctx.invalid("duplicate disclosure index");
        }
        let salt_bytes = match hex::decode(&disclosure.salt) {
            Ok(bytes) if bytes.len() == 32 => bytes,
            _ => {
                ctx.check(
                    "openings",
                    false,
                    format!(
                        "disclosure for record {} has a salt that is not 32 bytes of hex",
                        disclosure.index
                    ),
                );
                return ctx.invalid("disclosure salt is malformed");
            }
        };
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&salt_bytes);
        let desc = descriptor(
            disclosure.index,
            &disclosure.record_type,
            &disclosure.record,
        );
        let recomputed = record_commitment(&salt, &desc);
        if recomputed != receipt.commitments[disclosure.index as usize] {
            ctx.check(
                "openings",
                false,
                format!(
                    "record {}: recomputed commitment `{recomputed}` does not match receipt commitment `{}`",
                    disclosure.index, receipt.commitments[disclosure.index as usize]
                ),
            );
            return ctx.invalid("a disclosed record does not open its commitment");
        }
        match view_from_payload(
            disclosure.index,
            &disclosure.record_type,
            &disclosure.record,
        ) {
            Ok(view) => disclosed_views.push(view),
            Err(error) => {
                ctx.check("openings", false, error.to_string());
                return ctx.invalid("a disclosed record is malformed");
            }
        }
    }
    ctx.disclosures_verified = disclosed_views.len();
    ctx.check(
        "openings",
        true,
        format!(
            "recomputed salted-BLAKE3 commitments for {} of {} disclosed record(s)",
            disclosed_views.len(),
            total
        ),
    );
    if !disclosed_views.is_empty() {
        ctx.crypto
            .push("revealed record openings (salted BLAKE3 commitment recomputation)".to_string());
    }

    // --- consistency of openings with the claims ---------------------------
    let disclosed_observed = disclosed_views
        .iter()
        .filter(|view| view.evidence == "observed")
        .count() as u64;
    let disclosed_inferred = disclosed_views.len() as u64 - disclosed_observed;
    let disclosed_in_scope = disclosed_views
        .iter()
        .filter(|view| policy.is_in_scope(&view.kind))
        .count() as u64;
    let disclosed_out_scope = disclosed_views.len() as u64 - disclosed_in_scope;
    let consistent = disclosed_observed <= claimed.observed_records
        && disclosed_inferred <= claimed.inferred_records
        && disclosed_in_scope <= claimed.in_scope_records
        && disclosed_out_scope <= claimed.out_of_scope_records;
    if !ctx.check(
        "claims-consistent-with-openings",
        consistent,
        format!(
            "disclosed observed={disclosed_observed} inferred={disclosed_inferred} in_scope={disclosed_in_scope} out_of_scope={disclosed_out_scope} must not exceed claimed observed={} inferred={} in_scope={} out_of_scope={}",
            claimed.observed_records,
            claimed.inferred_records,
            claimed.in_scope_records,
            claimed.out_of_scope_records
        ),
    ) {
        return ctx.invalid("revealed records contradict the claimed aggregates");
    }

    let full_disclosure = disclosed_views.len() == total;
    if full_disclosure {
        let actual = compute_claims(&policy, &disclosed_views);
        if !ctx.check(
            "full-disclosure-claims",
            compare_claims(&actual, claimed),
            format!(
                "aggregate counts recomputed from all {total} disclosed record(s) match the receipt claims"
            ),
        ) {
            return ctx.invalid("aggregate claims do not match the fully disclosed record set");
        }
        ctx.crypto.push(
            "aggregate counts and policy compliance recomputed from the fully disclosed record set"
                .to_string(),
        );
    }

    // --- optional source proof --------------------------------------------
    let mut source_verified = false;
    if let Some(proof) = source_proof {
        let views = match bind_source(proof, receipt) {
            Ok(views) => views,
            Err(error) => {
                ctx.check("source-binding", false, error.clone());
                return ctx.invalid(format!("source proof mismatch: {error}"));
            }
        };
        let actual = compute_claims(&policy, &views);
        if !ctx.check(
            "source-claims",
            compare_claims(&actual, claimed),
            "aggregate claims recomputed from the supplied source proof match the receipt claims",
        ) {
            return ctx.invalid("receipt aggregate claims do not match the supplied source proof");
        }
        for disclosed in &disclosed_views {
            let source_view = &views[disclosed.index as usize];
            if source_view != disclosed {
                ctx.check(
                    "source-disclosures",
                    false,
                    format!(
                        "disclosed record {} does not equal the corresponding source record",
                        disclosed.index
                    ),
                );
                return ctx.invalid("a disclosed record contradicts the supplied source proof");
            }
        }
        ctx.check(
            "source-binding",
            true,
            format!(
                "qat-sijill/1 bundle_hash={} ledger_public_key={} with {} record(s); disclosed records equal source records",
                receipt.source.bundle_hash,
                receipt.source.ledger_public_key,
                views.len()
            ),
        );
        ctx.check(
            "source-disclosures",
            true,
            format!(
                "{} disclosed record(s) equal the corresponding source records",
                disclosed_views.len()
            ),
        );
        ctx.crypto.push(
            "bundle_hash, ledger_public_key and record count match the supplied source proof"
                .to_string(),
        );
        ctx.crypto.push(
            "aggregate counts and policy compliance recomputed from the supplied source proof"
                .to_string(),
        );
        source_verified = true;
    }

    // --- optional issuer attestation --------------------------------------
    match verify_attestation(receipt, pinned_issuer) {
        Err(error) => {
            ctx.check("issuer-attestation", false, error.clone());
            return ctx.invalid(error);
        }
        Ok(Some(info)) => {
            ctx.check(
                "issuer-attestation",
                true,
                format!(
                    "Ed25519 attestation verified for public key `{}` (pinned={})",
                    info.public_key, info.pinned
                ),
            );
            ctx.crypto
                .push("Ed25519 issuer attestation over the canonical receipt digest".to_string());
            if pinned_issuer.is_none() {
                ctx.check(
                    "issuer-pin",
                    false,
                    "attestation verified, but no issuer public key was pinned; an unpinned receipt is not a pass",
                );
                ctx.issuer = Some(info);
                return ctx
                    .invalid("issuer public key is not pinned; an unpinned receipt is not a pass");
            }
            ctx.check(
                "issuer-pin",
                true,
                "pinned issuer public key matches the attestation",
            );
            ctx.issuer = Some(info);
        }
        Ok(None) => {
            ctx.check(
                "issuer-attestation",
                false,
                "no attestation present: an unsigned receipt is not a pass",
            );
            return ctx.invalid("unsigned receipt is not a pass");
        }
    }

    // --- what was and was not established ---------------------------------
    if !source_verified && !full_disclosure {
        let hidden = total - disclosed_views.len();
        ctx.trusted.push(format!(
            "aggregate counts for {hidden} undisclosed record(s), asserted by the issuer and not recomputed from this receipt"
        ));
        ctx.trusted.push(
            "that the undisclosed records exist, satisfy the policy and are correctly counted"
                .to_string(),
        );
        ctx.not_verified.push(
            "policy compliance of undisclosed records (only the issuer's aggregate claims say so)"
                .to_string(),
        );
    }
    if source_verified {
        ctx.trusted
            .push("created_at_us (self-reported; not an external timestamp)".to_string());
    }
    if !source_verified {
        ctx.not_verified.push(
            "that a qat-sijill/1 source proof with the referenced bundle_hash exists or is valid (no source proof was supplied; verify it separately with qat-verify-wasm or `qat proof verify`)"
                .to_string(),
        );
    } else {
        ctx.not_verified.push(
            "Sijill signature and hash-chain validity of the source proof (only its declared bundle_hash, ledger_public_key and record contents were consumed; verify it with qat-verify-wasm or `qat proof verify`)"
                .to_string(),
        );
    }
    ctx.not_verified.push(
        "any zero-knowledge property: this receipt reveals disclosed records and aggregate counts, and hidden records are not proven"
            .to_string(),
    );
    if ctx.issuer.is_none() {
        ctx.not_verified.push(
            "authenticity of the issuer or of the claims (no attestation was verified; pin --issuer-public-key)"
                .to_string(),
        );
    }

    // --- verdict -----------------------------------------------------------
    let (verdict, detail) = if source_verified {
        (
            "verified-against-source",
            "claims recomputed from the supplied source proof; the verifier has the full source, so this mode provides no privacy",
        )
    } else if full_disclosure {
        (
            "verified-full-disclosure",
            "every record is disclosed and all claims were recomputed; full transparency, not zero-knowledge",
        )
    } else if ctx.disclosures_verified > 0 {
        (
            "verified-openings-claims-trusted",
            "revealed openings match their commitments; claims about undisclosed records are trusted issuer assertions, not proven",
        )
    } else {
        (
            "verified-claims-trusted",
            "no records disclosed; only the policy hash and receipt consistency were checked; all compliance counts are trusted issuer claims",
        )
    };
    ctx.finish(verdict, detail)
}

/// Build an invalid report for receipts (or policies) that could not even be
/// parsed. Used by the CLI so that every outcome is machine-readable JSON.
pub fn invalid_report(error: impl Into<String>, policy_hash: Option<String>) -> VerifyReport {
    let error = error.into();
    VerifyReport {
        schema: REPORT_FORMAT.to_string(),
        verifier: VERIFIER.to_string(),
        verdict: "invalid".to_string(),
        ok: false,
        zero_knowledge: false,
        disclaimer: NOTICE.to_string(),
        policy_hash,
        checks: vec![Check {
            id: "parse".to_string(),
            ok: false,
            detail: error.clone(),
        }],
        cryptographically_verified: Vec::new(),
        trusted_issuer_claims: Vec::new(),
        not_verified: vec!["everything: input could not be parsed".to_string()],
        disclosures_verified: 0,
        total_records: None,
        issuer: None,
        error: Some(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_proof(records: &[(&str, &str, &str)]) -> Value {
        let items: Vec<Value> = records
            .iter()
            .enumerate()
            .map(|(index, (kind, label, evidence))| {
                json!({
                    "record_type": "node",
                    "prev_hash": "0".repeat(64),
                    "node": {
                        "id": format!("{:064x}", index + 1),
                        "kind": kind,
                        "label": label,
                        "attributes": {"index": index},
                        "evidence": evidence,
                        "sequence": index + 1,
                    }
                })
            })
            .collect();
        json!({
            "format": "qat-sijill/1",
            "issued_at_us": 1_700_000_000_000_000u64,
            "ledger_public_key": "a".repeat(64),
            "snapshot": {"records": items},
            "bundle_hash": "b".repeat(64),
            "signature": "c".repeat(128),
        })
    }

    fn policy(overrides: Value) -> Policy {
        let mut value = json!({
            "format": POLICY_FORMAT,
            "id": "test-policy",
            "min_records": 1,
            "require_all_observed": true,
            "allowed_kinds": ["host"],
            "max_out_of_scope": 0,
        });
        for (key, item) in overrides.as_object().unwrap() {
            value[key] = item.clone();
        }
        let mut policy: Policy = serde_json::from_value(value).unwrap();
        policy.normalize();
        policy.validate().unwrap();
        policy
    }

    fn options(reveal: Reveal) -> ProveOptions {
        ProveOptions {
            reveal,
            salt_seed: Some([42u8; 32]),
            signing_seed: Some([7u8; 32]),
            created_at_us: 1_700_000_000_000_000,
        }
    }

    fn issuer_hex() -> String {
        hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
                .verifying_key()
                .to_bytes(),
        )
    }

    #[test]
    fn canonical_json_sorts_keys_recursively() {
        let value = json!({"b": {"z": 1, "a": [3, {"y": true, "x": null}]}, "a": "x"});
        assert_eq!(
            canonical_json(&value),
            r#"{"a":"x","b":{"a":[3,{"x":null,"y":true}],"z":1}}"#
        );
    }

    #[test]
    fn policy_hash_is_stable_and_normalized() {
        let a = policy(json!({"allowed_kinds": ["service", "host"]}));
        let b = policy(json!({"allowed_kinds": ["host", "service", "host"]}));
        assert_eq!(a.hash(), b.hash());
        let c = policy(json!({"min_records": 2}));
        assert_ne!(a.hash(), c.hash());
        assert!(a.hash().len() == 64);
    }

    #[test]
    fn full_disclosure_round_trip_is_recomputed() {
        let proof = sample_proof(&[("host", "a", "observed"), ("host", "b", "observed")]);
        let policy = policy(json!({"min_records": 2}));
        let receipt = prove_from_proof(&proof, &policy, &options(Reveal::All)).unwrap();
        assert!(!receipt.zero_knowledge);
        assert_eq!(receipt.disclosures.len(), 2);
        assert_eq!(receipt.claims.total_records, 2);
        let report = verify_receipt(&receipt, &policy, None, Some(&issuer_hex()));
        assert!(report.ok, "report: {report:#?}");
        assert_eq!(report.verdict, "verified-full-disclosure");
        assert_eq!(report.disclosures_verified, 2);
        assert!(!report.zero_knowledge);
    }

    #[test]
    fn partial_reveal_is_honest_about_trusted_claims() {
        let proof = sample_proof(&[
            ("host", "a", "observed"),
            ("host", "b", "observed"),
            ("host", "c", "observed"),
        ]);
        let policy = policy(json!({"min_records": 3}));
        let receipt =
            prove_from_proof(&proof, &policy, &options(Reveal::Indices(vec![0]))).unwrap();
        assert_eq!(receipt.disclosures.len(), 1);
        let report = verify_receipt(&receipt, &policy, None, Some(&issuer_hex()));
        assert!(report.ok, "report: {report:#?}");
        assert_eq!(report.verdict, "verified-openings-claims-trusted");
        assert_eq!(report.disclosures_verified, 1);
        assert!(report
            .trusted_issuer_claims
            .iter()
            .any(|line| line.contains("undisclosed")));
        assert!(report
            .not_verified
            .iter()
            .any(|line| line.contains("zero-knowledge")));
    }

    #[test]
    fn reveal_none_reports_claims_trusted() {
        let proof = sample_proof(&[("host", "a", "observed"), ("host", "b", "observed")]);
        let policy = policy(json!({"min_records": 2}));
        let receipt = prove_from_proof(&proof, &policy, &options(Reveal::None)).unwrap();
        let report = verify_receipt(&receipt, &policy, None, Some(&issuer_hex()));
        assert_eq!(report.verdict, "verified-claims-trusted");
        assert_eq!(report.disclosures_verified, 0);
    }

    #[test]
    fn tampered_disclosure_is_rejected() {
        let proof = sample_proof(&[("host", "a", "observed")]);
        let policy = policy(json!({}));
        let mut receipt = prove_from_proof(&proof, &policy, &options(Reveal::All)).unwrap();
        receipt.disclosures[0].record["label"] = json!("tampered");
        let report = verify_receipt(&receipt, &policy, None, Some(&issuer_hex()));
        assert!(!report.ok);
        assert_eq!(report.verdict, "invalid");
        assert!(report
            .checks
            .iter()
            .any(|check| check.id == "openings" && !check.ok));
    }

    #[test]
    fn tampered_commitment_is_rejected() {
        let proof = sample_proof(&[("host", "a", "observed")]);
        let policy = policy(json!({}));
        let mut receipt = prove_from_proof(&proof, &policy, &options(Reveal::All)).unwrap();
        receipt.commitments[0] = "0".repeat(64);
        let report = verify_receipt(&receipt, &policy, None, Some(&issuer_hex()));
        assert!(!report.ok);
        assert!(report
            .checks
            .iter()
            .any(|check| check.id == "records-root" && !check.ok));
    }

    #[test]
    fn tampered_claims_are_rejected() {
        let proof = sample_proof(&[("host", "a", "observed"), ("host", "b", "observed")]);
        let policy = policy(json!({"min_records": 2}));
        let mut receipt = prove_from_proof(&proof, &policy, &options(Reveal::None)).unwrap();
        receipt.claims.inferred_records = 1;
        receipt.claims.observed_records = 1;
        receipt.claims.all_observed = false;
        let report = verify_receipt(&receipt, &policy, None, Some(&issuer_hex()));
        assert!(!report.ok);
        assert!(report
            .checks
            .iter()
            .any(|check| check.id == "claims-flags" && !check.ok));
    }

    #[test]
    fn zero_knowledge_true_is_rejected() {
        let proof = sample_proof(&[("host", "a", "observed")]);
        let policy = policy(json!({}));
        let mut receipt = prove_from_proof(&proof, &policy, &options(Reveal::All)).unwrap();
        receipt.zero_knowledge = true;
        let report = verify_receipt(&receipt, &policy, None, Some(&issuer_hex()));
        assert!(!report.ok);
        assert!(report
            .checks
            .iter()
            .any(|check| check.id == "not-zero-knowledge" && !check.ok));
    }

    #[test]
    fn policy_mismatch_is_rejected() {
        let proof = sample_proof(&[("host", "a", "observed")]);
        let base_policy = policy(json!({}));
        let receipt = prove_from_proof(&proof, &base_policy, &options(Reveal::All)).unwrap();
        let other = policy(json!({"min_records": 2}));
        let report = verify_receipt(&receipt, &other, None, Some(&issuer_hex()));
        assert!(!report.ok);
        assert!(report
            .checks
            .iter()
            .any(|check| check.id == "policy-hash" && !check.ok));
    }

    #[test]
    fn refuses_to_issue_a_noncompliant_receipt() {
        let proof = sample_proof(&[("service", "a", "inferred")]);
        let policy = policy(json!({"min_records": 5}));
        let error = prove_from_proof(&proof, &policy, &options(Reveal::All)).unwrap_err();
        assert!(error.to_string().contains("refusing to issue"));
        assert!(error.to_string().contains("at least 5"));
    }

    #[test]
    fn out_of_scope_and_inferred_are_counted() {
        let proof = sample_proof(&[("host", "a", "observed"), ("service", "b", "inferred")]);
        let policy =
            policy(json!({"min_records": 2, "require_all_observed": false, "max_out_of_scope": 1}));
        let receipt = prove_from_proof(&proof, &policy, &options(Reveal::None)).unwrap();
        assert_eq!(receipt.claims.total_records, 2);
        assert_eq!(receipt.claims.observed_records, 1);
        assert_eq!(receipt.claims.inferred_records, 1);
        assert_eq!(receipt.claims.in_scope_records, 1);
        assert_eq!(receipt.claims.out_of_scope_records, 1);
        assert!(receipt.claims.compliant);
        assert!(verify_receipt(&receipt, &policy, None, Some(&issuer_hex())).ok);
    }

    #[test]
    fn source_verification_recomputes_and_rejects_tampering() {
        let proof = sample_proof(&[("host", "a", "observed"), ("host", "b", "observed")]);
        let policy = policy(json!({"min_records": 2}));
        let receipt = prove_from_proof(&proof, &policy, &options(Reveal::None)).unwrap();
        let report = verify_receipt(&receipt, &policy, Some(&proof), Some(&issuer_hex()));
        assert!(report.ok, "report: {report:#?}");
        assert_eq!(report.verdict, "verified-against-source");

        let mut tampered = proof.clone();
        tampered["snapshot"]["records"][1]["node"]["evidence"] = json!("inferred");
        let report = verify_receipt(&receipt, &policy, Some(&tampered), Some(&issuer_hex()));
        assert!(!report.ok);
        assert!(report
            .checks
            .iter()
            .any(|check| check.id == "source-claims" && !check.ok));

        let mut other = sample_proof(&[("host", "x", "observed"), ("host", "y", "observed")]);
        other["bundle_hash"] = json!("d".repeat(64));
        let report = verify_receipt(&receipt, &policy, Some(&other), Some(&issuer_hex()));
        assert!(!report.ok);
        assert!(report
            .checks
            .iter()
            .any(|check| check.id == "source-binding" && !check.ok));
    }

    #[test]
    fn signed_receipt_verifies_and_pins_issuer() {
        let proof = sample_proof(&[("host", "a", "observed")]);
        let policy = policy(json!({}));
        let mut opts = options(Reveal::All);
        opts.signing_seed = Some([7u8; 32]);
        let receipt = prove_from_proof(&proof, &policy, &opts).unwrap();
        let attestation = receipt.attestation.clone().unwrap();
        assert_eq!(attestation.alg, "ed25519");

        let unpinned = verify_receipt(&receipt, &policy, None, None);
        assert!(!unpinned.ok, "unpinned signed receipt must not pass");
        assert_eq!(unpinned.verdict, "invalid");

        let ok_pin = verify_receipt(&receipt, &policy, None, Some(&attestation.public_key));
        assert!(ok_pin.ok);
        assert_eq!(ok_pin.issuer.as_ref().unwrap().pinned, true);

        let wrong = "0".repeat(64);
        let bad_pin = verify_receipt(&receipt, &policy, None, Some(&wrong));
        assert!(!bad_pin.ok);
        assert!(bad_pin
            .checks
            .iter()
            .any(|check| check.id == "issuer-attestation" && !check.ok));
    }

    #[test]
    fn unsigned_receipt_is_not_a_pass() {
        let proof = sample_proof(&[("host", "a", "observed")]);
        let policy = policy(json!({}));
        let mut opts = options(Reveal::All);
        opts.signing_seed = None;
        let receipt = prove_from_proof(&proof, &policy, &opts).unwrap();
        let report = verify_receipt(&receipt, &policy, None, None);
        assert!(!report.ok);
        assert_eq!(report.verdict, "invalid");
        let pinned = verify_receipt(&receipt, &policy, None, Some(&issuer_hex()));
        assert!(!pinned.ok);
    }

    #[test]
    fn unsigned_receipt_fails_when_issuer_is_pinned() {
        let proof = sample_proof(&[("host", "a", "observed")]);
        let policy = policy(json!({}));
        let mut opts = options(Reveal::All);
        opts.signing_seed = None;
        let receipt = prove_from_proof(&proof, &policy, &opts).unwrap();
        let report = verify_receipt(&receipt, &policy, None, Some(&"1".repeat(64)));
        assert!(!report.ok);
        assert!(report
            .checks
            .iter()
            .any(|check| check.id == "issuer-attestation" && !check.ok));
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let proof = sample_proof(&[("host", "a", "observed")]);
        let policy = policy(json!({}));
        let mut opts = options(Reveal::All);
        opts.signing_seed = Some([7u8; 32]);
        let mut receipt = prove_from_proof(&proof, &policy, &opts).unwrap();
        receipt.created_at_us += 1;
        let report = verify_receipt(&receipt, &policy, None, Some(&issuer_hex()));
        assert!(!report.ok);
        assert!(report
            .checks
            .iter()
            .any(|check| check.id == "issuer-attestation" && !check.ok));
    }

    #[test]
    fn reveal_parsing() {
        assert_eq!(Reveal::parse("none").unwrap(), Reveal::None);
        assert_eq!(Reveal::parse("ALL").unwrap(), Reveal::All);
        assert_eq!(
            Reveal::parse("0, 2,2").unwrap(),
            Reveal::Indices(vec![0, 2, 2])
        );
        assert!(Reveal::parse("").is_err());
        assert!(Reveal::parse("x").is_err());
    }

    #[test]
    fn deterministic_salt_seed_reopens_with_same_root() {
        let proof = sample_proof(&[("host", "a", "observed"), ("host", "b", "observed")]);
        let policy = policy(json!({"min_records": 2}));
        let first = prove_from_proof(&proof, &policy, &options(Reveal::None)).unwrap();
        let second = prove_from_proof(&proof, &policy, &options(Reveal::Indices(vec![1]))).unwrap();
        assert_eq!(first.records_root, second.records_root);
        assert_eq!(first.commitments, second.commitments);
        assert!(verify_receipt(&second, &policy, None, Some(&issuer_hex())).ok);
    }
}
