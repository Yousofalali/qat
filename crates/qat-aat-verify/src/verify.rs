//! Chain verification for one Agent Audit Trail session.

use std::collections::BTreeSet;

use base64::Engine;
use ed25519_dalek::{Signature as DalekSignature, Verifier as _, VerifyingKey as DalekKey};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::jcs::canonicalize;

/// Result of [`verify`].
#[derive(Debug, Clone)]
pub struct Report {
    /// `verified`, `failed`, or `unverifiable`.
    pub verdict: String,
    pub detail: String,
    /// `signer_kid` values whose signatures verified, in record order.
    pub signers: Vec<String>,
    /// True when every signed record verified under a supplied key whose
    /// thumbprint matched `signer_kid`.
    pub key_pinned: bool,
    /// True when the chain verified and the last record closes the session.
    pub log_complete: bool,
    /// Always false in this verifier: RFC 3161 tokens are not checked.
    pub time_externally_witnessed: bool,
    pub records: usize,
}

/// Verify a session. `trail` is a JSON array or JSON Lines. `keys` is a JSON
/// object `{"keys":[JWK,...]}` or a JSON array of JWKs. Pass empty keys when
/// the trail is unsigned.
pub fn verify(trail: &[u8], keys: &[u8]) -> Report {
    let records = match parse_trail(trail) {
        Ok(records) => records,
        Err(detail) => return failed(detail, 0),
    };
    if records.is_empty() {
        return failed("trail contains no records".to_string(), 0);
    }
    let keys = match parse_keys(keys) {
        Ok(keys) => keys,
        Err(detail) => {
            return Report {
                verdict: "unverifiable".to_string(),
                detail,
                signers: Vec::new(),
                key_pinned: false,
                log_complete: false,
                time_externally_witnessed: false,
                records: records.len(),
            };
        }
    };

    let mut seen_ids = BTreeSet::new();
    let mut seen_nonces = BTreeSet::new();
    let mut signers = Vec::new();
    let mut signed = 0usize;
    let mut previous_hash: Option<String> = None;
    let mut previous_id: Option<String> = None;
    let mut previous_time: Option<String> = None;
    let mut session_id: Option<String> = None;
    let mut record_hashes = Vec::new();
    let sequence_in_use = records
        .iter()
        .any(|record| record.get("sequence_number").is_some());

    for (index, record) in records.iter().enumerate() {
        if let Err(detail) = check_required(record) {
            return failed(format!("record {index}: {detail}"), records.len());
        }
        let record_id = record["record_id"].as_str().unwrap_or("").to_string();
        if !seen_ids.insert(record_id.clone()) {
            return failed(
                format!("record {index}: duplicate record_id"),
                records.len(),
            );
        }
        let this_session = record["session_id"].as_str().unwrap_or("");
        match &session_id {
            None => session_id = Some(this_session.to_string()),
            Some(expected) if expected != this_session => {
                return failed(
                    format!("record {index}: session_id differs from the genesis record"),
                    records.len(),
                );
            }
            Some(_) => {}
        }
        let timestamp = record["timestamp"].as_str().unwrap_or("");
        if !looks_like_timestamp(timestamp) {
            return failed(
                format!("record {index}: timestamp is not RFC 3339 with an offset"),
                records.len(),
            );
        }
        if let Some(previous) = &previous_time {
            if timestamp < previous.as_str() {
                return failed(
                    format!("record {index}: timestamp is earlier than the previous record"),
                    records.len(),
                );
            }
        }
        if let Some(nonce) = record.get("nonce").and_then(Value::as_str) {
            if !seen_nonces.insert(nonce.to_string()) {
                return failed(format!("record {index}: duplicate nonce"), records.len());
            }
        }
        if sequence_in_use {
            let Some(sequence) = record.get("sequence_number").and_then(Value::as_u64) else {
                return failed(
                    format!("record {index}: sequence_number is missing"),
                    records.len(),
                );
            };
            if sequence != index as u64 {
                return failed(
                    format!("record {index}: sequence_number is {sequence}, expected {index}"),
                    records.len(),
                );
            }
        }
        if index == 0 {
            if !record["parent_record_id"].is_null() || !record["prev_hash"].is_null() {
                return failed(
                    "record 0: genesis parent_record_id and prev_hash must be null".to_string(),
                    records.len(),
                );
            }
        } else {
            let parent = record["parent_record_id"].as_str();
            if parent != previous_id.as_deref() {
                return failed(
                    format!(
                        "record {index}: parent_record_id does not equal the previous record_id"
                    ),
                    records.len(),
                );
            }
            let prev_hash = record["prev_hash"].as_str();
            if prev_hash != previous_hash.as_deref() {
                return failed(
                    format!("record {index}: prev_hash does not match the previous record"),
                    records.len(),
                );
            }
        }
        if let Err(detail) = check_phase(record) {
            return failed(format!("record {index}: {detail}"), records.len());
        }
        if record.get("signature").is_some() {
            signed += 1;
            match verify_signature(record, &keys) {
                Ok(kid) => signers.push(kid),
                Err(SignatureError::MissingKey(detail)) => {
                    return Report {
                        verdict: "unverifiable".to_string(),
                        detail: format!("record {index}: {detail}"),
                        signers,
                        key_pinned: false,
                        log_complete: false,
                        time_externally_witnessed: false,
                        records: records.len(),
                    };
                }
                Err(SignatureError::Invalid(detail)) => {
                    return failed(format!("record {index}: {detail}"), records.len());
                }
            }
        }

        let hash = match record_hash(record) {
            Ok(hash) => hash,
            Err(detail) => return failed(format!("record {index}: {detail}"), records.len()),
        };
        previous_hash = Some(hash.clone());
        previous_id = Some(record_id);
        previous_time = Some(timestamp.to_string());
        record_hashes.push(hash);
    }

    let last = records.last().expect("non-empty");
    let closed = is_close(last);
    if closed {
        if let Err(detail) = check_close(last, &record_hashes) {
            return failed(detail, records.len());
        }
    }

    let key_pinned = signed > 0 && signers.len() == signed;
    Report {
        verdict: "verified".to_string(),
        detail: if closed {
            "chain, signatures, and session close verify".to_string()
        } else {
            "chain verifies; the session has no close record, so the tail is unverifiable"
                .to_string()
        },
        signers,
        key_pinned,
        log_complete: closed,
        time_externally_witnessed: false,
        records: records.len(),
    }
}

fn failed(detail: String, records: usize) -> Report {
    Report {
        verdict: "failed".to_string(),
        detail,
        signers: Vec::new(),
        key_pinned: false,
        log_complete: false,
        time_externally_witnessed: false,
        records,
    }
}

fn parse_trail(bytes: &[u8]) -> Result<Vec<Value>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "trail is not UTF-8".to_string())?;
    let trimmed = text.trim();
    if trimmed.starts_with('[') {
        let value: Value =
            serde_json::from_str(trimmed).map_err(|error| format!("trail JSON: {error}"))?;
        let array = value
            .as_array()
            .ok_or_else(|| "trail JSON is not an array".to_string())?;
        return Ok(array.clone());
    }
    let mut records = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|error| format!("trail line {}: {error}", index + 1))?;
        records.push(value);
    }
    Ok(records)
}

fn parse_keys(bytes: &[u8]) -> Result<Vec<Value>, String> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(Vec::new());
    }
    let value: Value =
        serde_json::from_slice(bytes).map_err(|error| format!("keys JSON: {error}"))?;
    if let Some(array) = value.as_array() {
        return Ok(array.clone());
    }
    value
        .get("keys")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| "keys JSON must be an array or an object with a keys array".to_string())
}

fn check_required(record: &Value) -> Result<(), String> {
    let object = record
        .as_object()
        .ok_or_else(|| "record is not an object".to_string())?;
    for field in [
        "record_id",
        "timestamp",
        "agent_id",
        "principal",
        "agent_version",
        "session_id",
        "action_type",
        "action_detail",
        "outcome",
        "trust_level",
        "parent_record_id",
        "prev_hash",
        "record_phase",
    ] {
        if !object.contains_key(field) {
            return Err(format!("missing {field}"));
        }
    }
    let principal = object
        .get("principal")
        .and_then(Value::as_object)
        .ok_or_else(|| "principal is not an object".to_string())?;
    for field in ["principal_type", "principal_id", "authority_ref"] {
        if !principal.contains_key(field) {
            return Err(format!("principal missing {field}"));
        }
    }
    if !object.get("action_detail").is_some_and(Value::is_object) {
        return Err("action_detail is not an object".to_string());
    }
    if object
        .get("action_detail")
        .and_then(Value::as_object)
        .is_some_and(|detail| detail.is_empty())
    {
        return Err("action_detail is empty".to_string());
    }
    Ok(())
}

fn check_phase(record: &Value) -> Result<(), String> {
    let phase = record["record_phase"].as_str().unwrap_or("");
    if !matches!(phase, "pre_execution" | "post_execution" | "concurrent") {
        return Err(format!("record_phase {phase:?} is not permitted"));
    }
    let action = record["action_type"].as_str().unwrap_or("");
    let outcome = record["outcome"].as_str().unwrap_or("");
    let needs_pre = (action == "decision" && (outcome == "denied" || outcome == "escalated"))
        || (action == "delegation" && outcome == "denied");
    if needs_pre && phase != "pre_execution" {
        return Err(format!(
            "{action} with outcome {outcome} must have record_phase pre_execution"
        ));
    }
    Ok(())
}

fn looks_like_timestamp(value: &str) -> bool {
    value.contains('T')
        && (value.ends_with('Z')
            || value.contains('+')
            || value.rfind('-').is_some_and(|index| index > 10))
}

fn without_batch(record: &Value) -> Value {
    let mut copy = record.clone();
    if let Some(object) = copy.as_object_mut() {
        object.remove("batch");
    }
    copy
}

fn record_hash(record: &Value) -> Result<String, String> {
    let canonical = canonicalize(&without_batch(record))?;
    Ok(hex::encode(Sha256::digest(canonical.as_bytes())))
}

fn signed_bytes(record: &Value) -> Result<Vec<u8>, String> {
    let mut copy = without_batch(record);
    if let Some(object) = copy.as_object_mut() {
        object.remove("signature");
        object.remove("signature_classical");
    }
    Ok(canonicalize(&copy)?.into_bytes())
}

enum SignatureError {
    MissingKey(String),
    Invalid(String),
}

fn verify_signature(record: &Value, keys: &[Value]) -> Result<String, SignatureError> {
    let signature = record
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| SignatureError::Invalid("signature is not a string".to_string()))?;
    let kid = record
        .get("signer_kid")
        .and_then(Value::as_str)
        .ok_or_else(|| SignatureError::Invalid("signed record has no signer_kid".to_string()))?;
    let alg = record
        .get("sig_alg")
        .and_then(Value::as_str)
        .unwrap_or("ES256");
    if alg == "ML-DSA-65" {
        return Err(SignatureError::MissingKey(
            "ML-DSA-65 signatures are not checked by this verifier".to_string(),
        ));
    }
    let Some(jwk) = keys
        .iter()
        .find(|key| thumbprint(key).ok().as_deref() == Some(kid))
    else {
        return Err(SignatureError::MissingKey(format!(
            "no supplied key matches signer_kid {kid}"
        )));
    };
    let message = signed_bytes(record).map_err(SignatureError::Invalid)?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| SignatureError::Invalid("signature is not base64url".to_string()))?;
    match alg {
        "ES256" => verify_es256(jwk, &message, &raw)?,
        "Ed25519" => verify_ed25519(jwk, &message, &raw)?,
        other => {
            return Err(SignatureError::Invalid(format!(
                "sig_alg {other} is not supported"
            )));
        }
    }
    Ok(kid.to_string())
}

fn verify_es256(jwk: &Value, message: &[u8], raw: &[u8]) -> Result<(), SignatureError> {
    if jwk.get("kty").and_then(Value::as_str) != Some("EC")
        || jwk.get("crv").and_then(Value::as_str) != Some("P-256")
    {
        return Err(SignatureError::Invalid(
            "ES256 key is not an EC P-256 JWK".to_string(),
        ));
    }
    let x = b64_field(jwk, "x")?;
    let y = b64_field(jwk, "y")?;
    if x.len() != 32 || y.len() != 32 {
        return Err(SignatureError::Invalid(
            "P-256 coordinates are not 32 bytes".to_string(),
        ));
    }
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    let key = VerifyingKey::from_sec1_bytes(&sec1)
        .map_err(|_| SignatureError::Invalid("P-256 public key is invalid".to_string()))?;
    let signature = Signature::from_slice(raw)
        .map_err(|_| SignatureError::Invalid("ES256 signature is not 64 bytes".to_string()))?;
    key.verify(message, &signature)
        .map_err(|_| SignatureError::Invalid("ES256 signature does not verify".to_string()))
}

fn verify_ed25519(jwk: &Value, message: &[u8], raw: &[u8]) -> Result<(), SignatureError> {
    if jwk.get("kty").and_then(Value::as_str) != Some("OKP")
        || jwk.get("crv").and_then(Value::as_str) != Some("Ed25519")
    {
        return Err(SignatureError::Invalid(
            "Ed25519 key is not an OKP JWK".to_string(),
        ));
    }
    let x = b64_field(jwk, "x")?;
    let key_bytes: [u8; 32] = x
        .try_into()
        .map_err(|_| SignatureError::Invalid("Ed25519 public key is not 32 bytes".to_string()))?;
    let key = DalekKey::from_bytes(&key_bytes)
        .map_err(|_| SignatureError::Invalid("Ed25519 public key is invalid".to_string()))?;
    let signature = DalekSignature::from_slice(raw)
        .map_err(|_| SignatureError::Invalid("Ed25519 signature is not 64 bytes".to_string()))?;
    let digest = Sha256::digest(message);
    key.verify(&digest, &signature)
        .map_err(|_| SignatureError::Invalid("Ed25519 signature does not verify".to_string()))
}

fn b64_field(jwk: &Value, field: &str) -> Result<Vec<u8>, SignatureError> {
    let text = jwk
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| SignatureError::Invalid(format!("JWK missing {field}")))?;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| SignatureError::Invalid(format!("JWK {field} is not base64url")))
}

/// RFC 7638 thumbprint, base64url without padding.
pub fn thumbprint(jwk: &Value) -> Result<String, String> {
    let kty = jwk
        .get("kty")
        .and_then(Value::as_str)
        .ok_or_else(|| "JWK missing kty".to_string())?;
    let required: &[&str] = match kty {
        "EC" => &["crv", "kty", "x", "y"],
        "OKP" => &["crv", "kty", "x"],
        other => return Err(format!("JWK kty {other} is not supported")),
    };
    let mut object = serde_json::Map::new();
    for field in required {
        let value = jwk
            .get(*field)
            .cloned()
            .ok_or_else(|| format!("JWK missing {field}"))?;
        object.insert((*field).to_string(), value);
    }
    let canonical = canonicalize(&Value::Object(object))?;
    let digest = Sha256::digest(canonical.as_bytes());
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest))
}

fn is_close(record: &Value) -> bool {
    record.get("action_type").and_then(Value::as_str) == Some("lifecycle")
        && record
            .get("action_detail")
            .and_then(|detail| detail.get("event"))
            .and_then(Value::as_str)
            == Some("session_end")
}

fn check_close(record: &Value, hashes: &[String]) -> Result<(), String> {
    if record.get("record_phase").and_then(Value::as_str) != Some("post_execution") {
        return Err("session close record_phase must be post_execution".to_string());
    }
    let claimed = record
        .get("action_detail")
        .and_then(|detail| detail.get("session_hash"))
        .and_then(Value::as_str)
        .ok_or_else(|| "session close has no session_hash".to_string())?;
    if hashes.len() < 2 {
        return Err("session close has no preceding record hashes".to_string());
    }
    let mut concat = Vec::new();
    for hash in &hashes[..hashes.len() - 1] {
        let bytes = hex::decode(hash).map_err(|_| "record hash is not hex".to_string())?;
        concat.extend_from_slice(&bytes);
    }
    let computed = hex::encode(Sha256::digest(&concat));
    if computed != claimed {
        return Err("session_hash does not match the preceding record hashes".to_string());
    }
    Ok(())
}
