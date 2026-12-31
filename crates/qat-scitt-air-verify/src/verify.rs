//! Section 5.8 verification, plus the Section 5.7 link from each record to
//! the preceding chain hash and the Section 6.1 requirement that CWT `sub`
//! is present and equals the header `agent_id`.

use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

use crate::cbor::{decode, encode_sig_structure, map_get, Value};

#[derive(Debug, Clone)]
pub struct Report {
    /// `valid`, `invalid`, or `malformed`.
    pub verdict: String,
    pub detail: String,
    pub agent_id: Option<String>,
    pub records: usize,
}

struct Record {
    agent_id: String,
    sequence: u64,
    timestamp_ms: u64,
    chain_hash: Vec<u8>,
    prev_chain_hash: Vec<u8>,
}

/// Verify one corpus-style case: predecessor records, then candidate records.
/// `issuer` is the uncompressed SEC1 public key, 65 bytes starting with 0x04.
pub fn verify_case(predecessors: &[Vec<u8>], candidates: &[Vec<u8>], issuer: &[u8]) -> Report {
    if candidates.is_empty() {
        return report("malformed", "case has no candidate record", None, 0);
    }
    let mut chain = Vec::new();
    for (index, bytes) in predecessors.iter().chain(candidates.iter()).enumerate() {
        match read_record(bytes, issuer) {
            Ok(record) => chain.push(record),
            Err((verdict, detail)) => {
                return report(&verdict, &format!("record {index}: {detail}"), None, index);
            }
        }
    }
    if let Err(detail) = check_chain(&chain) {
        return report(
            "invalid",
            &detail,
            chain.last().map(|r| r.agent_id.clone()),
            chain.len(),
        );
    }
    report(
        "valid",
        "COSE signatures, content hashes, chain hashes, and sequence verify",
        chain.last().map(|record| record.agent_id.clone()),
        chain.len(),
    )
}

fn check_chain(chain: &[Record]) -> Result<(), String> {
    for (index, record) in chain.iter().enumerate() {
        if index == 0 {
            if record.sequence != 0 {
                return Err(format!(
                    "sequence-gap: first sequence is {}",
                    record.sequence
                ));
            }
            if record.prev_chain_hash != vec![0u8; 32] {
                return Err(
                    "prev-chain-hash-mismatch: genesis prev_chain_hash is not zero".to_string(),
                );
            }
            continue;
        }
        let previous = &chain[index - 1];
        if record.agent_id != previous.agent_id {
            return Err("agent_id changes inside one chain".to_string());
        }
        if record.sequence != previous.sequence + 1 {
            if record.sequence == previous.sequence {
                return Err(
                    "chain-position-equivocation: two records claim the same sequence".to_string(),
                );
            }
            return Err(format!(
                "sequence-gap: sequence {} does not follow {}",
                record.sequence, previous.sequence
            ));
        }
        if record.prev_chain_hash != previous.chain_hash {
            return Err(
                "prev-chain-hash-mismatch: prev_chain_hash does not equal the preceding chain_hash"
                    .to_string(),
            );
        }
        if record.timestamp_ms < previous.timestamp_ms {
            return Err(
                "timestamp-regression: action_timestamp_ms is earlier than the preceding record"
                    .to_string(),
            );
        }
    }
    Ok(())
}

fn read_record(bytes: &[u8], issuer: &[u8]) -> Result<Record, (String, String)> {
    let value = decode(bytes).map_err(|detail| ("malformed".to_string(), detail))?;
    let Value::Tag(18, inner) = value else {
        return Err((
            "malformed".to_string(),
            "record is not tagged COSE_Sign1".to_string(),
        ));
    };
    let Value::Array(items) = *inner else {
        return Err((
            "malformed".to_string(),
            "COSE_Sign1 is not an array".to_string(),
        ));
    };
    if items.len() != 4 {
        return Err((
            "malformed".to_string(),
            "COSE_Sign1 does not have four elements".to_string(),
        ));
    }
    let Value::Bytes(protected) = &items[0] else {
        return Err((
            "malformed".to_string(),
            "protected header is not a byte string".to_string(),
        ));
    };
    let Value::Bytes(payload) = &items[2] else {
        return Err((
            "malformed".to_string(),
            "payload is not a byte string".to_string(),
        ));
    };
    let Value::Bytes(signature) = &items[3] else {
        return Err((
            "malformed".to_string(),
            "signature is not a byte string".to_string(),
        ));
    };
    let header = decode(protected).map_err(|detail| ("malformed".to_string(), detail))?;
    let Value::Map(header) = header else {
        return Err((
            "malformed".to_string(),
            "protected header is not a map".to_string(),
        ));
    };
    match map_get(&header, &Value::Uint(1)) {
        Some(Value::Nint(-7)) => {}
        _ => {
            return Err((
                "malformed".to_string(),
                "cose-malformed: alg is not ES256".to_string(),
            ))
        }
    }
    match map_get(&header, &Value::Uint(4)) {
        Some(Value::Bytes(kid)) if !kid.is_empty() => {}
        _ => {
            return Err((
                "malformed".to_string(),
                "cose-malformed: kid is missing".to_string(),
            ))
        }
    }
    let claims = match map_get(&header, &Value::Uint(15)) {
        Some(Value::Map(claims)) => claims,
        _ => {
            return Err((
                "malformed".to_string(),
                "cose-malformed: CWT claims are missing".to_string(),
            ))
        }
    };
    let Some(iss) = map_get(claims, &Value::Uint(1)).and_then(text) else {
        return Err((
            "malformed".to_string(),
            "cose-malformed: CWT iss is missing".to_string(),
        ));
    };
    let Some(sub) = map_get(claims, &Value::Uint(2)).and_then(text) else {
        return Err((
            "malformed".to_string(),
            "cose-malformed: CWT sub is missing".to_string(),
        ));
    };
    let agent_id = map_get(&header, &Value::Text("agent_id".to_string()))
        .and_then(text)
        .ok_or_else(|| ("malformed".to_string(), "agent_id is missing".to_string()))?;
    if agent_id != sub {
        return Err((
            "invalid".to_string(),
            "header agent_id does not equal CWT sub".to_string(),
        ));
    }
    let content_hash = bytes_field(&header, "content_hash")?;
    let prev_chain_hash = bytes_field(&header, "prev_chain_hash")?;
    let chain_hash = bytes_field(&header, "chain_hash")?;
    let sequence = uint_field(&header, "sequence_number")?;
    let timestamp_ms = uint_field(&header, "action_timestamp_ms")?;
    if content_hash.len() != 32 || prev_chain_hash.len() != 32 || chain_hash.len() != 32 {
        return Err((
            "malformed".to_string(),
            "a chain hash is not 32 bytes".to_string(),
        ));
    }

    let computed_content = Sha256::digest(payload);
    if computed_content.as_slice() != content_hash.as_slice() {
        return Err(("invalid".to_string(), "content-hash-mismatch".to_string()));
    }
    let computed_chain = chain_digest(&content_hash, &prev_chain_hash, timestamp_ms, &agent_id);
    if computed_chain != chain_hash {
        return Err(("invalid".to_string(), "chain-hash-mismatch".to_string()));
    }

    let payload_json: Json = serde_json::from_slice(payload)
        .map_err(|_| ("malformed".to_string(), "payload is not JSON".to_string()))?;
    if let Some(payload_time) = payload_json
        .get("action_timestamp_ms")
        .and_then(Json::as_u64)
    {
        if payload_time != timestamp_ms {
            return Err((
                "invalid".to_string(),
                "header-payload-disagree: action_timestamp_ms differs between header and payload"
                    .to_string(),
            ));
        }
    }
    if let Some(payload_agent) = payload_json.get("agent_id").and_then(Json::as_str) {
        if payload_agent != agent_id {
            return Err((
                "invalid".to_string(),
                "header-payload-disagree: agent_id differs between header and payload".to_string(),
            ));
        }
    }
    match payload_json.get("operator_id").and_then(Json::as_str) {
        Some(operator_id) if operator_id == iss => {}
        Some(_) => {
            return Err((
                "invalid".to_string(),
                "header-payload-disagree: CWT iss differs from payload operator_id".to_string(),
            ))
        }
        None => {
            return Err((
                "malformed".to_string(),
                "payload operator_id is missing".to_string(),
            ))
        }
    }

    let key = VerifyingKey::from_sec1_bytes(issuer).map_err(|_| {
        (
            "malformed".to_string(),
            "issuer public key is invalid".to_string(),
        )
    })?;
    let signature = Signature::from_slice(signature).map_err(|_| {
        (
            "malformed".to_string(),
            "signature is not 64 bytes".to_string(),
        )
    })?;
    let signed = encode_sig_structure(protected, payload);
    key.verify(&signed, &signature)
        .map_err(|_| ("invalid".to_string(), "signature-invalid".to_string()))?;

    Ok(Record {
        agent_id,
        sequence,
        timestamp_ms,
        chain_hash,
        prev_chain_hash,
    })
}

fn chain_digest(content: &[u8], prev: &[u8], timestamp_ms: u64, agent_id: &str) -> Vec<u8> {
    let agent = agent_id.as_bytes();
    let mut input = Vec::with_capacity(76 + agent.len());
    input.extend_from_slice(content);
    input.extend_from_slice(prev);
    input.extend_from_slice(&timestamp_ms.to_be_bytes());
    input.extend_from_slice(&(agent.len() as u32).to_be_bytes());
    input.extend_from_slice(agent);
    Sha256::digest(&input).to_vec()
}

fn bytes_field(header: &[(Value, Value)], name: &str) -> Result<Vec<u8>, (String, String)> {
    match map_get(header, &Value::Text(name.to_string())) {
        Some(Value::Bytes(bytes)) => Ok(bytes.clone()),
        _ => Err(("malformed".to_string(), format!("{name} is missing"))),
    }
}

fn uint_field(header: &[(Value, Value)], name: &str) -> Result<u64, (String, String)> {
    match map_get(header, &Value::Text(name.to_string())) {
        Some(Value::Uint(value)) => Ok(*value),
        _ => Err(("malformed".to_string(), format!("{name} is missing"))),
    }
}

fn text(value: &Value) -> Option<String> {
    match value {
        Value::Text(text) => Some(text.clone()),
        _ => None,
    }
}

fn report(verdict: &str, detail: &str, agent_id: Option<String>, records: usize) -> Report {
    Report {
        verdict: verdict.to_string(),
        detail: detail.to_string(),
        agent_id,
        records,
    }
}
