//! One hiding commitment scheme for QAT selective disclosure.
//!
//! A commitment is a domain-separated BLAKE3 hash of a fresh 32-byte salt and
//! the canonical JSON of the committed value. The salt is the hiding secret:
//! it is revealed only when the holder opens that commitment.
//!
//! # Properties
//!
//! * **Hiding.** The salt is 32 bytes from the operating system CSPRNG and is
//!   not derived from the value. An observer who sees the commitment and not
//!   the salt cannot confirm a guess of the value by hashing candidates,
//!   including when the value has very little entropy. This is a
//!   computational claim about BLAKE3 with a secret 256-bit salt, not an
//!   information-theoretic one, and it holds only while the salt stays secret.
//! * **Binding.** Opening one commitment to two different `(salt, value)`
//!   pairs requires a BLAKE3 collision. The domain string and the canonical
//!   descriptor are part of the preimage, so a commitment to one path or
//!   record index cannot be replayed as a commitment to another.
//!
//! Publishing the salt destroys hiding for low-entropy values. Callers must
//! not put the salt of an unopened commitment into a document they share.

use serde_json::{json, Value};

/// Scheme identifier written into receipts and redacted projections.
pub const SCHEME: &str = "qat-hide-commit/1";
/// Domain separator for a whole-record commitment.
pub const RECORD_DOMAIN: &[u8] = b"qat-hide-commit/1/record";
/// Domain separator for a single JSON field commitment.
pub const FIELD_DOMAIN: &[u8] = b"qat-hide-commit/1/field";
/// Salt length in bytes.
pub const SALT_LEN: usize = 32;

/// Canonical JSON: compact, object keys sorted by Unicode code point, arrays
/// in order. Matches the Sijill canonical form for the values this scheme
/// commits to.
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

fn commit(domain: &[u8], salt: &[u8; SALT_LEN], descriptor: &Value) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&[0u8]);
    hasher.update(salt);
    hasher.update(&[0u8]);
    hasher.update(canonical_json(descriptor).as_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

/// Commit to one Sijill record.
///
/// Preimage: `domain || 0x00 || salt || 0x00 || canonical_json({index, record_type, record})`.
pub fn commit_record(
    salt: &[u8; SALT_LEN],
    index: u64,
    record_type: &str,
    record: &Value,
) -> String {
    commit(
        RECORD_DOMAIN,
        salt,
        &json!({
            "index": index,
            "record_type": record_type,
            "record": record,
        }),
    )
}

/// Commit to one JSON field.
///
/// Preimage: `domain || 0x00 || salt || 0x00 || canonical_json({path, value})`.
/// `path` is the RFC 6901 JSON Pointer of the field.
pub fn commit_field(salt: &[u8; SALT_LEN], path: &str, value: &Value) -> String {
    commit(FIELD_DOMAIN, salt, &json!({ "path": path, "value": value }))
}

/// Fresh salt from the operating system CSPRNG.
pub fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut salt);
    salt
}

/// Decode a 32-byte salt from 64 hex characters.
pub fn parse_salt(hex_salt: &str) -> Result<[u8; SALT_LEN], String> {
    let bytes = hex::decode(hex_salt.trim()).map_err(|error| error.to_string())?;
    if bytes.len() != SALT_LEN {
        return Err("salt must be 32 bytes (64 hex characters)".to_string());
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&bytes);
    Ok(salt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn binding_changes_when_value_path_or_salt_changes() {
        let salt = [7u8; 32];
        let other = [8u8; 32];
        let a = commit_field(&salt, "/label", &json!("allow"));
        let b = commit_field(&salt, "/label", &json!("deny"));
        let c = commit_field(&salt, "/other", &json!("allow"));
        let d = commit_field(&other, "/label", &json!("allow"));
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
        assert_eq!(a, commit_field(&salt, "/label", &json!("allow")));
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn record_commitment_binds_index_and_type() {
        let salt = [3u8; 32];
        let record = json!({"kind": "host", "evidence": "observed"});
        let a = commit_record(&salt, 0, "node", &record);
        assert_ne!(a, commit_record(&salt, 1, "node", &record));
        assert_ne!(a, commit_record(&salt, 0, "edge", &record));
        assert_ne!(
            a,
            commit_record(&salt, 0, "node", &json!({"kind": "service"}))
        );
    }

    #[test]
    fn hidden_salt_blocks_guessing_a_one_bit_value() {
        let salt = random_salt();
        let commitment = commit_field(&salt, "/flag", &json!(true));
        // The attacker knows the scheme, the path, and both candidate values,
        // but not the salt. Trying the candidates with any salt they invent
        // must not reproduce the commitment.
        for guess_salt in [[0u8; 32], [1u8; 32], [0xffu8; 32], random_salt()] {
            assert_ne!(commit_field(&guess_salt, "/flag", &json!(true)), commitment);
            assert_ne!(
                commit_field(&guess_salt, "/flag", &json!(false)),
                commitment
            );
        }
        // With the salt, the opening is checkable and the wrong value fails.
        assert_eq!(commit_field(&salt, "/flag", &json!(true)), commitment);
        assert_ne!(commit_field(&salt, "/flag", &json!(false)), commitment);
    }

    #[test]
    fn published_salt_lets_a_low_entropy_value_be_guessed() {
        // Documents the failure mode this scheme is designed to avoid: once
        // the salt is public, both candidates can be hashed and compared.
        let salt = [9u8; 32];
        let commitment = commit_field(&salt, "/verdict", &json!("deny"));
        let guessed = ["allow", "deny", "review"]
            .into_iter()
            .find(|candidate| commit_field(&salt, "/verdict", &json!(candidate)) == commitment);
        assert_eq!(guessed, Some("deny"));
    }
}
