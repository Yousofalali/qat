//! Shared hashing, time and canonical-JSON helpers.

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Lowercase hex SHA-256 of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Lowercase hex BLAKE3 of a byte slice.
pub fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Microseconds since the Unix epoch, or `0` if the clock predates it.
pub fn now_us() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_micros() as i64)
        .unwrap_or(0)
}

/// Serialize a JSON value into a canonical byte representation: object keys
/// sorted lexicographically, no insignificant whitespace, array order kept.
///
/// This is the preimage format for signatures in `qat-rsi`. It is deliberately
/// independent of `serde_json`'s map implementation so signatures stay stable
/// if the `preserve_order` feature is ever enabled elsewhere in the workspace.
pub fn canonical_json(value: &Value) -> String {
    let mut output = String::new();
    write_canonical(value, &mut output);
    output
}

fn write_canonical(value: &Value, output: &mut String) {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(true) => output.push_str("true"),
        Value::Bool(false) => output.push_str("false"),
        Value::Number(number) => output.push_str(&number.to_string()),
        Value::String(text) => {
            // `serde_json` emits RFC 8259-compliant escaped JSON strings.
            output.push_str(&Value::String(text.clone()).to_string());
        }
        Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_canonical(item, output);
            }
            output.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            output.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                output.push_str(&Value::String((*key).clone()).to_string());
                output.push(':');
                write_canonical(&map[*key], output);
            }
            output.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_sorts_nested_object_keys() {
        let value = serde_json::json!({
            "z": 1,
            "a": {"y": [3, 2, 1], "b": "x"},
            "m": null,
        });
        assert_eq!(
            canonical_json(&value),
            r#"{"a":{"b":"x","y":[3,2,1]},"m":null,"z":1}"#
        );
    }

    #[test]
    fn hashes_are_lowercase_hex_of_expected_length() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(blake3_hex(b"abc").len(), 64);
        assert!(blake3_hex(b"abc").chars().all(|c| c.is_ascii_hexdigit()));
    }
}
