//! Canonical JSON and domain-separated digests.
//!
//! The canonical form is deliberately small and auditable: UTF-8, no
//! whitespace, object keys sorted by Unicode code point at every nesting
//! level, arrays in order, `serde_json` number formatting, and standard JSON
//! string escapes. It is **not** claimed to be a complete RFC 8785 / JCS
//! implementation (see `docs/ORACLE.md`).
//!
//! Domain separation: every signature and digest preimage is
//! `domain || "\n" || canonical_json(payload)`.

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Domain for `action_digest`: SHA-256 of the canonical JSON action.
pub const ACTION_DIGEST_DOMAIN: &str = "qat-oracle.action/1";
/// Domain for `context_digest`: SHA-256 of the canonical JSON context.
pub const CONTEXT_DIGEST_DOMAIN: &str = "qat-oracle.context/1";
/// Domain for the signed-request digest copied into an operator response.
pub const REQUEST_DIGEST_DOMAIN: &str = "qat-oracle.request-doc/1";

/// Serialize a JSON value into the canonical form described in the module docs.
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
        Value::String(text) => write_json_string(text, out),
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
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|left, right| left.0.cmp(right.0));
            out.push('{');
            for (index, (key, item)) in entries.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_json_string(key, out);
                out.push(':');
                write_canonical(item, out);
            }
            out.push('}');
        }
    }
}

fn write_json_string(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            control if (control as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

/// Lowercase hex SHA-256 of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// `domain || "\n" || canonical` as raw bytes. This is exactly what request
/// and response Ed25519 signatures cover.
pub fn domain_bytes(domain: &str, canonical: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(domain.len() + 1 + canonical.len());
    bytes.extend_from_slice(domain.as_bytes());
    bytes.push(b'\n');
    bytes.extend_from_slice(canonical.as_bytes());
    bytes
}

/// `"sha256:" + lowercase hex(SHA-256(domain || "\n" || canonical))`.
pub fn domain_digest(domain: &str, canonical: &str) -> String {
    format!("sha256:{}", sha256_hex(&domain_bytes(domain, canonical)))
}

/// Digest of the proposed action: `sha256:` + SHA-256 of
/// `qat-oracle.action/1\n` + canonical JSON action.
pub fn action_digest(action: &Value) -> String {
    domain_digest(ACTION_DIGEST_DOMAIN, &canonical_json(action))
}

/// Digest of the context: `sha256:` + SHA-256 of
/// `qat-oracle.context/1\n` + canonical JSON context.
pub fn context_digest(context: &Value) -> String {
    domain_digest(CONTEXT_DIGEST_DOMAIN, &canonical_json(context))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_keys_at_every_level_and_is_compact() {
        let value = json!({
            "z": [3, {"b": true, "a": null}],
            "a": {"y": 1, "x": "line\nbreak"},
            "m": "é",
        });
        assert_eq!(
            canonical_json(&value),
            r#"{"a":{"x":"line\nbreak","y":1},"m":"é","z":[3,{"a":null,"b":true}]}"#
        );
    }

    #[test]
    fn canonical_json_ignores_object_insertion_order() {
        let mut left = serde_json::Map::new();
        left.insert("b".into(), json!({"d": 4, "c": 3}));
        left.insert("a".into(), json!([2, 1]));
        let mut right = serde_json::Map::new();
        right.insert("a".into(), json!([2, 1]));
        right.insert("b".into(), json!({"c": 3, "d": 4}));
        assert_eq!(
            canonical_json(&Value::Object(left)),
            canonical_json(&Value::Object(right))
        );
    }

    #[test]
    fn action_digest_matches_the_documented_domain_separated_preimage() {
        let action = json!({"tool": "deploy", "target": "bench-os"});
        let canonical = r#"{"target":"bench-os","tool":"deploy"}"#;
        let expected = format!(
            "sha256:{}",
            sha256_hex(format!("qat-oracle.action/1\n{canonical}").as_bytes())
        );
        assert_eq!(action_digest(&action), expected);

        let context = json!({"env": "test"});
        let expected_context = format!(
            "sha256:{}",
            sha256_hex(b"qat-oracle.context/1\n{\"env\":\"test\"}")
        );
        assert_eq!(context_digest(&context), expected_context);
    }

    #[test]
    fn different_domains_separate_identical_payloads() {
        let payload = json!({"same": "bytes"});
        assert_ne!(action_digest(&payload), context_digest(&payload));
    }
}
