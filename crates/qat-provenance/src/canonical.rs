//! Canonical JSON, SHA-256 helpers and safe relative path validation.
//!
//! The canonical form is the one used by the QAT ledger: UTF-8, no whitespace,
//! object keys sorted by Unicode code point at every nesting level, numbers in
//! the formatting produced by `serde_json`, and strings escaped with the
//! standard JSON escapes. The Ed25519 signature is computed over the canonical
//! JSON of the manifest with the `signature` field removed.

use serde_json::Value;
use sha2::{Digest, Sha256};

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

/// Lowercase SHA-256 hex digest of arbitrary bytes.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Whether `text` is a full, lowercase, 64-character SHA-256 hex digest.
pub fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate a manifest-relative path before it is ever joined to a root.
///
/// Paths use `/` separators, are relative, contain no `.` or `..` components,
/// no backslash, no NUL, no colon (Windows drive/ADS separator), no empty
/// component and no ASCII control characters.
pub fn validate_relative_path(path: &str) -> Result<(), crate::ProvenanceError> {
    use crate::ProvenanceError;
    let reject = |reason: &'static str| {
        Err(ProvenanceError::UnsafePath {
            path: path.to_string(),
            reason,
        })
    };
    if path.is_empty() {
        return reject("empty path");
    }
    if path.starts_with('/') {
        return reject("absolute path");
    }
    if path.contains('\\') {
        return reject("backslash in path");
    }
    if path.contains('\0') {
        return reject("NUL byte in path");
    }
    for component in path.split('/') {
        if component.is_empty() {
            return reject("empty path component");
        }
        if component == "." || component == ".." {
            return reject("path traversal component");
        }
        if component.contains(':') {
            return reject("colon in path component");
        }
        if component.chars().any(|ch| (ch as u32) < 0x20) {
            return reject("control character in path component");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_sorts_nested_keys_without_whitespace() {
        let value = serde_json::json!({
            "z": 1,
            "a": {"y": [3, {"b": 2, "a": 1}], "x": "line\nbreak"},
        });
        assert_eq!(
            canonical_json(&value),
            r#"{"a":{"x":"line\nbreak","y":[3,{"a":1,"b":2}]},"z":1}"#
        );
    }

    #[test]
    fn canonical_json_escapes_controls_and_quotes() {
        let value = Value::String("quote\" slash\\ tab\t ctrl\u{01} unicode\u{00e9}".to_string());
        assert_eq!(
            canonical_json(&value),
            "\"quote\\\" slash\\\\ tab\\t ctrl\\u0001 unicode\u{00e9}\""
        );
    }

    #[test]
    fn sha256_hex_matches_published_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(is_sha256_hex(&"ab".repeat(32)));
        assert!(!is_sha256_hex(&"AB".repeat(32)));
        assert!(!is_sha256_hex("abc"));
    }

    #[test]
    fn relative_paths_reject_escapes_and_platform_tricks() {
        for good in ["plugin.json", "skills/x/SKILL.md", "commands/review.md"] {
            assert!(
                validate_relative_path(good).is_ok(),
                "{good} should be valid"
            );
        }
        for bad in [
            "",
            "/etc/passwd",
            "../outside",
            "a/../../b",
            "a/./b",
            "a//b",
            "a\\b",
            "C:/windows/x",
            "a:b",
            "a/\u{1}b",
        ] {
            assert!(
                validate_relative_path(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
    }
}
