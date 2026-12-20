//! Deterministic canonical JSON used as the Ed25519 signing preimage.
//!
//! The encoding is compact, UTF-8, keys sorted lexicographically at every
//! object level, and matches `qat_brain::canonical_json` (the same encoding
//! the T0 decision hash and `qat capsule` use). Keeping a local copy makes the
//! quorum crate self-contained: a verifier only needs this file's rules and
//! `ed25519-dalek`.

use serde_json::Value;

/// Serialize `value` as deterministic canonical JSON (sorted keys, no
/// insignificant whitespace).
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

#[cfg(test)]
mod tests {
    use super::canonical_json;
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_keys_and_escapes_strings() {
        let value = json!({"b": [1, 2, {"z": true, "a": null}], "a": "x\ny"});
        assert_eq!(
            canonical_json(&value),
            r#"{"a":"x\ny","b":[1,2,{"a":null,"z":true}]}"#
        );
    }

    #[test]
    fn canonical_json_is_independent_of_object_insertion_order() {
        let left = json!({"verdict": "allow", "issued_at": 5, "verifier_id": "T0"});
        let right = json!({"verifier_id": "T0", "issued_at": 5, "verdict": "allow"});
        assert_eq!(canonical_json(&left), canonical_json(&right));
        assert_eq!(
            canonical_json(&left),
            r#"{"issued_at":5,"verdict":"allow","verifier_id":"T0"}"#
        );
    }
}
