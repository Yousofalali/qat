//! RFC 8785 canonical JSON for Agent Audit Trail records.
//!
//! Numbers outside the draft's JCS profile are rejected rather than coerced:
//! non-integers, negative zero written as a non-integer, and integers outside
//! ±(2^53 − 1).

use serde_json::Value;

const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

/// Canonical JSON text, or an error when a number is outside the profile.
pub fn canonicalize(value: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out)
}

fn write_value(value: &Value, out: &mut String) -> Result<(), String> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(&es_integer(number)?),
        Value::String(text) => write_string(text, out),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(entries) => {
            let mut keys: Vec<&String> = entries.keys().collect();
            keys.sort_by(|left, right| utf16_cmp(left, right));
            out.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(&entries[*key], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn es_integer(number: &serde_json::Number) -> Result<String, String> {
    let Some(value) = number.as_f64() else {
        return Err("number is not a finite IEEE-754 value".to_string());
    };
    if !value.is_finite() {
        return Err("non-finite number".to_string());
    }
    if value == 0.0 && value.is_sign_negative() {
        return Err("negative zero is outside the JCS numeric profile".to_string());
    }
    if value.fract() != 0.0 || value.abs() > MAX_SAFE {
        return Err("number is outside the JCS numeric profile".to_string());
    }
    Ok(format!("{}", value as i64))
}

fn utf16_cmp(left: &str, right: &str) -> std::cmp::Ordering {
    let mut left_units = left.encode_utf16();
    let mut right_units = right.encode_utf16();
    loop {
        match (left_units.next(), right_units.next()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(a), Some(b)) => match a.cmp(&b) {
                std::cmp::Ordering::Equal => continue,
                other => return other,
            },
        }
    }
}

fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}
