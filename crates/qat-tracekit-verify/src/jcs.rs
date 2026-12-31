//! RFC 8785 JSON Canonicalization Scheme.
//!
//! Object keys are sorted by UTF-16 code units. Numbers use ECMAScript
//! `NumberToString`. Strings use the minimal JSON escapes.

use crate::json::Value;

/// Canonical JSON text of `value`.
pub fn canonicalize(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(&es_number(number.value)),
        Value::String(text) => write_string(text, out),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(entries) => {
            let mut ordered: Vec<&(String, Value)> = entries.iter().collect();
            ordered.sort_by(|left, right| utf16_cmp(&left.0, &right.0));
            out.push('{');
            for (index, (key, item)) in ordered.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(item, out);
            }
            out.push('}');
        }
    }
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
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// ECMAScript `NumberToString` for a finite IEEE-754 value, which is what
/// RFC 8785 requires. `-0` serializes as `0`.
pub fn es_number(value: f64) -> String {
    if value == 0.0 {
        return "0".to_string();
    }
    let negative = value.is_sign_negative();
    let value = value.abs();
    let (digits, n) = shortest_digits(value);
    let k = digits.len() as i32;
    let mut body = if k <= n && n <= 21 {
        let mut text = digits.clone();
        text.push_str(&"0".repeat((n - k) as usize));
        text
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        format!("{}.{}", &digits[..split], &digits[split..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{}", "0".repeat((-n) as usize), digits)
    } else {
        let exponent = n - 1;
        let mantissa = if digits.len() == 1 {
            digits.clone()
        } else {
            format!("{}.{}", &digits[..1], &digits[1..])
        };
        if exponent >= 0 {
            format!("{mantissa}e+{exponent}")
        } else {
            format!("{mantissa}e{exponent}")
        }
    };
    if negative {
        body.insert(0, '-');
    }
    body
}

/// Shortest round-trip digits of a positive finite `value`, and `n` such that
/// the value equals `digits * 10^(n - digits.len())` with no trailing zero
/// required by the ECMAScript rule that `s` is not divisible by 10... the
/// caller strips by construction of the shortest form.
fn shortest_digits(value: f64) -> (String, i32) {
    // Try increasing precision until the decimal round-trips, then strip.
    for precision in 1..=17 {
        let rendered = format!("{:.*e}", precision - 1, value);
        let parsed: f64 = rendered.parse().unwrap_or(f64::NAN);
        if parsed == value {
            return split_scientific(&rendered);
        }
    }
    split_scientific(&format!("{:.16e}", value))
}

fn split_scientific(rendered: &str) -> (String, i32) {
    // rendered like "1.234e21" or "1e-7" from Rust's `e` format (no '+').
    let (mantissa, exponent) = rendered.split_once('e').expect("scientific form");
    let exp: i32 = exponent.parse().expect("exponent");
    let mut digits: String = mantissa.chars().filter(|ch| *ch != '.').collect();
    while digits.starts_with('0') && digits.len() > 1 {
        digits.remove(0);
    }
    while digits.ends_with('0') && digits.len() > 1 {
        digits.pop();
    }
    // n is the position of the decimal point relative to the digit string:
    // value = 0.digits * 10^n, equivalently digits * 10^(n - k).
    // Rust `e` form is d.ddd e EXP, so the leading digit is 10^EXP, and
    // n = EXP + 1.
    (digits, exp + 1)
}
