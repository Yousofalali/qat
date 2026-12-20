//! A subset JSON Schema validator for `tracekit.event.v2`.
//!
//! Keywords used by that schema: type, properties, additionalProperties,
//! required, const, enum, minimum, maximum, maxLength, minLength, maxItems,
//! minItems, pattern, items, oneOf, propertyNames, if/then, allOf, $ref.
//! `integer` means a number token written without a fraction or exponent.
//! Patterns are full-match. `maxLength` counts Unicode code points.

use crate::json::Value;

const SCHEMA_JSON: &str = include_str!("../schema/tracekit.event.v2.json");

pub fn event_schema() -> Value {
    crate::json::parse(SCHEMA_JSON).expect("embedded event schema is valid JSON")
}

pub fn validate_event(event: &Value) -> Result<(), String> {
    let schema = event_schema();
    validate(event, &schema, &schema)
}

fn validate(instance: &Value, schema: &Value, root: &Value) -> Result<(), String> {
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        let target = resolve(root, reference)?;
        return validate(instance, target, root);
    }
    if let Some(expected) = schema.get("type") {
        if !type_matches(instance, expected) {
            return Err("value has the wrong type".to_string());
        }
    }
    if let Some(constant) = schema.get("const") {
        if !json_equal(instance, constant) {
            return Err("value does not equal the required constant".to_string());
        }
    }
    if let Some(Value::Array(options)) = schema.get("enum") {
        if !options.iter().any(|option| json_equal(instance, option)) {
            return Err("value is not one of the allowed values".to_string());
        }
    }
    if let Some(minimum) = schema.get("minimum").and_then(number_of) {
        if let Some(value) = number_of(instance) {
            if value < minimum {
                return Err("number is below the minimum".to_string());
            }
        }
    }
    if let Some(maximum) = schema.get("maximum").and_then(number_of) {
        if let Some(value) = number_of(instance) {
            if value > maximum {
                return Err("number is above the maximum".to_string());
            }
        }
    }
    if let Value::String(text) = instance {
        let length = text.chars().count() as i64;
        if let Some(max) = schema.get("maxLength").and_then(Value::as_int) {
            if length > max {
                return Err("string is longer than maxLength".to_string());
            }
        }
        if let Some(min) = schema.get("minLength").and_then(Value::as_int) {
            if length < min {
                return Err("string is shorter than minLength".to_string());
            }
        }
        if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
            if !pattern_matches(pattern, text) {
                return Err("string does not match the required pattern".to_string());
            }
        }
    }
    if let Value::Array(items) = instance {
        if let Some(max) = schema.get("maxItems").and_then(Value::as_int) {
            if items.len() as i64 > max {
                return Err("array is longer than maxItems".to_string());
            }
        }
        if let Some(min) = schema.get("minItems").and_then(Value::as_int) {
            if (items.len() as i64) < min {
                return Err("array is shorter than minItems".to_string());
            }
        }
        if let Some(item_schema) = schema.get("items") {
            for item in items {
                validate(item, item_schema, root)?;
            }
        }
    }
    if let Value::Object(entries) = instance {
        if let Some(Value::Array(required)) = schema.get("required") {
            for key in required {
                let key = key.as_str().unwrap_or("");
                if instance.get(key).is_none() {
                    return Err(format!("missing required field {key}"));
                }
            }
        }
        if let Some(Value::Object(properties)) = schema.get("properties") {
            for (key, subschema) in properties {
                if let Some(value) = instance.get(key) {
                    validate(value, subschema, root)?;
                }
            }
        }
        if let Some(additional) = schema.get("additionalProperties") {
            if matches!(additional, Value::Bool(false)) {
                let known: Vec<&str> = schema
                    .get("properties")
                    .and_then(Value::as_object)
                    .map(|properties| properties.iter().map(|(key, _)| key.as_str()).collect())
                    .unwrap_or_default();
                for (key, _) in entries {
                    if !known.iter().any(|known| known == key) {
                        return Err(format!("unexpected field {key}"));
                    }
                }
            } else if !matches!(additional, Value::Bool(true)) {
                for (key, value) in entries {
                    let known = schema
                        .get("properties")
                        .and_then(|properties| properties.get(key))
                        .is_some();
                    if !known {
                        validate(value, additional, root)?;
                    }
                }
            }
        }
        if let Some(names) = schema.get("propertyNames") {
            for (key, _) in entries {
                validate(&Value::String(key.clone()), names, root)?;
            }
        }
    }
    if let Some(Value::Array(options)) = schema.get("oneOf") {
        let matches = options
            .iter()
            .filter(|option| validate(instance, option, root).is_ok())
            .count();
        if matches != 1 {
            return Err("value does not match exactly one allowed shape".to_string());
        }
    }
    if let Some(Value::Array(all)) = schema.get("allOf") {
        for subschema in all {
            validate(instance, subschema, root)?;
        }
    }
    if let Some(condition) = schema.get("if") {
        if validate(instance, condition, root).is_ok() {
            if let Some(then_schema) = schema.get("then") {
                validate(instance, then_schema, root)?;
            }
        }
    }
    Ok(())
}

fn resolve<'a>(root: &'a Value, reference: &str) -> Result<&'a Value, String> {
    let path = reference
        .strip_prefix("#/")
        .ok_or_else(|| format!("unsupported schema reference {reference}"))?;
    let mut current = root;
    for segment in path.split('/') {
        current = current
            .get(segment)
            .ok_or_else(|| format!("schema reference {reference} is missing"))?;
    }
    Ok(current)
}

fn type_matches(instance: &Value, expected: &Value) -> bool {
    match expected {
        Value::String(name) => type_name_matches(instance, name),
        Value::Array(names) => names.iter().any(|name| {
            name.as_str()
                .map(|name| type_name_matches(instance, name))
                .unwrap_or(false)
        }),
        _ => false,
    }
}

fn type_name_matches(instance: &Value, name: &str) -> bool {
    match name {
        "object" => matches!(instance, Value::Object(_)),
        "array" => matches!(instance, Value::Array(_)),
        "string" => matches!(instance, Value::String(_)),
        "boolean" => matches!(instance, Value::Bool(_)),
        "null" => matches!(instance, Value::Null),
        "number" => matches!(instance, Value::Number(_)),
        "integer" => matches!(instance, Value::Number(number) if number.int_token),
        _ => false,
    }
}

fn number_of(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => Some(number.value),
        _ => None,
    }
}

fn json_equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(a), Value::Bool(b)) => a == b,
        (Value::Number(a), Value::Number(b)) => a.value == b.value,
        (Value::String(a), Value::String(b)) => a == b,
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| json_equal(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter().all(|(key, value)| {
                    b.iter()
                        .find(|(other, _)| other == key)
                        .map(|(_, other)| json_equal(value, other))
                        .unwrap_or(false)
                })
        }
        _ => false,
    }
}

/// Full-match of the patterns that appear in the event schema.
fn pattern_matches(pattern: &str, text: &str) -> bool {
    match pattern {
        "^[0-9a-f]+$" => !text.is_empty() && text.bytes().all(is_lower_hex),
        "^[0-9a-f]{16}$" => text.len() == 16 && text.bytes().all(is_lower_hex),
        "^[0-9a-f]{32}$" => text.len() == 32 && text.bytes().all(is_lower_hex),
        "^[0-9a-f]{64}$" => text.len() == 64 && text.bytes().all(is_lower_hex),
        "^[A-Za-z0-9+/]+={0,2}$" => base64_pattern(text),
        "^[A-Za-z0-9._-]+@[A-Za-z0-9._+-]+$" => email_pattern(text),
        "^[A-Za-z0-9._:-]+$" => {
            !text.is_empty()
                && text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        }
        "^[PL]-[0-9a-f]{32}$" => {
            text.len() == 34
                && (text.starts_with("P-") || text.starts_with("L-"))
                && text.as_bytes()[2..].iter().all(|b| is_lower_hex(*b))
        }
        "^[a-z0-9-]+$" => {
            !text.is_empty()
                && text
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        }
        "^[a-z][a-z0-9_.-]*$" => {
            let mut bytes = text.bytes();
            matches!(bytes.next(), Some(b'a'..=b'z'))
                && bytes.all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
                })
        }
        "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d{6}Z$" => timestamp_pattern(text),
        "^ed25519:[0-9a-f]{16}$" => {
            text.len() == 24
                && text.starts_with("ed25519:")
                && text.as_bytes()[8..].iter().all(|b| is_lower_hex(*b))
        }
        "^hmac-sha256:[0-9a-f]{64}$" => {
            text.len() == 76
                && text.starts_with("hmac-sha256:")
                && text.as_bytes()[12..].iter().all(|b| is_lower_hex(*b))
        }
        "^sha256:[0-9a-f]{64}$" => {
            text.len() == 71
                && text.starts_with("sha256:")
                && text.as_bytes()[7..].iter().all(|b| is_lower_hex(*b))
        }
        _ => false,
    }
}

fn is_lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

fn base64_pattern(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let pad = bytes.iter().rev().take_while(|b| **b == b'=').count();
    if pad > 2 {
        return false;
    }
    let body = &bytes[..bytes.len() - pad];
    !body.is_empty()
        && body
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
}

fn email_pattern(text: &str) -> bool {
    let Some((left, right)) = text.split_once('@') else {
        return false;
    };
    let left_ok = !left.is_empty()
        && left
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    let right_ok = !right.is_empty()
        && right
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
    left_ok && right_ok && !right.contains('@')
}

fn timestamp_pattern(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 27 {
        return false;
    }
    let digit = |index: usize| bytes[index].is_ascii_digit();
    (0..4).all(digit)
        && bytes[4] == b'-'
        && digit(5)
        && digit(6)
        && bytes[7] == b'-'
        && digit(8)
        && digit(9)
        && bytes[10] == b'T'
        && digit(11)
        && digit(12)
        && bytes[13] == b':'
        && digit(14)
        && digit(15)
        && bytes[16] == b':'
        && digit(17)
        && digit(18)
        && bytes[19] == b'.'
        && (20..26).all(digit)
        && bytes[26] == b'Z'
}
