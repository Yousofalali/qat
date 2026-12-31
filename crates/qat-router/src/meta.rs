//! Helpers for reading optional `*.meta.json` sidecar files.

use serde_json::Value;

pub(crate) fn str_field(meta: &Value, key: &str) -> Option<String> {
    meta.get(key)
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

pub(crate) fn bool_field(meta: &Value, key: &str) -> Option<bool> {
    meta.get(key).and_then(Value::as_bool)
}

pub(crate) fn usize_field(meta: &Value, key: &str) -> Option<usize> {
    meta.get(key)
        .and_then(Value::as_u64)
        .map(|value| value as usize)
}

pub(crate) fn f32_field(meta: &Value, key: &str) -> Option<f32> {
    meta.get(key)
        .and_then(Value::as_f64)
        .map(|value| value as f32)
}

pub(crate) fn i64_field(meta: &Value, key: &str) -> Option<i64> {
    meta.get(key).and_then(Value::as_i64)
}
