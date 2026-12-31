//! Small shared helpers: timestamps, digests and bounded text handling.

use chrono::{SecondsFormat, TimeZone, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

use qat_core_lib::ledger::canonical_json;

use crate::error::StrikeError;

/// Current wall-clock time as Unix microseconds.
pub(crate) fn now_us() -> i64 {
    Utc::now().timestamp_micros()
}

/// Render Unix microseconds as an RFC 3339 UTC timestamp with microsecond
/// precision. Out-of-range values are clamped to the Unix epoch so rendering
/// can never panic.
pub(crate) fn format_utc(us: i64) -> String {
    Utc.timestamp_micros(us)
        .single()
        .map(|stamp| stamp.to_rfc3339_opts(SecondsFormat::Micros, true))
        .unwrap_or_else(|| "1970-01-01T00:00:00.000000Z".to_string())
}

/// Lowercase hexadecimal SHA-256 of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Lowercase hexadecimal BLAKE3 of `bytes`.
pub(crate) fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Canonical JSON text for any serializable value.
pub(crate) fn canonical_json_of<T: serde::Serialize>(value: &T) -> Result<String, StrikeError> {
    let as_value = serde_json::to_value(value)?;
    Ok(canonical_json(&as_value))
}

/// SHA-256 over the canonical JSON encoding of a serializable value. This is
/// the digest attached to strike bus events and ledger attributes.
pub(crate) fn canonical_sha256<T: serde::Serialize>(value: &T) -> Result<String, StrikeError> {
    Ok(sha256_hex(canonical_json_of(value)?.as_bytes()))
}

/// Cryptographically random lowercase hexadecimal string of `bytes` bytes.
pub(crate) fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buffer);
    hex::encode(buffer)
}

/// Truncate to at most `max_chars` Unicode scalar values, appending an
/// ellipsis when content was dropped.
pub(crate) fn truncate_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut chars = text.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        // Both the content and the ellipsis stay within the limit.
        let mut shortened: String = collected
            .chars()
            .take(max_chars.saturating_sub(1))
            .collect();
        shortened.push('…');
        shortened
    } else {
        collected
    }
}

/// Collapse control characters and repeated whitespace into single spaces and
/// cap the result to `max_chars` characters. Used for banners, titles and
/// operator-supplied identifiers before they reach events or ledger records.
pub(crate) fn one_line(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut last_was_space = false;
    for ch in text.chars() {
        let normalized = if ch.is_control() || ch.is_whitespace() {
            ' '
        } else {
            ch
        };
        if normalized == ' ' {
            if last_was_space || out.is_empty() {
                continue;
            }
            last_was_space = true;
        } else {
            last_was_space = false;
        }
        out.push(normalized);
    }
    truncate_chars(out.trim_end(), max_chars)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_digest_is_stable() {
        let first = serde_json::json!({"b": 1, "a": [2, 3]});
        let second = serde_json::json!({"a": [2, 3], "b": 1});
        assert_eq!(
            canonical_sha256(&first).expect("hash first"),
            canonical_sha256(&second).expect("hash second")
        );
        assert_eq!(canonical_sha256(&first).expect("hash").len(), 64);
    }

    #[test]
    fn text_helpers_are_bounded() {
        assert_eq!(one_line("a\n\tb   c", 20), "a b c");
        assert_eq!(truncate_chars("abcdef", 4).chars().count(), 4);
        assert_eq!(truncate_chars("abc", 4), "abc");
        assert_eq!(truncate_chars("abc", 0), "");
        assert_eq!(random_hex(8).len(), 16);
        assert_eq!(format_utc(0), "1970-01-01T00:00:00.000000Z");
    }
}
