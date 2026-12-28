//! Canonical value encoding v1 and domain-separated digests.
//!
//! # Why a binary encoding instead of canonical JSON
//!
//! JSON lets the same value be written in more than one way: object key order,
//! insignificant whitespace, `\u` escape spellings, `1` versus `1.0`, and NFC
//! versus NFD strings. An approval digest must map every value to exactly one
//! byte string. Instead of canonicalizing JSON *text*, this crate encodes
//! parsed values with a small length-prefixed binary grammar:
//!
//! ```text
//! value  := null | false | true | int | string | array | object
//! null   := 0x00
//! false  := 0x01
//! true   := 0x02
//! int    := 0x03 || i64_be                       ; 8 bytes, two's complement, big-endian
//! string := 0x04 || u64_be(n) || utf8(n bytes)    ; NFC-normalized
//! array  := 0x05 || u64_be(count) || value*count  ; order preserved
//! object := 0x06 || u64_be(count) || entry*count
//! entry  := u64_be(k) || utf8(k bytes) || value   ; keys NFC, unique, ascending by key bytes
//! ```
//!
//! All lengths and counts are unsigned 64-bit big-endian integers. Type tags
//! make the grammar unambiguous, object keys are sorted by the bytewise
//! lexicographic order of their NFC-normalized UTF-8 encoding (the same as
//! Unicode code point order), and duplicate keys are rejected, so distinct
//! canonical values always produce distinct encodings.
//!
//! # Converting JSON values
//!
//! [`canonical_encode`] converts a [`serde_json::Value`] before encoding:
//!
//! * strings and object keys are normalized to Unicode NFC, so `"é"` (U+00E9)
//!   and `"e\u{0301}"` (U+0065 U+0301) encode identically;
//! * object keys that become equal after NFC normalization are rejected rather
//!   than merged;
//! * numbers must be JSON integers in the signed 64-bit range. Any number with
//!   a fraction or exponent (`1.0`, `1e2`, `0.5`) or outside `i64` is rejected
//!   instead of being rounded or reformatted;
//! * nesting deeper than [`MAX_JSON_DEPTH`](crate::MAX_JSON_DEPTH) levels is
//!   rejected.
//!
//! # Domain separation
//!
//! Every digest preimage is `ASCII(domain) || 0x0A || payload`. Domain labels
//! are fixed constants ([`crate::ARGUMENTS_DIGEST_DOMAIN`],
//! [`crate::APPROVAL_DIGEST_DOMAIN`], ...), so a value digested for one role
//! cannot be passed off as a digest for another.

use std::collections::BTreeMap;

use serde_json::Value;
use unicode_normalization::UnicodeNormalization;

use crate::digest::Digest;
use crate::error::ApprovalError;
use crate::limits::MAX_JSON_DEPTH;

const TAG_NULL: u8 = 0x00;
const TAG_FALSE: u8 = 0x01;
const TAG_TRUE: u8 = 0x02;
const TAG_INT: u8 = 0x03;
const TAG_STRING: u8 = 0x04;
const TAG_ARRAY: u8 = 0x05;
const TAG_OBJECT: u8 = 0x06;

/// Normalize text to Unicode NFC.
pub(crate) fn nfc(text: &str) -> String {
    text.nfc().collect()
}

/// A value that satisfies the canonical-encoding invariants: strings and keys
/// are NFC-normalized, object keys are unique, and integers fit in `i64`.
///
/// The inner representation is private on purpose so the invariants cannot be
/// broken from outside this module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CValue {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<CValue>),
    Object(BTreeMap<String, CValue>),
}

impl CValue {
    /// Build a string value, normalizing to NFC.
    pub(crate) fn text(text: &str) -> Self {
        Self::Str(nfc(text))
    }

    /// Convert a JSON value into canonical form.
    ///
    /// `field` names the caller's field for diagnostics. Errors carry the
    /// JSON path of the offending value (for example `$["items"][2]`).
    pub(crate) fn from_json(field: &'static str, value: &Value) -> Result<Self, ApprovalError> {
        let mut path: Vec<String> = Vec::new();
        walk(field, value, &mut path, 0)
    }

    /// Encode this value with the canonical value encoding v1.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Null => out.push(TAG_NULL),
            Self::Bool(false) => out.push(TAG_FALSE),
            Self::Bool(true) => out.push(TAG_TRUE),
            Self::Int(value) => {
                out.push(TAG_INT);
                out.extend_from_slice(&value.to_be_bytes());
            }
            Self::Str(text) => {
                out.push(TAG_STRING);
                out.extend_from_slice(&(text.len() as u64).to_be_bytes());
                out.extend_from_slice(text.as_bytes());
            }
            Self::Array(items) => {
                out.push(TAG_ARRAY);
                out.extend_from_slice(&(items.len() as u64).to_be_bytes());
                for item in items {
                    item.encode_into(out);
                }
            }
            Self::Object(map) => {
                // BTreeMap iterates keys in ascending byte order of the UTF-8
                // key, and its keys are NFC-normalized and unique by construction.
                out.push(TAG_OBJECT);
                out.extend_from_slice(&(map.len() as u64).to_be_bytes());
                for (key, item) in map {
                    out.extend_from_slice(&(key.len() as u64).to_be_bytes());
                    out.extend_from_slice(key.as_bytes());
                    item.encode_into(out);
                }
            }
        }
    }
}

fn render_path(segments: &[String]) -> String {
    let mut out = String::from("$");
    for segment in segments {
        out.push_str(segment);
    }
    out
}

fn is_within_depth(depth: usize) -> bool {
    depth <= MAX_JSON_DEPTH
}

fn walk(
    field: &'static str,
    value: &Value,
    path: &mut Vec<String>,
    depth: usize,
) -> Result<CValue, ApprovalError> {
    if !is_within_depth(depth) {
        return Err(ApprovalError::InvalidValue {
            field,
            path: render_path(path),
            reason: format!("nesting depth exceeds the limit of {MAX_JSON_DEPTH}"),
        });
    }
    match value {
        Value::Null => Ok(CValue::Null),
        Value::Bool(flag) => Ok(CValue::Bool(*flag)),
        Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                Ok(CValue::Int(integer))
            } else if number.is_f64() {
                Err(ApprovalError::NonIntegerNumber {
                    field,
                    path: render_path(path),
                })
            } else {
                Err(ApprovalError::InvalidValue {
                    field,
                    path: render_path(path),
                    reason: format!("integer {number} is outside the signed 64-bit range"),
                })
            }
        }
        Value::String(text) => Ok(CValue::Str(nfc(text))),
        Value::Array(items) => {
            let mut converted = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                path.push(format!("[{index}]"));
                let child = walk(field, item, path, depth + 1);
                path.pop();
                converted.push(child?);
            }
            Ok(CValue::Array(converted))
        }
        Value::Object(map) => {
            let mut converted = BTreeMap::new();
            for (key, item) in map {
                let normalized_key = nfc(key);
                path.push(format!("[{normalized_key:?}]"));
                let child = walk(field, item, path, depth + 1);
                path.pop();
                if converted.insert(normalized_key, child?).is_some() {
                    return Err(ApprovalError::InvalidValue {
                        field,
                        path: render_path(path),
                        reason: "two object keys are identical after NFC normalization".to_string(),
                    });
                }
            }
            Ok(CValue::Object(converted))
        }
    }
}

/// Encode a JSON value with the canonical value encoding v1 described in the
/// [module documentation](self).
///
/// `field` is only used in error messages. If the encoded form is larger than
/// `max_bytes`, [`ApprovalError::FieldTooLarge`] is returned; the encoded form
/// is never truncated.
pub fn canonical_encode(
    field: &'static str,
    value: &Value,
    max_bytes: usize,
) -> Result<Vec<u8>, ApprovalError> {
    let encoded = CValue::from_json(field, value)?.encode();
    if encoded.len() > max_bytes {
        return Err(ApprovalError::FieldTooLarge {
            field,
            actual: encoded.len(),
            limit: max_bytes,
        });
    }
    Ok(encoded)
}

/// `ASCII(domain) || 0x0A || payload`.
///
/// The domain is a fixed label such as
/// [`crate::APPROVAL_DIGEST_DOMAIN`]; callers must not build domains from
/// untrusted input.
pub fn domain_message(domain: &str, payload: &[u8]) -> Vec<u8> {
    debug_assert!(
        !domain.is_empty() && !domain.contains('\n'),
        "domain labels must be non-empty single-line ASCII constants"
    );
    let mut out = Vec::with_capacity(domain.len() + 1 + payload.len());
    out.extend_from_slice(domain.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(payload);
    out
}

/// SHA-256 over `ASCII(domain) || 0x0A || payload`, as a canonical [`Digest`].
pub fn domain_digest(domain: &str, payload: &[u8]) -> Digest {
    Digest::sha256(&domain_message(domain, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn u64_bytes(value: u64) -> Vec<u8> {
        value.to_be_bytes().to_vec()
    }

    #[test]
    fn encoding_is_pinned_for_a_known_value() {
        // {"a": 1, "b": [true, null]}
        let mut expected = Vec::new();
        expected.push(0x06);
        expected.extend(u64_bytes(2));
        expected.extend(u64_bytes(1));
        expected.extend(b"a");
        expected.push(0x03);
        expected.extend(1i64.to_be_bytes());
        expected.extend(u64_bytes(1));
        expected.extend(b"b");
        expected.push(0x05);
        expected.extend(u64_bytes(2));
        expected.push(0x02);
        expected.push(0x00);

        let encoded =
            canonical_encode("arguments", &json!({"b": [true, null], "a": 1}), 1024).unwrap();
        assert_eq!(encoded, expected);
    }

    #[test]
    fn empty_containers_and_scalars_have_fixed_encodings() {
        assert_eq!(canonical_encode("f", &json!(null), 64).unwrap(), [0x00]);
        assert_eq!(canonical_encode("f", &json!(false), 64).unwrap(), [0x01]);
        assert_eq!(canonical_encode("f", &json!(true), 64).unwrap(), [0x02]);
        assert_eq!(
            canonical_encode("f", &json!([]), 64).unwrap(),
            [0x05, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            canonical_encode("f", &json!({}), 64).unwrap(),
            [0x06, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        let mut negative = vec![0x03];
        negative.extend((-2i64).to_be_bytes());
        assert_eq!(canonical_encode("f", &json!(-2), 64).unwrap(), negative);
    }

    #[test]
    fn object_key_order_and_whitespace_do_not_change_the_encoding() {
        let compact: Value = serde_json::from_str(r#"{"b":{"z":1,"a":2},"a":[1,2]}"#).unwrap();
        let spaced: Value =
            serde_json::from_str("{ \"a\" : [ 1 , 2 ] , \"b\" : { \"a\" : 2 , \"z\" : 1 } }")
                .unwrap();
        assert_eq!(
            canonical_encode("f", &compact, 1024).unwrap(),
            canonical_encode("f", &spaced, 1024).unwrap()
        );
    }

    #[test]
    fn unicode_is_nfc_normalized_for_keys_and_values() {
        let composed = json!({"caf\u{00e9}": "n\u{00e5}"});
        let decomposed = json!({"cafe\u{0301}": "na\u{030a}"});
        assert_eq!(
            canonical_encode("f", &composed, 1024).unwrap(),
            canonical_encode("f", &decomposed, 1024).unwrap()
        );
        assert_eq!(nfc("e\u{0301}"), "\u{00e9}");

        // Case is preserved: NFC does not case-fold.
        assert_ne!(
            canonical_encode("f", &json!({"who": "Café"}), 1024).unwrap(),
            canonical_encode("f", &json!({"who": "café"}), 1024).unwrap()
        );
    }

    #[test]
    fn duplicate_keys_after_nfc_are_rejected() {
        let mut map = serde_json::Map::new();
        map.insert("caf\u{00e9}".to_string(), json!(1));
        map.insert("cafe\u{0301}".to_string(), json!(2));
        let value = Value::Object(map);
        let error = canonical_encode("arguments", &value, 1024).unwrap_err();
        match error {
            ApprovalError::InvalidValue {
                field,
                path,
                reason,
            } => {
                assert_eq!(field, "arguments");
                assert!(path.starts_with('$'), "path was {path}");
                assert!(reason.contains("NFC"), "reason was {reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn depth_boundary_is_32_levels() {
        let mut depth_32 = Value::Null;
        for _ in 0..32 {
            depth_32 = Value::Array(vec![depth_32]);
        }
        assert!(canonical_encode("f", &depth_32, 4096).is_ok());

        let mut depth_33 = Value::Null;
        for _ in 0..33 {
            depth_33 = Value::Array(vec![depth_33]);
        }
        let error = canonical_encode("f", &depth_33, 4096).unwrap_err();
        assert!(
            matches!(error, ApprovalError::InvalidValue { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn numbers_must_be_signed_64_bit_integers() {
        assert!(canonical_encode("f", &json!(0), 64).is_ok());
        assert!(canonical_encode("f", &json!(i64::MAX), 64).is_ok());
        assert!(canonical_encode("f", &json!(i64::MIN), 64).is_ok());
        assert_ne!(
            canonical_encode("f", &json!(1), 64).unwrap(),
            canonical_encode("f", &json!(2), 64).unwrap()
        );
        // `true` and `1`; `"1"` and `1`; `[]` and `{}` must all be distinct.
        assert_ne!(
            canonical_encode("f", &json!(true), 64).unwrap(),
            canonical_encode("f", &json!(1), 64).unwrap()
        );
        assert_ne!(
            canonical_encode("f", &json!("1"), 64).unwrap(),
            canonical_encode("f", &json!(1), 64).unwrap()
        );
        assert_ne!(
            canonical_encode("f", &json!([]), 64).unwrap(),
            canonical_encode("f", &json!({}), 64).unwrap()
        );

        for literal in ["1.0", "0.5", "1e2", "-1E-2", "1.5"] {
            let value: Value = serde_json::from_str(literal).unwrap();
            assert!(value.is_f64(), "{literal} should parse as f64");
            let error = canonical_encode("arguments", &value, 64).unwrap_err();
            assert!(
                matches!(error, ApprovalError::NonIntegerNumber { field: "arguments", ref path } if path == "$"),
                "unexpected error for {literal}: {error:?}"
            );
        }

        let nested = json!({"amount": 1.5});
        let error = canonical_encode("arguments", &nested, 64).unwrap_err();
        assert!(
            matches!(error, ApprovalError::NonIntegerNumber { ref path, .. } if path == "$[\"amount\"]"),
            "unexpected error: {error:?}"
        );

        let huge = Value::Number(serde_json::Number::from(u64::MAX));
        let error = canonical_encode("f", &huge, 64).unwrap_err();
        assert!(
            matches!(error, ApprovalError::InvalidValue { ref reason, .. } if reason.contains("signed 64-bit")),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn size_limit_is_enforced_after_encoding() {
        let value = json!({"blob": "x".repeat(200)});
        let encoded = canonical_encode("arguments", &value, 4096).unwrap();
        let error = canonical_encode("arguments", &value, encoded.len() - 1).unwrap_err();
        assert!(matches!(
            error,
            ApprovalError::FieldTooLarge { field: "arguments", actual, limit }
                if actual == encoded.len() && limit == encoded.len() - 1
        ));
    }

    #[test]
    fn domain_message_and_digest_are_pinned() {
        let message = domain_message("qat-approval.test/1", b"payload");
        assert_eq!(message, b"qat-approval.test/1\npayload");
        let expected = Digest::sha256(b"qat-approval.test/1\npayload");
        assert_eq!(domain_digest("qat-approval.test/1", b"payload"), expected);
    }

    #[test]
    fn identical_payloads_under_different_domains_differ() {
        let payload = b"same bytes";
        let first = domain_digest("qat-approval.arguments/1", payload);
        let second = domain_digest("qat-approval.target-state/1", payload);
        assert_ne!(first, second);
        // The domain prefix matters: the digest is not SHA-256(payload).
        assert_ne!(first, Digest::sha256(payload));
    }
}
