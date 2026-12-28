//! Strict JSON text parsing: duplicate-key and non-NFC rejection.
//!
//! `serde_json::Value` is convenient but lossy at the approval boundary: a
//! JSON object with two identical keys (`{"amount":1,"amount":2}`) collapses
//! to the last value while parsing, so a `&Value` helper can never notice the
//! ambiguity. The same is true for two spellings of the same key through
//! different escapes (`"a"` and `"\u0061"`).
//!
//! This module drives `serde_json`'s streaming deserializer with a custom
//! visitor that inspects every object key *before* it can be collapsed:
//!
//! * duplicate keys at any depth are rejected with
//!   [`ApprovalError::DuplicateJsonKey`] (keys are compared after JSON
//!   unescaping);
//! * any string value or object key that is not already Unicode NFC is
//!   rejected with [`ApprovalError::NonCanonicalUnicode`];
//! * in [`Mode::Canonical`], numbers must be integers in `i64` (floats,
//!   exponents, and `-0` are rejected because `serde_json` reports `-0` and
//!   every non-integer token as `f64`), nesting is limited to
//!   [`MAX_JSON_DEPTH`], and a [`CValue`] is built for canonical encoding;
//! * trailing data and syntax errors are rejected with
//!   [`ApprovalError::MalformedJson`].
//!
//! In [`Mode::Scan`] (used by the transport `from_json` parsers for
//! envelopes and tickets) only duplicate keys and non-NFC text are enforced
//! here; numeric and shape rules remain with the typed `serde` parse and the
//! artifact's `validate()` so their existing error codes are preserved.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::rc::Rc;

use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use unicode_normalization::is_nfc;

use crate::canonical::{render_path, CValue};
use crate::error::ApprovalError;
use crate::limits::MAX_JSON_DEPTH;

/// Safety bound for the non-canonical scan mode; `serde_json` itself also
/// enforces a recursion limit of 128.
const MAX_TRANSPORT_JSON_DEPTH: usize = 128;

type ErrorSlot = Rc<RefCell<Option<ApprovalError>>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Build a canonical value; enforce duplicate keys, NFC, integers, depth.
    Canonical,
    /// Enforce duplicate keys and NFC only; discard the built values.
    Scan,
}

/// Parse raw JSON text into a canonical [`CValue`] under the strict rules
/// described in the [module documentation](self).
pub(crate) fn parse_canonical_json(
    field: &'static str,
    text: &str,
) -> Result<CValue, ApprovalError> {
    parse_with_mode(field, text, Mode::Canonical)
}

/// Scan raw JSON text for duplicate object keys and non-NFC strings/keys at
/// any depth. Syntax and trailing-data errors are reported as
/// [`ApprovalError::MalformedJson`].
pub(crate) fn scan_strict_json(field: &'static str, text: &str) -> Result<(), ApprovalError> {
    parse_with_mode(field, text, Mode::Scan).map(|_| ())
}

fn set_slot(slot: &ErrorSlot, error: ApprovalError) {
    let mut guard = slot.borrow_mut();
    if guard.is_none() {
        *guard = Some(error);
    }
}

fn parse_with_mode(field: &'static str, text: &str, mode: Mode) -> Result<CValue, ApprovalError> {
    let slot: ErrorSlot = Rc::new(RefCell::new(None));
    let parsed = {
        let mut deserializer = serde_json::Deserializer::from_str(text);
        let seed = NodeSeed {
            field,
            path: Vec::new(),
            mode,
            slot: Rc::clone(&slot),
        };
        match seed.deserialize(&mut deserializer) {
            Ok(value) => deserializer
                .end()
                .map(|()| value)
                .map_err(|error| error.to_string()),
            Err(error) => Err(error.to_string()),
        }
    };
    if let Some(detailed) = slot.borrow_mut().take() {
        return Err(detailed);
    }
    match parsed {
        Ok(value) => Ok(value),
        Err(reason) => Err(ApprovalError::MalformedJson {
            artifact: field,
            reason,
        }),
    }
}

struct NodeSeed {
    field: &'static str,
    path: Vec<String>,
    mode: Mode,
    slot: ErrorSlot,
}

impl<'de> DeserializeSeed<'de> for NodeSeed {
    type Value = CValue;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        let depth_limit = match self.mode {
            Mode::Canonical => MAX_JSON_DEPTH,
            Mode::Scan => MAX_TRANSPORT_JSON_DEPTH,
        };
        if self.path.len() > depth_limit {
            set_slot(
                &self.slot,
                ApprovalError::InvalidValue {
                    field: self.field,
                    path: render_path(&self.path),
                    reason: format!("nesting depth exceeds the limit of {depth_limit}"),
                },
            );
            return Err(de::Error::custom("strict JSON: nesting depth exceeded"));
        }
        deserializer.deserialize_any(NodeVisitor {
            field: self.field,
            path: self.path,
            mode: self.mode,
            slot: self.slot,
        })
    }
}

struct NodeVisitor {
    field: &'static str,
    path: Vec<String>,
    mode: Mode,
    slot: ErrorSlot,
}

impl NodeVisitor {
    fn reject<E: de::Error>(&self, error: ApprovalError) -> E {
        set_slot(&self.slot, error);
        E::custom("strict JSON: rejected")
    }

    fn child(&self, segment: String) -> NodeSeed {
        let mut path = self.path.clone();
        path.push(segment);
        NodeSeed {
            field: self.field,
            path,
            mode: self.mode,
            slot: Rc::clone(&self.slot),
        }
    }
}

impl<'de> Visitor<'de> for NodeVisitor {
    type Value = CValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<CValue, E> {
        if self.mode == Mode::Canonical {
            Ok(CValue::Bool(value))
        } else {
            Ok(CValue::Null)
        }
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<CValue, E> {
        if self.mode == Mode::Canonical {
            Ok(CValue::Int(value))
        } else {
            Ok(CValue::Null)
        }
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<CValue, E> {
        match self.mode {
            Mode::Scan => Ok(CValue::Null),
            Mode::Canonical => match i64::try_from(value) {
                Ok(integer) => Ok(CValue::Int(integer)),
                Err(_) => Err(self.reject(ApprovalError::InvalidValue {
                    field: self.field,
                    path: render_path(&self.path),
                    reason: format!("integer {value} is outside the signed 64-bit range"),
                })),
            },
        }
    }

    fn visit_f64<E: de::Error>(self, _value: f64) -> Result<CValue, E> {
        match self.mode {
            // `serde_json` reports every fraction, exponent, and `-0` as f64.
            Mode::Scan => Ok(CValue::Null),
            Mode::Canonical => Err(self.reject(ApprovalError::NonIntegerNumber {
                field: self.field,
                path: render_path(&self.path),
            })),
        }
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<CValue, E> {
        if !is_nfc(value) {
            return Err(self.reject(ApprovalError::NonCanonicalUnicode {
                field: self.field,
                path: render_path(&self.path),
            }));
        }
        if self.mode == Mode::Canonical {
            Ok(CValue::Str(value.to_owned()))
        } else {
            Ok(CValue::Null)
        }
    }

    fn visit_unit<E: de::Error>(self) -> Result<CValue, E> {
        Ok(CValue::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<CValue, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        let mut index = 0usize;
        loop {
            let seed = self.child(format!("[{index}]"));
            match seq.next_element_seed(seed)? {
                Some(value) => {
                    if self.mode == Mode::Canonical {
                        items.push(value);
                    }
                }
                None => break,
            }
            index += 1;
        }
        if self.mode == Mode::Canonical {
            Ok(CValue::Array(items))
        } else {
            Ok(CValue::Null)
        }
    }

    fn visit_map<A>(self, mut map: A) -> Result<CValue, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut entries: BTreeMap<String, CValue> = BTreeMap::new();
        while let Some(key) = map.next_key_seed(KeySeed)? {
            if !is_nfc(&key) {
                return Err(self.reject(ApprovalError::NonCanonicalUnicode {
                    field: self.field,
                    path: format!("{}[{key:?}]", render_path(&self.path)),
                }));
            }
            if entries.contains_key(&key) {
                return Err(self.reject(ApprovalError::DuplicateJsonKey {
                    field: self.field,
                    path: render_path(&self.path),
                    key,
                }));
            }
            let seed = self.child(format!("[{key:?}]"));
            let value = map.next_value_seed(seed)?;
            let stored = if self.mode == Mode::Canonical {
                value
            } else {
                CValue::Null
            };
            entries.insert(key, stored);
        }
        if self.mode == Mode::Canonical {
            Ok(CValue::Object(entries))
        } else {
            Ok(CValue::Null)
        }
    }
}

struct KeySeed;

impl<'de> DeserializeSeed<'de> for KeySeed {
    type Value = String;

    fn deserialize<D>(self, deserializer: D) -> Result<String, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_mode_parses_nfc_json_matching_from_json_conversion() {
        let text = r#"{"b":[true,null],"a":1}"#;
        let parsed = parse_canonical_json("arguments", text).unwrap();
        let via_value =
            CValue::from_json("arguments", &serde_json::json!({"a": 1, "b": [true, null]}))
                .unwrap();
        assert_eq!(parsed, via_value);
        assert_eq!(parsed.encode(), via_value.encode());
    }

    #[test]
    fn canonical_mode_rejects_duplicates_at_any_depth() {
        let error = parse_canonical_json("arguments", r#"{"a":1,"a":2}"#).unwrap_err();
        assert_eq!(
            error,
            ApprovalError::DuplicateJsonKey {
                field: "arguments",
                path: "$".to_string(),
                key: "a".to_string(),
            }
        );

        let error = parse_canonical_json("arguments", r#"{"outer":{"x":1,"x":2}}"#).unwrap_err();
        assert!(matches!(
            error,
            ApprovalError::DuplicateJsonKey { ref path, ref key, .. } if path == "$[\"outer\"]" && key == "x"
        ));

        let error = parse_canonical_json("arguments", r#"[0,{"k":1,"k":2}]"#).unwrap_err();
        assert!(matches!(
            error,
            ApprovalError::DuplicateJsonKey { ref path, ref key, .. } if path == "$[1]" && key == "k"
        ));

        // A duplicate spelled through a JSON escape compares equal after unescaping.
        let error = parse_canonical_json("arguments", r#"{"a":1,"\u0061":2}"#).unwrap_err();
        assert!(matches!(
            error,
            ApprovalError::DuplicateJsonKey { ref key, .. } if key == "a"
        ));
    }

    #[test]
    fn scan_mode_rejects_duplicates_and_non_nfc_too() {
        let error =
            scan_strict_json("action-envelope", r#"{"limits":{"max":1,"max":2}}"#).unwrap_err();
        assert_eq!(
            error,
            ApprovalError::DuplicateJsonKey {
                field: "action-envelope",
                path: "$[\"limits\"]".to_string(),
                key: "max".to_string(),
            }
        );
        let error =
            scan_strict_json("action-envelope", "{\"recipient\":\"Jose\u{0301}\"}").unwrap_err();
        assert_eq!(
            error,
            ApprovalError::NonCanonicalUnicode {
                field: "action-envelope",
                path: "$[\"recipient\"]".to_string(),
            }
        );
        scan_strict_json(
            "action-envelope",
            r#"{"ok":true,"n":1.5,"big":123456789012345678901234567890}"#,
        )
        .unwrap();
    }

    #[test]
    fn syntax_errors_and_trailing_data_are_malformed_json() {
        for bad in [
            "",
            "   ",
            "{",
            r#"{"a":1,}"#,
            r#"{"a":1} {"b":2}"#,
            r#"{"a":1} x"#,
            "nul",
        ] {
            let error = parse_canonical_json("arguments", bad).unwrap_err();
            assert!(
                matches!(
                    error,
                    ApprovalError::MalformedJson {
                        artifact: "arguments",
                        ..
                    }
                ),
                "input {bad:?} produced {error:?}"
            );
        }
    }

    #[test]
    fn canonical_mode_enforces_depth_and_number_rules() {
        let deep = format!(
            "{}null{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        let error = parse_canonical_json("arguments", &deep).unwrap_err();
        assert!(
            matches!(error, ApprovalError::InvalidValue { .. }),
            "{error:?}"
        );

        let ok_depth = format!(
            "{}null{}",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        assert!(parse_canonical_json("arguments", &ok_depth).is_ok());

        for literal in ["-0", "1.0", "1e2", "0.5"] {
            let error = parse_canonical_json("arguments", literal).unwrap_err();
            assert!(
                matches!(error, ApprovalError::NonIntegerNumber { field: "arguments", ref path } if path == "$"),
                "{literal} produced {error:?}"
            );
        }
    }
}
