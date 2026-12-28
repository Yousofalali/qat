//! Shared field validation helpers.
//!
//! Identity-like fields are restricted to a tight ASCII alphabet so that no
//! Unicode confusable, whitespace variant, or lookalike byte can hide in a
//! server name, tool name, operation, single-use id, or nonce. Free-text
//! fields (recipient, postcondition, target) are UTF-8 with control and
//! bidirectional-override characters rejected.

use unicode_normalization::is_nfc;

use crate::error::ApprovalError;
use crate::limits::{
    MAX_IDENTIFIER_BYTES, MAX_NONCE_BYTES, MAX_SINGLE_USE_ID_BYTES, MIN_NONCE_BYTES,
    MIN_SINGLE_USE_ID_BYTES,
};

/// Truncate a value for inclusion in an error message (at most ~96 bytes).
pub(crate) fn truncate_for_error(text: &str) -> String {
    const MAX_BYTES: usize = 96;
    let mut out = String::new();
    for ch in text.chars() {
        if out.len() + ch.len_utf8() > MAX_BYTES {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':' | b'/' | b'@' | b'+')
}

/// Validate `server`, `tool`, or `operation`: 1..=128 ASCII bytes from
/// `[A-Za-z0-9._:/-@+]`.
pub(crate) fn validate_identifier(field: &'static str, value: &str) -> Result<(), ApprovalError> {
    if value.len() > MAX_IDENTIFIER_BYTES {
        return Err(ApprovalError::FieldTooLarge {
            field,
            actual: value.len(),
            limit: MAX_IDENTIFIER_BYTES,
        });
    }
    if value.is_empty() {
        return Err(ApprovalError::MalformedField {
            field,
            reason: "must not be empty".to_string(),
        });
    }
    if let Some(bad) = value.bytes().find(|byte| !is_identifier_byte(*byte)) {
        return Err(ApprovalError::MalformedField {
            field,
            reason: format!(
                "byte 0x{bad:02x} is not allowed; use ASCII letters, digits, or . _ - : / @ +"
            ),
        });
    }
    Ok(())
}

/// Validate `single_use_id`: 8..=64 ASCII bytes, starting with an
/// alphanumeric, then `[A-Za-z0-9._:-]`.
pub(crate) fn validate_single_use_id(
    field: &'static str,
    value: &str,
) -> Result<(), ApprovalError> {
    if value.len() > MAX_SINGLE_USE_ID_BYTES {
        return Err(ApprovalError::FieldTooLarge {
            field,
            actual: value.len(),
            limit: MAX_SINGLE_USE_ID_BYTES,
        });
    }
    if value.len() < MIN_SINGLE_USE_ID_BYTES {
        return Err(ApprovalError::MalformedField {
            field,
            reason: format!("must be at least {MIN_SINGLE_USE_ID_BYTES} bytes long"),
        });
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(ApprovalError::MalformedField {
            field,
            reason: "must start with an ASCII letter or digit".to_string(),
        });
    }
    if let Some(bad) = bytes
        .iter()
        .find(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-')))
    {
        return Err(ApprovalError::MalformedField {
            field,
            reason: format!(
                "byte 0x{bad:02x} is not allowed; use ASCII letters, digits, or . _ : -"
            ),
        });
    }
    Ok(())
}

/// Validate `nonce` or `expected_nonce`: 16..=128 ASCII bytes from
/// `[A-Za-z0-9_-]`.
pub(crate) fn validate_nonce(field: &'static str, value: &str) -> Result<(), ApprovalError> {
    if value.len() > MAX_NONCE_BYTES {
        return Err(ApprovalError::FieldTooLarge {
            field,
            actual: value.len(),
            limit: MAX_NONCE_BYTES,
        });
    }
    if value.len() < MIN_NONCE_BYTES {
        return Err(ApprovalError::MalformedField {
            field,
            reason: format!(
                "must be {MIN_NONCE_BYTES}..={MAX_NONCE_BYTES} ASCII characters from [A-Za-z0-9_-]"
            ),
        });
    }
    if let Some(bad) = value
        .bytes()
        .find(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')))
    {
        return Err(ApprovalError::MalformedField {
            field,
            reason: format!("byte 0x{bad:02x} is not allowed; use ASCII letters, digits, or _ -"),
        });
    }
    Ok(())
}

/// Characters that can visually reorder text (Trojan Source style spoofing).
fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Validate a bounded free-text field.
///
/// Rejects values larger than `max_bytes`, values that are empty or
/// whitespace-only, values that are not already Unicode NFC (the crate never
/// rewrites text), Unicode control characters (except `\n`, `\r`, `\t` when
/// `allow_newlines` is true), and bidirectional formatting controls.
///
/// Because non-NFC input is rejected rather than normalized, the byte length
/// checked here is the byte length of the exact canonical text that is bound.
pub(crate) fn validate_text(
    field: &'static str,
    value: &str,
    max_bytes: usize,
    allow_newlines: bool,
) -> Result<(), ApprovalError> {
    if value.len() > max_bytes {
        return Err(ApprovalError::FieldTooLarge {
            field,
            actual: value.len(),
            limit: max_bytes,
        });
    }
    if value.trim().is_empty() {
        return Err(ApprovalError::MalformedField {
            field,
            reason: "must not be empty or whitespace-only".to_string(),
        });
    }
    if !is_nfc(value) {
        return Err(ApprovalError::MalformedField {
            field,
            reason: "must already be Unicode NFC; normalize at the adapter boundary (the crate never rewrites text)".to_string(),
        });
    }
    for ch in value.chars() {
        if is_bidi_control(ch) {
            return Err(ApprovalError::MalformedField {
                field,
                reason: format!(
                    "must not contain bidirectional control character U+{:04X}",
                    ch as u32
                ),
            });
        }
        let allowed_whitespace = allow_newlines && matches!(ch, '\n' | '\r' | '\t');
        if ch.is_control() && !allowed_whitespace {
            return Err(ApprovalError::MalformedField {
                field,
                reason: format!("must not contain control character U+{:04X}", ch as u32),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_accept_only_ascii_identifier_bytes() {
        assert!(validate_identifier("tool", "payments.transfer").is_ok());
        assert!(validate_identifier("server", "mcp://files.example:8443/fs").is_ok());
        assert!(validate_identifier("tool", "user@host+tag").is_ok());
        assert!(validate_identifier("tool", &"a".repeat(128)).is_ok());

        for bad in [
            "",
            "has space",
            "café",
            "tab\there",
            "line\nbreak",
            "wild*card",
        ] {
            let error = validate_identifier("tool", bad).unwrap_err();
            assert!(
                matches!(error, ApprovalError::MalformedField { field: "tool", .. }),
                "unexpected error for {bad:?}: {error:?}"
            );
        }
        let error = validate_identifier("tool", &"a".repeat(129)).unwrap_err();
        assert!(matches!(
            error,
            ApprovalError::FieldTooLarge {
                field: "tool",
                actual: 129,
                limit: 128
            }
        ));
    }

    #[test]
    fn single_use_ids_enforce_length_and_alphabet() {
        assert!(validate_single_use_id("single_use_id", "ec-0123456789abcdef").is_ok());
        assert!(validate_single_use_id("single_use_id", "abcdefgh").is_ok());
        assert!(validate_single_use_id("single_use_id", &format!("a{}", "b".repeat(63))).is_ok());

        assert!(matches!(
            validate_single_use_id("single_use_id", "abcdefg").unwrap_err(),
            ApprovalError::MalformedField {
                field: "single_use_id",
                ..
            }
        ));
        assert!(matches!(
            validate_single_use_id("single_use_id", &format!("a{}", "b".repeat(64))).unwrap_err(),
            ApprovalError::FieldTooLarge {
                field: "single_use_id",
                actual: 65,
                limit: 64
            }
        ));
        for bad in ["-abcdefgh", "abc defgh", "abc_defgh!", "abcdéfgh"] {
            assert!(matches!(
                validate_single_use_id("single_use_id", bad).unwrap_err(),
                ApprovalError::MalformedField {
                    field: "single_use_id",
                    ..
                }
            ));
        }
    }

    #[test]
    fn nonces_enforce_length_and_alphabet() {
        assert!(validate_nonce("nonce", &"a".repeat(16)).is_ok());
        assert!(validate_nonce("nonce", &format!("Ab_9-{}", "x".repeat(123))).is_ok());
        assert!(matches!(
            validate_nonce("nonce", &"a".repeat(15)).unwrap_err(),
            ApprovalError::MalformedField { field: "nonce", .. }
        ));
        assert!(matches!(
            validate_nonce("nonce", &"a".repeat(129)).unwrap_err(),
            ApprovalError::FieldTooLarge {
                field: "nonce",
                actual: 129,
                limit: 128
            }
        ));
        assert!(matches!(
            validate_nonce("nonce", "0123456789abcdef!").unwrap_err(),
            ApprovalError::MalformedField { field: "nonce", .. }
        ));
    }

    #[test]
    fn free_text_rejects_controls_and_bidi_overrides() {
        assert!(validate_text("recipient", "acct:GB29NWBK60161331926819", 64, false).is_ok());
        assert!(validate_text("expected_postcondition", "line one\nline two\t!", 64, true).is_ok());
        assert!(validate_text("recipient", "caf\u{00e9}", 64, false).is_ok());
        // Non-NFC text is rejected, never normalized.
        let error = validate_text("recipient", "cafe\u{0301}", 64, false).unwrap_err();
        assert!(
            matches!(error, ApprovalError::MalformedField { field: "recipient", ref reason } if reason.contains("NFC")),
            "unexpected error: {error:?}"
        );

        assert!(matches!(
            validate_text("recipient", "   ", 64, false).unwrap_err(),
            ApprovalError::MalformedField {
                field: "recipient",
                ..
            }
        ));
        assert!(matches!(
            validate_text("recipient", "a\u{0000}b", 64, false).unwrap_err(),
            ApprovalError::MalformedField {
                field: "recipient",
                ..
            }
        ));
        assert!(matches!(
            validate_text("recipient", "pay\u{202E}ees", 64, false).unwrap_err(),
            ApprovalError::MalformedField {
                field: "recipient",
                ..
            }
        ));
        assert!(matches!(
            validate_text("expected_postcondition", "a\nb", 64, false).unwrap_err(),
            ApprovalError::MalformedField {
                field: "expected_postcondition",
                ..
            }
        ));
        assert!(matches!(
            validate_text("recipient", &"x".repeat(65), 64, false).unwrap_err(),
            ApprovalError::FieldTooLarge {
                field: "recipient",
                actual: 65,
                limit: 64
            }
        ));
    }

    #[test]
    fn truncation_is_bounded_and_utf8_safe() {
        assert_eq!(truncate_for_error("short"), "short");
        let long = "é".repeat(100);
        let truncated = truncate_for_error(&long);
        assert!(truncated.len() <= 96 + '…'.len_utf8());
        assert!(truncated.ends_with('…'));
    }
}
