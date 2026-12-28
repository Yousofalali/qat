use coset::{AsCborValue, CoseSign1};

use crate::error::{AttestError, Result};

/// Parsed COSE_Sign1 envelope with the original protected-header bytes kept
/// intact for signature verification.
#[derive(Debug, Clone)]
pub struct ParsedToken {
    pub sign1: CoseSign1,
    pub was_cwt_tagged: bool,
    pub was_cose_sign1_tagged: bool,
}

/// Parse a COSE_Sign1 token from CBOR.
///
/// Accepted top-level forms:
/// - bare COSE_Sign1 array;
/// - COSE_Sign1 CBOR tag 18 around the array;
/// - CWT tag 61 around the array (lenient direct form);
/// - CWT tag 61 around COSE_Sign1 tag 18 around the array.
///
/// Any other tag, trailing bytes, malformed CBOR, or a non-COSE_Sign1 array
/// is rejected.
pub fn parse_cose_sign1(bytes: &[u8]) -> Result<ParsedToken> {
    let mut cursor = bytes;
    let value: ciborium::Value = ciborium::de::from_reader(&mut cursor)
        .map_err(|error| AttestError::new(format!("CBOR decode failed: {error}")))?;
    if !cursor.is_empty() {
        return Err(AttestError::new(format!(
            "trailing bytes after CBOR item: {}",
            cursor.len()
        )));
    }

    let mut was_cwt_tagged = false;
    let mut was_cose_sign1_tagged = false;
    let mut value = value;

    if let ciborium::Value::Tag(61, inner) = value {
        was_cwt_tagged = true;
        value = *inner;
    }
    if let ciborium::Value::Tag(18, inner) = value {
        was_cose_sign1_tagged = true;
        value = *inner;
    }
    if let ciborium::Value::Tag(tag, _) = &value {
        return Err(AttestError::new(format!(
            "unsupported CBOR tag {tag}; expected bare COSE_Sign1, tag 18, tag 61, or 61(18(...))"
        )));
    }

    let sign1 = CoseSign1::from_cbor_value(value)
        .map_err(|error| AttestError::new(format!("COSE_Sign1 decode failed: {error}")))?;

    Ok(ParsedToken {
        sign1,
        was_cwt_tagged,
        was_cose_sign1_tagged,
    })
}
