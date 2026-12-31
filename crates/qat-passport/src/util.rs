//! Deterministic JSON, domain-separated hashing, hex and validation helpers.

use std::collections::BTreeMap;

use curve25519_dalek::ristretto::CompressedRistretto;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::model::{
    AttributeDescriptor, Metadata, Passport, RangeBounds, METADATA_KIND, METADATA_PATH,
    PASSPORT_SCHEMA, PASSPORT_VERSION,
};
use crate::{PassportError, Result};

pub const DOMAIN_LEAF: &[u8] = b"qat-passport/v2/leaf";
pub const DOMAIN_NODE: &[u8] = b"qat-passport/v2/node";
pub const DOMAIN_ROOT: &[u8] = b"qat-passport/v2/root";
pub const DOMAIN_METADATA: &[u8] = b"qat-passport/v2/metadata";
pub const DOMAIN_ATTRIBUTES: &[u8] = b"qat-passport/v2/attributes";
pub const DOMAIN_SUBJECT: &[u8] = b"qat-passport/v2/subject";

pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Deterministic JSON: object keys sorted by Unicode scalar/UTF-8 order, no
/// insignificant whitespace, integers only (floating-point numbers rejected),
/// strings escaped with `serde_json`'s JSON escapes.
pub fn canonical_json(value: &Value) -> Result<String> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut String) -> Result<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => {
            if let Some(unsigned) = number.as_u64() {
                out.push_str(&unsigned.to_string());
            } else if let Some(signed) = number.as_i64() {
                out.push_str(&signed.to_string());
            } else {
                return Err(PassportError::new(
                    "canonical JSON rejects floating-point or out-of-range numbers",
                ));
            }
        }
        Value::String(text) => {
            let escaped = serde_json::to_string(text)
                .map_err(|error| PassportError::new(format!("cannot escape string: {error}")))?;
            out.push_str(&escaped);
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            out.push('{');
            for (index, (key, item)) in sorted.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                let escaped_key = serde_json::to_string(key)
                    .map_err(|error| PassportError::new(format!("cannot escape key: {error}")))?;
                out.push_str(&escaped_key);
                out.push(':');
                write_canonical(item, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

pub fn parse_hex(text: &str) -> Result<Vec<u8>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(PassportError::new("empty hex string"));
    }
    hex::decode(trimmed).map_err(|error| PassportError::new(format!("invalid hex: {error}")))
}

pub fn parse_hex_exact<const N: usize>(text: &str, label: &str) -> Result<[u8; N]> {
    let bytes = parse_hex(text).map_err(|error| PassportError::new(format!("{label}: {error}")))?;
    if bytes.len() != N {
        return Err(PassportError::new(format!(
            "{label}: expected {N} bytes ({} hex chars), got {} bytes",
            N * 2,
            bytes.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn normalize_hex<const N: usize>(text: &str, label: &str) -> Result<String> {
    parse_hex_exact::<N>(text, label).map(hex::encode)
}

pub fn validate_path(path: &str) -> Result<()> {
    if path.is_empty() || path.len() > 128 {
        return Err(PassportError::new(
            "attribute path must contain 1..=128 characters",
        ));
    }
    if path.starts_with('$') {
        return Err(PassportError::new(
            "attribute path must not start with reserved '$'",
        ));
    }
    if !path
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    {
        return Err(PassportError::new(format!(
            "attribute path `{path}` contains unsupported characters (use ASCII letters, digits, `_`, `.`, `-`)"
        )));
    }
    Ok(())
}

pub fn validate_subject(subject: &str) -> Result<()> {
    if subject.is_empty() || subject.len() > 256 {
        return Err(PassportError::new(
            "subject must contain 1..=256 UTF-8 bytes",
        ));
    }
    Ok(())
}

pub fn validate_bits(bits: u8) -> Result<()> {
    if !matches!(bits, 8 | 16 | 32 | 64) {
        return Err(PassportError::new(format!(
            "bits must be one of 8, 16, 32, 64 (Bulletproofs range width); got {bits}"
        )));
    }
    Ok(())
}

pub fn value_fits_bits(value: u64, bits: u8) -> bool {
    validate_bits(bits).is_ok() && (bits == 64 || value < (1u64 << bits))
}

pub fn validate_range_bounds(bounds: &RangeBounds, bits: u8) -> Result<()> {
    validate_bits(bits)?;
    if bounds.min > bounds.max {
        return Err(PassportError::new(format!(
            "range min {} exceeds max {}",
            bounds.min, bounds.max
        )));
    }
    if bits < 64 && bounds.max >= (1u64 << bits) {
        return Err(PassportError::new(format!(
            "range max {} does not fit declared bit width {bits}",
            bounds.max
        )));
    }
    let width = u128::from(bounds.max - bounds.min);
    let capacity = 1u128 << bits;
    if width >= capacity {
        return Err(PassportError::new(format!(
            "range width {width} must be smaller than 2^{bits}"
        )));
    }
    Ok(())
}

pub fn full_range_for_bits(bits: u8) -> Result<RangeBounds> {
    validate_bits(bits)?;
    Ok(match bits {
        64 => RangeBounds {
            min: 0,
            max: u64::MAX,
        },
        _ => RangeBounds {
            min: 0,
            max: (1u64 << bits) - 1,
        },
    })
}

pub fn subject_digest_hex(subject: &str) -> String {
    let digest = sha256_parts(&[DOMAIN_SUBJECT, &[0u8], subject.as_bytes()]);
    hex::encode(digest)
}

pub fn attributes_digest(attributes: &[AttributeDescriptor]) -> Result<String> {
    let value = serde_json::to_value(attributes)
        .map_err(|error| PassportError::new(format!("cannot serialize attributes: {error}")))?;
    let canonical = canonical_json(&value)?;
    let digest = sha256_parts(&[DOMAIN_ATTRIBUTES, &[0u8], canonical.as_bytes()]);
    Ok(hex::encode(digest))
}

pub fn metadata_digest(metadata: &Metadata) -> Result<[u8; 32]> {
    let value = serde_json::to_value(metadata)
        .map_err(|error| PassportError::new(format!("cannot serialize metadata: {error}")))?;
    let canonical = canonical_json(&value)?;
    Ok(sha256_parts(&[
        DOMAIN_METADATA,
        &[0u8],
        canonical.as_bytes(),
    ]))
}

pub fn metadata_for_passport(passport: &Passport) -> Result<Metadata> {
    if let Some(subject) = &passport.subject {
        validate_subject(subject)?;
    }
    Ok(Metadata {
        schema: PASSPORT_SCHEMA.to_string(),
        version: PASSPORT_VERSION,
        issuer: normalize_hex::<32>(&passport.issuer.public_key, "issuer public_key")?,
        issued_at: passport.issued_at,
        expires_at: passport.expires_at,
    })
}

pub fn validate_attribute_descriptor(attribute: &AttributeDescriptor) -> Result<()> {
    validate_path(attribute.path())?;
    match attribute {
        AttributeDescriptor::Public { value, .. } => {
            let _ = canonical_json(value)?;
        }
        AttributeDescriptor::NumericPrivate {
            bits,
            range,
            commitment,
            ..
        } => {
            validate_bits(*bits)?;
            validate_range_bounds(range, *bits)?;
            let bytes = parse_hex_exact::<32>(commitment, "commitment")?;
            let compressed = CompressedRistretto(bytes);
            if compressed.decompress().is_none() {
                return Err(PassportError::new(
                    "numeric_private commitment is not a valid compressed Ristretto point",
                ));
            }
        }
    }
    Ok(())
}

pub fn validate_metadata(metadata: &Metadata) -> Result<()> {
    if metadata.schema != PASSPORT_SCHEMA || metadata.version != PASSPORT_VERSION {
        return Err(PassportError::new(format!(
            "unsupported metadata schema/version `{}`/{}",
            metadata.schema, metadata.version
        )));
    }
    let _ = parse_hex_exact::<32>(&metadata.issuer, "metadata issuer")?;
    if metadata.expires_at <= metadata.issued_at {
        return Err(PassportError::new(
            "metadata expires_at must be greater than issued_at",
        ));
    }
    Ok(())
}

/// The exact bytes signed by the issuer:
/// `qat-passport/v2/root || 0x00 || issuer_root[32]`.
pub fn root_signature_payload(root: &[u8; 32]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(DOMAIN_ROOT.len() + 1 + 32);
    payload.extend_from_slice(DOMAIN_ROOT);
    payload.push(0);
    payload.extend_from_slice(root);
    payload
}

pub fn is_reserved_metadata_path(path: &str) -> bool {
    path == METADATA_PATH || path == METADATA_KIND
}
