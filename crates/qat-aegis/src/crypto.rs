//! Canonical serialization, domain-separated digests and time helpers.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::AegisError;

/// Canonical JSON: object keys sorted at every level, compact UTF-8.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String, AegisError> {
    let value = serde_json::to_value(value)?;
    Ok(qat_ledger::canonical_json(&value))
}

/// SHA-256 hex of `<domain>\n<canonical JSON>`.
pub fn sha256_prefixed(domain: &str, canonical: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\n");
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())
}

/// SHA-256 hex of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// BLAKE3 hex of a byte slice.
pub fn blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

/// Wall-clock Unix microseconds. Signed claims only; no trusted timestamp.
pub fn now_us() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_micros() as i64)
        .unwrap_or(0)
}

/// Microseconds elapsed since `UNIX_EPOCH`.
pub fn epoch_us() -> i64 {
    now_us()
}
