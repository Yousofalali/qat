//! Canonical content digests shared by the proxy ledger records and `qat demo`.
//!
//! The proxy never stores raw tool arguments in the ledger. It commits to them
//! with two digests over the *canonical* JSON (object keys sorted at every
//! level), so re-ordering object keys does not change the digest while changing
//! any value does.

use qat_brain::canonical_json;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

/// Digests of one canonical JSON value or raw byte frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContentDigest {
    /// Number of bytes hashed.
    pub bytes: usize,
    /// Lowercase hex BLAKE3-256 of the hashed bytes.
    pub blake3: String,
    /// Lowercase hex SHA-256 of the hashed bytes.
    pub sha256: String,
}

/// Hash raw bytes with BLAKE3 and SHA-256.
pub fn digest_bytes(bytes: &[u8]) -> ContentDigest {
    let blake3_digest = blake3::hash(bytes);
    let sha256_digest = Sha256::digest(bytes);
    ContentDigest {
        bytes: bytes.len(),
        blake3: blake3_digest.to_hex().to_string(),
        sha256: hex::encode(sha256_digest),
    }
}

/// Hash the canonical JSON encoding of `value` (keys sorted at every level).
pub fn digest_value(value: &Value) -> ContentDigest {
    let canonical = canonical_json(value);
    digest_bytes(canonical.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn digest_is_key_order_independent_and_value_sensitive() {
        let first = digest_value(&json!({"b": 1, "a": {"z": true, "y": [1, 2]}}));
        let second = digest_value(&json!({"a": {"y": [1, 2], "z": true}, "b": 1}));
        assert_eq!(first, second);
        assert_eq!(first.blake3.len(), 64);
        assert_eq!(first.sha256.len(), 64);
        assert_ne!(
            first,
            digest_value(&json!({"b": 1, "a": {"z": true, "y": [1, 3]}}))
        );
    }

    #[test]
    fn digest_of_empty_object_is_stable() {
        let digest = digest_value(&json!({}));
        assert_eq!(digest.bytes, 2);
        assert_eq!(
            digest.blake3,
            blake3::hash(b"{}").to_hex().to_string(),
            "canonical JSON for an empty object is the two-byte string {{}}"
        );
    }
}
