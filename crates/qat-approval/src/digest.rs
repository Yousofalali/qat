//! Canonical SHA-256 digest strings.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};

use crate::error::ApprovalError;

/// Length in bytes of a SHA-256 digest.
pub const SHA256_BYTES: usize = 32;

/// Length in characters of the lowercase hex part of a canonical digest.
pub const SHA256_HEX_LEN: usize = 64;

/// Required prefix of a canonical digest string.
pub const DIGEST_PREFIX: &str = "sha256:";

/// A SHA-256 digest in canonical text form: `sha256:` followed by exactly 64
/// lowercase hex characters.
///
/// Construction and deserialization reject every other spelling (uppercase
/// hex, a missing or different algorithm prefix, wrong length, whitespace), so
/// a `Digest` value is always canonical. The algorithm is deliberately fixed;
/// there is no algorithm field that could be downgraded or confused.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Digest(String);

impl Digest {
    /// Compute the digest of `bytes`: `"sha256:" + lowercase hex(SHA-256(bytes))`.
    pub fn sha256(bytes: &[u8]) -> Self {
        let hash = Sha256::digest(bytes);
        Self(format!("{DIGEST_PREFIX}{}", hex::encode(hash)))
    }

    /// Parse a canonical digest string.
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError::MalformedField`] (field `digest`) unless the
    /// text is exactly `sha256:` plus 64 lowercase hex characters.
    pub fn parse(text: &str) -> Result<Self, ApprovalError> {
        let Some(hex_part) = text.strip_prefix(DIGEST_PREFIX) else {
            return Err(ApprovalError::MalformedField {
                field: "digest",
                reason: format!(
                    "must start with `{DIGEST_PREFIX}` followed by {SHA256_HEX_LEN} lowercase hex characters"
                ),
            });
        };
        if hex_part.len() != SHA256_HEX_LEN {
            return Err(ApprovalError::MalformedField {
                field: "digest",
                reason: format!(
                    "must contain exactly {SHA256_HEX_LEN} hex characters after `{DIGEST_PREFIX}` (found {})",
                    hex_part.len()
                ),
            });
        }
        if !hex_part
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ApprovalError::MalformedField {
                field: "digest",
                reason: "hex digits must be lowercase (characters 0-9 and a-f only)".to_string(),
            });
        }
        Ok(Self(text.to_string()))
    }

    /// The canonical text form, e.g. `sha256:0f...`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl AsRef<str> for Digest {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Digest {
    type Error = ApprovalError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl From<Digest> for String {
    fn from(digest: Digest) -> Self {
        digest.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_the_known_abc_vector() {
        let digest = Digest::sha256(b"abc");
        assert_eq!(
            digest.as_str(),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn parse_accepts_only_the_canonical_spelling() {
        let good = format!("sha256:{}", "0123456789abcdef".repeat(4));
        assert_eq!(Digest::parse(&good).unwrap().as_str(), good);

        let uppercase = format!("sha256:{}", "A".repeat(64));
        let short = format!("sha256:{}", "a".repeat(63));
        let long = format!("sha256:{}", "a".repeat(65));
        let wrong_algorithm = format!("blake3:{}", "a".repeat(64));
        let missing_prefix = "a".repeat(64);
        let whitespace = format!("sha256:{} ", "a".repeat(64));
        let non_hex = format!("sha256:{}g", "a".repeat(63));

        for bad in [
            uppercase,
            short,
            long,
            wrong_algorithm,
            missing_prefix,
            whitespace,
            non_hex,
        ] {
            let error = Digest::parse(&bad).unwrap_err();
            assert!(
                matches!(
                    error,
                    ApprovalError::MalformedField {
                        field: "digest",
                        ..
                    }
                ),
                "unexpected error for {bad:?}: {error:?}"
            );
        }
    }

    #[test]
    fn serde_round_trip_is_strict() {
        let digest = Digest::sha256(b"payload");
        let json = serde_json::to_string(&digest).unwrap();
        assert_eq!(json, format!("\"{}\"", digest.as_str()));
        let parsed: Digest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, digest);

        let bad = serde_json::from_str::<Digest>("\"sha256:ABC\"");
        assert!(
            bad.is_err(),
            "deserialization must reject non-canonical digests"
        );
    }
}
