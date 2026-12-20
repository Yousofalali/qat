//! SHA-256 helpers.

use sha2::{Digest, Sha256};

pub fn digest(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

pub fn hex_digest(bytes: &[u8]) -> String {
    hex::encode(digest(bytes))
}

pub fn hex_lower(bytes: &[u8]) -> String {
    hex::encode(bytes)
}
