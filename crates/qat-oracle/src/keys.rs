//! Ed25519 key generation, parsing, storage, signing, and verification.
//!
//! Keys are software keys. A private key file is the 32-byte Ed25519 seed as
//! 64 lowercase hex characters (plus an optional newline). Public key files
//! contain the 32-byte public key as 64 lowercase hex characters. This is
//! **not** hardware-backed key storage.

use std::fs;
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;

use crate::error::{OracleError, Result};
use crate::store::{read_limited, write_new_file};

/// Key-file names under `<home>/oracle/keys/`.
pub const SERVICE_KEY_FILE: &str = "request-service.ed25519";
pub const OPERATOR_KEY_FILE: &str = "operator.ed25519";
pub const SERVICE_PUB_FILE: &str = "request-service.pub";
pub const OPERATOR_PUB_FILE: &str = "operator.pub";

/// Maximum size of a key file we will read.
pub const MAX_KEY_FILE_BYTES: usize = 4096;

/// Generate a fresh Ed25519 signing key from the operating system RNG.
pub fn generate_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

/// Lowercase hex encoding of the public key for a signing key.
pub fn public_key_hex(signing_key: &SigningKey) -> String {
    hex::encode(signing_key.verifying_key().to_bytes())
}

/// Lowercase hex encoding of a verifying key.
pub fn verifying_key_hex(verifying_key: &VerifyingKey) -> String {
    hex::encode(verifying_key.to_bytes())
}

/// Parse a 64-character hex Ed25519 seed into a signing key.
pub fn parse_signing_key_hex(text: &str) -> Result<SigningKey> {
    let trimmed = text.trim();
    if trimmed.len() != 64 {
        return Err(OracleError::InvalidKey(format!(
            "expected a 32-byte Ed25519 seed as 64 hex characters, found {} characters",
            trimmed.len()
        )));
    }
    let bytes = hex::decode(trimmed)
        .map_err(|_| OracleError::InvalidKey("key material is not valid hex".to_string()))?;
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| OracleError::InvalidKey("expected exactly 32 seed bytes".to_string()))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Parse a 64-character hex Ed25519 public key.
pub fn parse_verifying_key_hex(text: &str) -> Result<VerifyingKey> {
    let trimmed = text.trim();
    if trimmed.len() != 64 {
        return Err(OracleError::InvalidKey(format!(
            "expected a 32-byte Ed25519 public key as 64 hex characters, found {} characters",
            trimmed.len()
        )));
    }
    let bytes = hex::decode(trimmed)
        .map_err(|_| OracleError::InvalidKey("public key is not valid hex".to_string()))?;
    let key: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| OracleError::InvalidKey("expected exactly 32 public-key bytes".to_string()))?;
    VerifyingKey::from_bytes(&key)
        .map_err(|_| OracleError::InvalidKey("not a valid Ed25519 public key".to_string()))
}

/// Sign `message` with Ed25519, returning lowercase hex of the 64-byte signature.
pub fn sign_hex(signing_key: &SigningKey, message: &[u8]) -> String {
    hex::encode(signing_key.sign(message).to_bytes())
}

/// Verify an Ed25519 signature given as hex public key, message bytes, and hex
/// signature. Returns a human-readable error string on any failure.
pub fn verify_hex(
    public_key_hex: &str,
    message: &[u8],
    signature_hex: &str,
) -> std::result::Result<(), String> {
    let verifying_key = parse_verifying_key_hex(public_key_hex)
        .map_err(|error| format!("malformed public key: {error}"))?;
    let signature_bytes =
        hex::decode(signature_hex.trim()).map_err(|_| "signature is not valid hex".to_string())?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| "signature is not a 64-byte Ed25519 signature".to_string())?;
    verifying_key
        .verify_strict(message, &signature)
        .map_err(|_| "Ed25519 signature does not verify".to_string())
}

/// Check whether a hex public key parses and equals a verifying key.
pub fn key_matches_hex(public_key_hex: &str, expected: &VerifyingKey) -> bool {
    match parse_verifying_key_hex(public_key_hex) {
        Ok(key) => key.to_bytes() == expected.to_bytes(),
        Err(_) => false,
    }
}

/// Load a signing key from a 64-hex seed file.
pub fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let bytes = read_limited(path, MAX_KEY_FILE_BYTES)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| OracleError::InvalidKey(format!("{} is not valid UTF-8", path.display())))?;
    parse_signing_key_hex(&text).map_err(|error| match error {
        OracleError::InvalidKey(message) => {
            OracleError::InvalidKey(format!("{}: {message}", path.display()))
        }
        other => other,
    })
}

/// Load a verifying key from a 64-hex public-key file.
pub fn load_verifying_key(path: &Path) -> Result<VerifyingKey> {
    let bytes = read_limited(path, MAX_KEY_FILE_BYTES)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| OracleError::InvalidKey(format!("{} is not valid UTF-8", path.display())))?;
    parse_verifying_key_hex(&text).map_err(|error| match error {
        OracleError::InvalidKey(message) => {
            OracleError::InvalidKey(format!("{}: {message}", path.display()))
        }
        other => other,
    })
}

/// Write a signing key seed to a new file (never overwriting), with best-effort
/// 0600 permissions on Unix. Returns `true` if this call created the file.
pub fn write_signing_key_new(path: &Path, signing_key: &SigningKey) -> Result<bool> {
    let contents = format!("{}\n", hex::encode(signing_key.to_bytes()));
    match write_new_file(path, contents.as_bytes(), true) {
        Ok(()) => Ok(true),
        Err(OracleError::AlreadyExists { .. }) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Write a public key hex file if it does not already exist.
pub fn write_public_key_new(path: &Path, public_key_hex: &str) -> Result<bool> {
    let contents = format!("{public_key_hex}\n");
    match write_new_file(path, contents.as_bytes(), false) {
        Ok(()) => Ok(true),
        Err(OracleError::AlreadyExists { .. }) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Read a public-key file if it exists.
pub fn read_public_key_file(path: &Path) -> Result<Option<VerifyingKey>> {
    match fs::metadata(path) {
        Ok(_) => load_verifying_key(path).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(OracleError::Io {
            path: path.to_path_buf(),
            source: error,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keys_sign_and_verify_strictly() {
        let key = generate_signing_key();
        let public = public_key_hex(&key);
        assert_eq!(public.len(), 64);
        let message = b"qat-oracle.test/1\n{\"hello\":\"world\"}";
        let signature = sign_hex(&key, message);
        assert_eq!(signature.len(), 128);
        assert!(verify_hex(&public, message, &signature).is_ok());
        assert!(verify_hex(&public, b"different", &signature).is_err());
        let other = generate_signing_key();
        assert!(verify_hex(&public_key_hex(&other), message, &signature).is_err());
    }

    #[test]
    fn seed_round_trips_and_malformed_material_is_rejected() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let parsed = parse_signing_key_hex(&hex::encode(key.to_bytes())).unwrap();
        assert_eq!(public_key_hex(&parsed), public_key_hex(&key));
        assert!(parse_signing_key_hex("zz").is_err());
        assert!(parse_signing_key_hex(&"0".repeat(64)).is_ok());
        assert!(parse_verifying_key_hex("not-a-key").is_err());
    }

    #[test]
    fn public_key_hex_is_lowercase() {
        let key = generate_signing_key();
        let public = public_key_hex(&key);
        assert_eq!(public, public.to_ascii_lowercase());
    }
}
