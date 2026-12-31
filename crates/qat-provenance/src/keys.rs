//! Ed25519 key generation, persistence and pinned public keys.
//!
//! Private key file (`provenance.key`, created `0600` on Unix, never overwritten):
//!
//! ```json
//! {
//!   "format": "qat-provenance-key/1",
//!   "algorithm": "ed25519",
//!   "secret_key": "<32-byte seed, lowercase hex>",
//!   "public_key": "<32-byte public key, lowercase hex>",
//!   "key_id": "<lowercase hex SHA-256 of the raw 32-byte public key>",
//!   "created_at": "2026-01-01T00:00:00Z"
//! }
//! ```
//!
//! Public key file (`provenance.pub`):
//!
//! ```json
//! {
//!   "format": "qat-provenance-pubkey/1",
//!   "algorithm": "ed25519",
//!   "public_key": "<32-byte public key, lowercase hex>",
//!   "key_id": "<lowercase hex SHA-256 of the raw 32-byte public key>"
//! }
//! ```
//!
//! [`PinnedPublicKey::load`] also accepts a bare 64-character hex public key.
//! The `key_id` is always derived from the public key bytes; a file whose
//! recorded `key_id` disagrees with its public key is rejected.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::canonical::sha256_hex;
use crate::error::ProvenanceError;

/// Format marker stored in the private key file.
pub const PRIVATE_KEY_FORMAT: &str = "qat-provenance-key/1";
/// Format marker stored in the public key file.
pub const PUBLIC_KEY_FORMAT: &str = "qat-provenance-pubkey/1";
/// Default private key file name written by `qat provenance keygen`.
pub const PRIVATE_KEY_FILE: &str = "provenance.key";
/// Default public key file name written by `qat provenance keygen`.
pub const PUBLIC_KEY_FILE: &str = "provenance.pub";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateKeyFile {
    format: String,
    algorithm: String,
    secret_key: String,
    public_key: String,
    key_id: String,
    created_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicKeyFile {
    format: String,
    algorithm: String,
    public_key: String,
    key_id: String,
}

fn io_error(path: &Path, source: std::io::Error) -> ProvenanceError {
    ProvenanceError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// In-memory Ed25519 signing key. Never prints its secret material.
pub struct ProvenanceKey {
    signing: SigningKey,
}

impl ProvenanceKey {
    /// Generate a fresh key from the operating system CSPRNG.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    /// Construct a key from a raw 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    /// Lowercase hex of the 32-byte Ed25519 public key.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }

    /// SHA-256 hex of the raw public key bytes.
    pub fn key_id(&self) -> String {
        sha256_hex(&self.signing.verifying_key().to_bytes())
    }

    /// The public half, ready for pinning.
    pub fn pinned(&self) -> PinnedPublicKey {
        PinnedPublicKey {
            public_key: self.public_key_hex(),
            key_id: self.key_id(),
        }
    }

    /// Sign arbitrary bytes and return the 64-byte signature as lowercase hex.
    pub fn sign(&self, message: &[u8]) -> String {
        hex::encode(self.signing.sign(message).to_bytes())
    }

    /// Persist the private key. Refuses to overwrite an existing file and uses
    /// `0600` permissions on Unix.
    pub fn write_private(&self, path: &Path) -> Result<(), ProvenanceError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
            }
        }
        let record = PrivateKeyFile {
            format: PRIVATE_KEY_FORMAT.to_string(),
            algorithm: "ed25519".to_string(),
            secret_key: hex::encode(self.signing.to_bytes()),
            public_key: self.public_key_hex(),
            key_id: self.key_id(),
            created_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        };
        let mut serialized = serde_json::to_string_pretty(&record)
            .map_err(|error| ProvenanceError::Key(format!("cannot encode key file: {error}")))?;
        serialized.push('\n');

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(ProvenanceError::Key(format!(
                    "{} already exists; refusing to overwrite a private key",
                    path.display()
                )));
            }
            Err(error) => return Err(io_error(path, error)),
        };
        let outcome = file
            .write_all(serialized.as_bytes())
            .and_then(|_| file.sync_all());
        if let Err(error) = outcome {
            let _ = fs::remove_file(path);
            return Err(io_error(path, error));
        }
        Ok(())
    }

    /// Persist the public key. Refuses to overwrite an existing file.
    pub fn write_public(&self, path: &Path) -> Result<(), ProvenanceError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
            }
        }
        let record = PublicKeyFile {
            format: PUBLIC_KEY_FORMAT.to_string(),
            algorithm: "ed25519".to_string(),
            public_key: self.public_key_hex(),
            key_id: self.key_id(),
        };
        let mut serialized = serde_json::to_string_pretty(&record)
            .map_err(|error| ProvenanceError::Key(format!("cannot encode key file: {error}")))?;
        serialized.push('\n');

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = match options.open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(ProvenanceError::Key(format!(
                    "{} already exists; refusing to overwrite a public key",
                    path.display()
                )));
            }
            Err(error) => return Err(io_error(path, error)),
        };
        let outcome = file
            .write_all(serialized.as_bytes())
            .and_then(|_| file.sync_all());
        if let Err(error) = outcome {
            let _ = fs::remove_file(path);
            return Err(io_error(path, error));
        }
        Ok(())
    }

    /// Load and validate a private key file. On Unix, a key readable or
    /// writable by group or other is refused rather than used.
    pub fn load_private(path: &Path) -> Result<Self, ProvenanceError> {
        refuse_insecure_key_permissions(path)?;
        let text = fs::read_to_string(path).map_err(|error| io_error(path, error))?;
        let record: PrivateKeyFile = serde_json::from_str(&text).map_err(|error| {
            ProvenanceError::Key(format!(
                "{} is not a valid qat-provenance-key/1 file: {error}",
                path.display()
            ))
        })?;
        if record.format != PRIVATE_KEY_FORMAT {
            return Err(ProvenanceError::Key(format!(
                "{}: unsupported key format {:?} (expected {PRIVATE_KEY_FORMAT:?})",
                path.display(),
                record.format
            )));
        }
        if record.algorithm != "ed25519" {
            return Err(ProvenanceError::Key(format!(
                "{}: unsupported key algorithm {:?}",
                path.display(),
                record.algorithm
            )));
        }
        let seed_bytes = hex::decode(record.secret_key.trim()).map_err(|_| {
            ProvenanceError::Key(format!("{}: secret_key is not valid hex", path.display()))
        })?;
        let seed: [u8; 32] = seed_bytes.as_slice().try_into().map_err(|_| {
            ProvenanceError::Key(format!("{}: secret_key must be 32 bytes", path.display()))
        })?;
        let key = Self::from_seed(seed);
        if !key
            .public_key_hex()
            .eq_ignore_ascii_case(record.public_key.trim())
        {
            return Err(ProvenanceError::Key(format!(
                "{}: recorded public_key does not match the secret key",
                path.display()
            )));
        }
        if !key.key_id().eq_ignore_ascii_case(record.key_id.trim()) {
            return Err(ProvenanceError::Key(format!(
                "{}: recorded key_id does not match the public key",
                path.display()
            )));
        }
        Ok(key)
    }
}

impl std::fmt::Debug for ProvenanceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvenanceKey")
            .field("public_key", &self.public_key_hex())
            .field("key_id", &self.key_id())
            .finish_non_exhaustive()
    }
}

/// A public key that a verifier trusts because the operator pinned it out of band.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedPublicKey {
    public_key: String,
    key_id: String,
}

impl PinnedPublicKey {
    /// Parse and validate a 64-character lowercase hex Ed25519 public key.
    pub fn from_public_hex(text: &str) -> Result<Self, ProvenanceError> {
        let public_key = text.trim();
        if public_key.len() != 64
            || !public_key
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ProvenanceError::Key(
                "public key must be 64 lowercase hex characters".to_string(),
            ));
        }
        let bytes = hex::decode(public_key)
            .map_err(|_| ProvenanceError::Key("public key is not valid hex".to_string()))?;
        let array: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| ProvenanceError::Key("public key must be 32 bytes".to_string()))?;
        VerifyingKey::from_bytes(&array).map_err(|error| {
            ProvenanceError::Key(format!("invalid Ed25519 public key: {error}"))
        })?;
        let key_id = sha256_hex(&array);
        Ok(Self {
            public_key: public_key.to_string(),
            key_id,
        })
    }

    /// Load a pinned key from a public key file (JSON or bare hex).
    pub fn load(path: &Path) -> Result<Self, ProvenanceError> {
        let text = fs::read_to_string(path).map_err(|error| io_error(path, error))?;
        let trimmed = text.trim();
        if !trimmed.starts_with('{') {
            return Self::from_public_hex(trimmed);
        }
        let record: PublicKeyFile = serde_json::from_str(trimmed).map_err(|error| {
            ProvenanceError::Key(format!(
                "{} is not a valid qat-provenance-pubkey/1 file: {error}",
                path.display()
            ))
        })?;
        if record.format != PUBLIC_KEY_FORMAT {
            return Err(ProvenanceError::Key(format!(
                "{}: unsupported public key format {:?} (expected {PUBLIC_KEY_FORMAT:?})",
                path.display(),
                record.format
            )));
        }
        if record.algorithm != "ed25519" {
            return Err(ProvenanceError::Key(format!(
                "{}: unsupported key algorithm {:?}",
                path.display(),
                record.algorithm
            )));
        }
        let key = Self::from_public_hex(&record.public_key)?;
        if !key.key_id().eq_ignore_ascii_case(record.key_id.trim()) {
            return Err(ProvenanceError::Key(format!(
                "{}: recorded key_id does not match the public key",
                path.display()
            )));
        }
        Ok(key)
    }

    /// Lowercase hex of the 32-byte Ed25519 public key.
    pub fn public_key_hex(&self) -> &str {
        &self.public_key
    }

    /// Lowercase hex SHA-256 of the raw 32-byte public key.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Verify a hex Ed25519 signature over arbitrary bytes using strict
    /// verification (rejecting malleable and small-order signatures).
    pub fn verify(&self, message: &[u8], signature_hex: &str) -> Result<(), ProvenanceError> {
        let bytes = hex::decode(signature_hex)
            .map_err(|_| ProvenanceError::Signature("signature is not valid hex".to_string()))?;
        let signature = Signature::from_slice(&bytes).map_err(|error| {
            ProvenanceError::Signature(format!("signature must be 64 bytes: {error}"))
        })?;
        let public: [u8; 32] = hex::decode(&self.public_key)
            .ok()
            .and_then(|bytes| bytes.as_slice().try_into().ok())
            .ok_or_else(|| ProvenanceError::Key("pinned public key is not 32 bytes".to_string()))?;
        let verifying_key = VerifyingKey::from_bytes(&public).map_err(|error| {
            ProvenanceError::Key(format!("invalid Ed25519 public key: {error}"))
        })?;
        verifying_key
            .verify_strict(message, &signature)
            .map_err(|error| {
                ProvenanceError::Signature(format!(
                    "Ed25519 signature does not verify under the pinned public key: {error}"
                ))
            })
    }
}

/// Refuse a Unix private key file that group or other can read or write.
fn refuse_insecure_key_permissions(path: &Path) -> Result<(), ProvenanceError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(path).map_err(|error| io_error(path, error))?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(ProvenanceError::Key(format!(
                "{} is accessible by group or other (mode {mode:04o}); restrict the private key to 0600",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn key_id_is_sha256_of_public_key_and_signatures_verify() {
        let key = ProvenanceKey::from_seed([7u8; 32]);
        assert_eq!(key.public_key_hex().len(), 64);
        assert_eq!(key.key_id().len(), 64);
        let signature = key.sign(b"message");
        assert_eq!(signature.len(), 128);
        key.pinned()
            .verify(b"message", &signature)
            .expect("valid signature");
        assert!(key.pinned().verify(b"other message", &signature).is_err());

        let other = ProvenanceKey::from_seed([8u8; 32]);
        assert!(other.pinned().verify(b"message", &signature).is_err());
    }

    #[test]
    fn private_and_public_key_files_round_trip_and_never_overwrite() {
        let dir = tempdir().expect("tempdir");
        let private_path = dir.path().join("keys").join(PRIVATE_KEY_FILE);
        let public_path = dir.path().join("keys").join(PUBLIC_KEY_FILE);
        let key = ProvenanceKey::generate();
        key.write_private(&private_path).expect("write private");
        key.write_public(&public_path).expect("write public");

        let loaded = ProvenanceKey::load_private(&private_path).expect("load private");
        assert_eq!(loaded.public_key_hex(), key.public_key_hex());
        assert_eq!(loaded.key_id(), key.key_id());
        let pinned = PinnedPublicKey::load(&public_path).expect("load public");
        assert_eq!(pinned, key.pinned());
        assert_eq!(pinned.public_key_hex(), key.public_key_hex());

        let error = key.write_private(&private_path).expect_err("no overwrite");
        assert!(error.to_string().contains("refusing to overwrite"));
        let error = key.write_public(&public_path).expect_err("no overwrite");
        assert!(error.to_string().contains("refusing to overwrite"));

        let text = fs::read_to_string(&private_path).expect("read private");
        assert!(!format!("{key:?}").contains(&hex::encode([7u8; 32])));
        assert!(!format!("{key:?}").contains("secret"));
        assert!(text.contains(PRIVATE_KEY_FORMAT));
    }

    #[test]
    fn tampered_public_key_files_are_rejected() {
        let dir = tempdir().expect("tempdir");
        let key = ProvenanceKey::from_seed([9u8; 32]);
        let private_path = dir.path().join("p.key");
        let public_path = dir.path().join("p.pub");
        key.write_private(&private_path).expect("write private");
        key.write_public(&public_path).expect("write public");

        // key_id that does not match the public key
        let text = fs::read_to_string(&public_path).expect("read public");
        let mut value: serde_json::Value = serde_json::from_str(&text).expect("json");
        value["key_id"] = serde_json::Value::String("00".repeat(32));
        fs::write(&public_path, value.to_string()).expect("write");
        assert!(PinnedPublicKey::load(&public_path).is_err());

        // private key whose recorded public key does not match the seed
        let text = fs::read_to_string(&private_path).expect("read private");
        let mut value: serde_json::Value = serde_json::from_str(&text).expect("json");
        value["public_key"] = serde_json::Value::String("11".repeat(32));
        fs::write(&private_path, value.to_string()).expect("write");
        assert!(ProvenanceKey::load_private(&private_path).is_err());

        // raw hex is accepted for pinning
        fs::write(&public_path, key.public_key_hex()).expect("write raw hex");
        assert_eq!(
            PinnedPublicKey::load(&public_path).expect("raw hex"),
            key.pinned()
        );
    }

    #[cfg(unix)]
    #[test]
    fn loose_private_key_permissions_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("p.key");
        let key = ProvenanceKey::generate();
        key.write_private(&path).expect("write");
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(ProvenanceKey::load_private(&path).is_err());
    }
}
