//! Ed25519 ledger key persistence.
//!
//! The ledger uses one long-lived Ed25519 signing key. The key lives in
//! `<ledger root>/keys/ledger.ed25519`, where the ledger root is the directory
//! containing the SQLite database file (for `Ledger::open("/data/ledger.db")`
//! the key is `/data/keys/ledger.ed25519`; for an existing directory argument
//! `Ledger::open("/data/ledger")` the key is `/data/ledger/keys/ledger.ed25519`).
//! [`crate::Ledger::key_path`] reports the resolved location.
//!
//! The key file is JSON:
//!
//! ```json
//! {
//!   "format": "qat-ledger-key/1",
//!   "algorithm": "ed25519",
//!   "secret_key": "<32-byte seed, hex>",
//!   "public_key": "<32-byte public key, hex>",
//!   "created_at_us": 1700000000000000
//! }
//! ```
//!
//! The ledger refuses to silently replace a missing or mismatched key: losing
//! the key must be visible, not papered over by minting a new identity that
//! cannot verify the existing chain. For backwards compatibility with the
//! documented `<ledger dir>/../keys/ledger.ed25519` placement, an existing key
//! at the sibling `keys/` directory above the ledger root is also accepted
//! when the primary location is empty.
//!
//! On Unix the key file is created with mode `0600`. Loading a key that is
//! readable or writable by group or other is refused: a secret that any local
//! account can open is not a signing key the ledger will use. On Windows a
//! newly created key has inheritance removed and is granted only to the
//! current account. Loading a key whose ACL grants Everyone, Users,
//! Authenticated Users, or Guests is refused.
//!
//! In-memory ledgers ([`crate::Ledger::in_memory`]) use a fresh ephemeral key
//! that is never written to disk.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer, SigningKey};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::canonical::now_us;
use crate::error::LedgerError;

/// File name of the persisted Ed25519 key inside the ledger's `keys/` folder.
pub const KEY_FILE_NAME: &str = "ledger.ed25519";

/// Format marker stored in the key file.
pub const KEY_FORMAT: &str = "qat-ledger-key/1";

#[derive(Debug, Serialize, Deserialize)]
struct KeyFile {
    format: String,
    algorithm: String,
    secret_key: String,
    public_key: String,
    created_at_us: i64,
}

/// In-memory signing identity of a ledger. Never prints its secret material.
pub(crate) struct LedgerKey {
    signing: SigningKey,
    public_key_hex: String,
}

impl LedgerKey {
    fn from_signing(signing: SigningKey) -> Self {
        let public_key_hex = hex::encode(signing.verifying_key().to_bytes());
        Self {
            signing,
            public_key_hex,
        }
    }

    /// Lowercase hex of the 32-byte Ed25519 public key.
    pub(crate) fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    /// Sign a 32-byte digest, returning the 64-byte signature.
    pub(crate) fn sign_digest(&self, digest: &[u8; 32]) -> [u8; 64] {
        self.signing.sign(digest).to_bytes()
    }

    /// Sign a 32-byte digest, returning lowercase hex.
    pub(crate) fn sign_digest_hex(&self, digest: &[u8; 32]) -> String {
        hex::encode(self.sign_digest(digest))
    }
}

impl std::fmt::Debug for LedgerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LedgerKey")
            .field("public_key_hex", &self.public_key_hex)
            .finish_non_exhaustive()
    }
}

/// Create an ephemeral key for an in-memory ledger.
pub(crate) fn generate_ephemeral_key() -> LedgerKey {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    LedgerKey::from_signing(SigningKey::from_bytes(&seed))
}

/// Primary key path next to the ledger root.
pub(crate) fn primary_key_path(key_dir: &Path) -> PathBuf {
    key_dir.join(KEY_FILE_NAME)
}

/// Legacy/interface-compatible key path: `<ledger root>/../keys/ledger.ed25519`.
pub(crate) fn sibling_key_path(key_dir: &Path) -> PathBuf {
    key_dir
        .ancestors()
        .nth(2)
        .map(|root| root.join("keys").join(KEY_FILE_NAME))
        .unwrap_or_else(|| primary_key_path(key_dir))
}

fn parse_key_file(path: &Path, text: &str) -> Result<LedgerKey, LedgerError> {
    let record: KeyFile = serde_json::from_str(text).map_err(|error| {
        LedgerError::KeyStore(format!(
            "{} is not a valid key file: {error}",
            path.display()
        ))
    })?;
    if record.format != KEY_FORMAT {
        return Err(LedgerError::KeyStore(format!(
            "{}: unsupported key format {:?} (expected {KEY_FORMAT:?})",
            path.display(),
            record.format
        )));
    }
    if record.algorithm != "ed25519" {
        return Err(LedgerError::KeyStore(format!(
            "{}: unsupported key algorithm {:?}",
            path.display(),
            record.algorithm
        )));
    }
    let seed_bytes = hex::decode(record.secret_key.trim()).map_err(|_| {
        LedgerError::KeyStore(format!("{}: secret_key is not valid hex", path.display()))
    })?;
    let seed: [u8; 32] = seed_bytes.as_slice().try_into().map_err(|_| {
        LedgerError::KeyStore(format!("{}: secret_key must be 32 bytes", path.display()))
    })?;
    let signing = SigningKey::from_bytes(&seed);
    let derived_public = hex::encode(signing.verifying_key().to_bytes());
    if !derived_public.eq_ignore_ascii_case(record.public_key.trim()) {
        return Err(LedgerError::KeyStore(format!(
            "{}: recorded public key does not match the secret key",
            path.display()
        )));
    }
    Ok(LedgerKey {
        signing,
        public_key_hex: derived_public,
    })
}

/// Refuse a key file that group, other, or a broad Windows principal can read.
///
/// Scope and RSI skill keys use the same rule as the ledger key.
pub fn refuse_insecure_key_file(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(path)
            .map_err(|error| format!("cannot read permissions of {}: {error}", path.display()))?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "{} is accessible by group or other (mode {mode:04o}); restrict the key to 0600",
                path.display()
            ));
        }
    }
    #[cfg(windows)]
    {
        windows_refuse_broad_key_acl(path)?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
    }
    Ok(())
}

/// Restrict a newly created key file or keys directory to the current account.
pub fn restrict_new_key_path(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if path.is_dir() { 0o700 } else { 0o600 };
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|error| format!("cannot restrict {}: {error}", path.display()))?;
    }
    #[cfg(windows)]
    {
        windows_restrict_key_path(path)?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
    }
    Ok(())
}

/// Refuse a Unix key file that group or other can read or write, and a Windows
/// key file whose ACL grants a broad local principal.
pub(crate) fn refuse_insecure_key_permissions(path: &Path) -> Result<(), LedgerError> {
    refuse_insecure_key_file(path).map_err(LedgerError::KeyStore)
}

/// Restrict a newly created keys directory to the owner.
fn restrict_key_dir(path: &Path) -> Result<(), LedgerError> {
    restrict_new_key_path(path).map_err(LedgerError::KeyStore)
}

#[cfg(windows)]
fn windows_refuse_broad_key_acl(path: &Path) -> Result<(), String> {
    let output = std::process::Command::new("icacls")
        .arg(path)
        .output()
        .map_err(|error| format!("cannot inspect ACL of {}: {error}", path.display()))?;
    if !output.status.success() {
        return Err(format!(
            "cannot inspect ACL of {}; icacls exited {}",
            path.display(),
            output.status
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
    const BLOCKED: &[&str] = &[
        "everyone:",
        "builtin\\users:",
        "authenticated users:",
        "guests:",
        "builtin\\guests:",
        "s-1-1-0:",
        "s-1-5-11:",
        "s-1-5-32-545:",
        "s-1-5-32-546:",
    ];
    for principal in BLOCKED {
        if text.contains(principal) {
            return Err(format!(
                "{} grants access to other local accounts ({principal}); restrict the key ACL to the owner",
                path.display()
            ));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn windows_restrict_key_path(path: &Path) -> Result<(), String> {
    let whoami = std::process::Command::new("whoami")
        .output()
        .map_err(|error| format!("cannot resolve the current Windows account: {error}"))?;
    if !whoami.status.success() {
        return Err("cannot resolve the current Windows account".to_string());
    }
    let account = String::from_utf8_lossy(&whoami.stdout).trim().to_string();
    if account.is_empty() {
        return Err("cannot resolve the current Windows account".to_string());
    }
    let grant = format!("{account}:(F)");
    // Capture icacls output. Inheriting stdout would write "processed file: ..."
    // onto the proxy JSON-RPC stream and onto `qat wargame --json`.
    let output = std::process::Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant])
        .output()
        .map_err(|error| format!("cannot restrict ACL of {}: {error}", path.display()))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        return Err(format!(
            "cannot restrict ACL of {}; icacls exited {}{}",
            path.display(),
            output.status,
            if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            }
        ));
    }
    Ok(())
}

/// Load and validate an existing key file.
pub(crate) fn load_key_file(path: &Path) -> Result<LedgerKey, LedgerError> {
    refuse_insecure_key_permissions(path)?;
    let text = fs::read_to_string(path).map_err(|error| LedgerError::io(path, error))?;
    parse_key_file(path, &text)
}

/// Resolve the signing key for a ledger.
///
/// * If the primary key (or the sibling compatibility key) exists, it is
///   loaded and checked against `expected_public_key` (the key recorded in
///   ledger metadata, when present).
/// * If no key exists and the ledger already has metadata or records, the
///   function fails with [`LedgerError::KeyMissing`] rather than rotating the
///   identity.
/// * Otherwise a fresh key is generated and written atomically with
///   `create_new`, so two concurrent first opens cannot overwrite each other;
///   the loser of that race loads the winner's key.
pub(crate) fn resolve_key(
    key_dir: &Path,
    expected_public_key: Option<&str>,
    has_records: bool,
) -> Result<(LedgerKey, PathBuf), LedgerError> {
    let primary = primary_key_path(key_dir);
    let sibling = sibling_key_path(key_dir);
    let existing = if primary.is_file() {
        Some(primary.clone())
    } else if sibling.is_file() {
        Some(sibling)
    } else {
        None
    };

    if let Some(path) = existing {
        let key = load_key_file(&path)?;
        if let Some(expected) = expected_public_key {
            if !expected.eq_ignore_ascii_case(key.public_key_hex()) {
                return Err(LedgerError::KeyMismatch {
                    path,
                    expected: expected.to_string(),
                    actual: key.public_key_hex().to_string(),
                });
            }
        }
        return Ok((key, path));
    }

    if expected_public_key.is_some() || has_records {
        return Err(LedgerError::KeyMissing(primary));
    }

    fs::create_dir_all(key_dir).map_err(|error| LedgerError::io(key_dir, error))?;
    restrict_key_dir(key_dir)?;
    let key = generate_ephemeral_key();
    let record = KeyFile {
        format: KEY_FORMAT.to_string(),
        algorithm: "ed25519".to_string(),
        secret_key: hex::encode(key.signing.to_bytes()),
        public_key: key.public_key_hex().to_string(),
        created_at_us: now_us(),
    };
    let mut serialized = serde_json::to_string_pretty(&record)
        .map_err(|error| LedgerError::KeyStore(format!("cannot encode key file: {error}")))?;
    serialized.push('\n');

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    match options.open(&primary) {
        Ok(mut file) => {
            let outcome = file
                .write_all(serialized.as_bytes())
                .and_then(|_| file.sync_all());
            if let Err(error) = outcome {
                let _ = fs::remove_file(&primary);
                return Err(LedgerError::io(&primary, error));
            }
            drop(file);
            if let Err(error) = restrict_new_key_path(&primary) {
                let _ = fs::remove_file(&primary);
                return Err(LedgerError::KeyStore(error));
            }
            Ok((key, primary))
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            // Another opener created the key between the existence check and
            // `create_new`; adopt its key after validating it.
            let loaded = load_key_file(&primary)?;
            if let Some(expected) = expected_public_key {
                if !expected.eq_ignore_ascii_case(loaded.public_key_hex()) {
                    return Err(LedgerError::KeyMismatch {
                        path: primary,
                        expected: expected.to_string(),
                        actual: loaded.public_key_hex().to_string(),
                    });
                }
            }
            Ok((loaded, primary))
        }
        Err(error) => Err(LedgerError::io(&primary, error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn generated_key_signs_and_verifies() {
        use crate::canonical::{blake3_digest_of, verify_signature};

        let key = generate_ephemeral_key();
        let digest = blake3_digest_of(b"key test");
        let signature = key.sign_digest(&digest);
        assert_eq!(signature.len(), 64);
        assert!(verify_signature(key.public_key_hex(), &digest, &hex::encode(signature)).is_ok());
        assert_eq!(key.public_key_hex().len(), 64);
    }

    #[test]
    fn resolve_key_creates_persists_and_reloads() {
        let dir = tempdir().expect("tempdir");
        let key_dir = dir.path().join("keys");
        let (first, path) = resolve_key(&key_dir, None, false).expect("create key");
        assert_eq!(path, key_dir.join(KEY_FILE_NAME));
        assert!(path.is_file());
        let metadata = fs::read_to_string(&path).expect("read key file");
        assert!(metadata.contains("qat-ledger-key/1"));
        assert!(metadata.contains("ed25519"));

        let (reloaded, reloaded_path) =
            resolve_key(&key_dir, Some(first.public_key_hex()), true).expect("reload key");
        assert_eq!(reloaded_path, path);
        assert_eq!(reloaded.public_key_hex(), first.public_key_hex());
    }

    #[test]
    fn resolve_key_refuses_missing_key_for_existing_ledger() {
        let dir = tempdir().expect("tempdir");
        let key_dir = dir.path().join("keys");
        let error = resolve_key(&key_dir, Some(&"ab".repeat(32)), true).expect_err("missing key");
        assert!(matches!(error, LedgerError::KeyMissing(_)));
        assert!(!key_dir.exists());
    }

    #[test]
    fn resolve_key_reports_key_mismatch() {
        let dir = tempdir().expect("tempdir");
        let key_dir = dir.path().join("keys");
        let (first, path) = resolve_key(&key_dir, None, false).expect("create key");
        let wrong = "00".repeat(32);
        assert_ne!(wrong, first.public_key_hex());
        let error = resolve_key(&key_dir, Some(&wrong), true).expect_err("mismatch");
        match error {
            LedgerError::KeyMismatch {
                path: reported,
                expected,
                actual,
            } => {
                assert_eq!(reported, path);
                assert_eq!(expected, wrong);
                assert_eq!(actual, first.public_key_hex());
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn corrupt_key_files_are_rejected_not_replaced() {
        let dir = tempdir().expect("tempdir");
        let key_dir = dir.path().join("keys");
        fs::create_dir_all(&key_dir).expect("mkdir");
        let path = key_dir.join(KEY_FILE_NAME);
        fs::write(&path, b"{not json").expect("write corrupt key");
        restrict_owner_only(&path);
        let error = resolve_key(&key_dir, None, false).expect_err("corrupt key");
        assert!(matches!(error, LedgerError::KeyStore(_)));
        assert_eq!(fs::read(&path).expect("still there"), b"{not json");

        let mut record = KeyFile {
            format: KEY_FORMAT.to_string(),
            algorithm: "ed25519".to_string(),
            secret_key: "11".repeat(32),
            public_key: "22".repeat(32),
            created_at_us: 1,
        };
        fs::write(&path, serde_json::to_vec(&record).expect("json")).expect("write");
        restrict_owner_only(&path);
        assert!(matches!(
            resolve_key(&key_dir, None, false).expect_err("mismatched public key"),
            LedgerError::KeyStore(_)
        ));
        record.public_key = hex::encode(
            SigningKey::from_bytes(&[0x11u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        record.secret_key = "11".repeat(31);
        fs::write(&path, serde_json::to_vec(&record).expect("json")).expect("write");
        restrict_owner_only(&path);
        assert!(matches!(
            resolve_key(&key_dir, None, false).expect_err("short seed"),
            LedgerError::KeyStore(_)
        ));
    }

    fn restrict_owner_only(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        }
        #[cfg(not(unix))]
        {
            let _ = path;
        }
    }

    #[cfg(unix)]
    #[test]
    fn created_key_is_owner_only_and_world_readable_key_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().expect("tempdir");
        let key_dir = dir.path().join("keys");
        let (_, path) = resolve_key(&key_dir, None, false).expect("create key");
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "new ledger key must be owner-only");
        let dir_mode = fs::metadata(&key_dir)
            .expect("dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "new keys directory must be owner-only");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        let error = resolve_key(&key_dir, None, true).expect_err("world-readable key");
        match error {
            LedgerError::KeyStore(reason) => {
                assert!(
                    reason.contains("0600") || reason.contains("group or other"),
                    "unexpected reason: {reason}"
                );
            }
            other => panic!("unexpected error: {other}"),
        }
        let still = fs::metadata(&path)
            .expect("still there")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(still, 0o644, "refusing a loose key must not rewrite it");
    }

    #[cfg(windows)]
    #[test]
    fn windows_key_readable_by_everyone_is_refused() {
        let dir = tempdir().expect("tempdir");
        let key_dir = dir.path().join("keys");
        let (_, path) = resolve_key(&key_dir, None, false).expect("create key");
        resolve_key(&key_dir, None, true).expect("owner-only key loads");
        let status = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/grant", "Everyone:R"])
            .status()
            .expect("icacls");
        assert!(status.success(), "granting Everyone read must succeed");
        let error = resolve_key(&key_dir, None, true).expect_err("Everyone-readable key");
        match error {
            LedgerError::KeyStore(reason) => {
                assert!(
                    reason.contains("Everyone") || reason.contains("other"),
                    "unexpected reason: {reason}"
                );
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn sibling_key_location_is_accepted_for_compatibility() {
        let dir = tempdir().expect("tempdir");
        let root = dir.path().join("ledger");
        let key_dir = root.join("keys");
        fs::create_dir_all(root.join("..").join("keys")).expect("mkdir sibling");
        let sibling = root
            .parent()
            .expect("parent")
            .join("keys")
            .join(KEY_FILE_NAME);
        fs::write(
            &sibling,
            serde_json::to_vec(&KeyFile {
                format: KEY_FORMAT.to_string(),
                algorithm: "ed25519".to_string(),
                secret_key: "33".repeat(32),
                public_key: hex::encode(
                    SigningKey::from_bytes(&[0x33u8; 32])
                        .verifying_key()
                        .to_bytes(),
                ),
                created_at_us: 1,
            })
            .expect("json"),
        )
        .expect("write sibling key");
        restrict_owner_only(&sibling);
        let (key, path) = resolve_key(&key_dir, None, false).expect("sibling key");
        assert_eq!(path, sibling);
        assert_eq!(key.public_key_hex().len(), 64);
    }
}
