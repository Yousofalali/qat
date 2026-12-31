//! Local durable storage under `<home>/oracle`.
//!
//! Layout:
//!
//! ```text
//! <home>/oracle/
//!   keys/request-service.ed25519   Ed25519 seed, 64 hex (secret)
//!   keys/operator.ed25519          Ed25519 seed, 64 hex (secret)
//!   keys/request-service.pub       service public key, 64 hex
//!   keys/operator.pub              operator public key, 64 hex
//!   requests/<request_id>.json     signed qat-oracle.request/1 receipts
//!   responses/<request_id>.json    signed qat-oracle.response/1 receipts
//! ```
//!
//! Files are written to a temporary name, fsynced, and published without
//! overwriting an existing path (`hard_link` where available, otherwise a
//! checked rename). Existing requests and responses are never overwritten.
//! On Unix, newly created Oracle directories are mode 0700 and private key
//! files are mode 0600. Windows relies on the user-profile ACL; this is not a
//! hardware keystore and not hardened against a compromised user account.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::{OracleError, Result};
use crate::keys::{
    self, load_verifying_key, parse_verifying_key_hex, public_key_hex, read_public_key_file,
    write_public_key_new, write_signing_key_new, OPERATOR_KEY_FILE, OPERATOR_PUB_FILE,
    SERVICE_KEY_FILE, SERVICE_PUB_FILE,
};
use crate::model::{validate_request_id, Request, Response};
use crate::verify::PinnedKeys;

/// Maximum receipt file size we will read (2 MiB).
pub const MAX_RECEIPT_BYTES: usize = 2 * 1024 * 1024;

const NOTE_INIT: &str = "Local software Ed25519 keys in unencrypted seed files. \
Anyone who can read <home>/oracle/keys can sign requests or decisions. \
This is a single-operator prototype: no stake, quorum, SLA, hardware attestation, \
trusted timestamp, or proof that the operator is competent or actually human.";

/// A request and its operator response loaded from files.
#[derive(Debug, Clone)]
pub struct ReceiptPair {
    /// The signed request receipt.
    pub request: Request,
    /// The signed operator response receipt.
    pub response: Response,
}

/// Result of initializing an Oracle home.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitReport {
    /// Base QAT home directory.
    pub home: PathBuf,
    /// Oracle root (`<home>/oracle`).
    pub oracle_root: PathBuf,
    /// Key directory.
    pub keys_dir: PathBuf,
    /// Request-service private seed file.
    pub service_key_path: PathBuf,
    /// Operator private seed file.
    pub operator_key_path: PathBuf,
    /// Request-service public key file.
    pub service_public_key_path: PathBuf,
    /// Operator public key file.
    pub operator_public_key_path: PathBuf,
    /// Request-service public key, 64 lowercase hex.
    pub service_public_key: String,
    /// Operator public key, 64 lowercase hex.
    pub operator_public_key: String,
    /// Whether this invocation created the request-service key.
    pub created_service_key: bool,
    /// Whether this invocation created the operator key.
    pub created_operator_key: bool,
    /// Honest description of what was created.
    pub note: String,
}

/// Handle for the local Oracle state rooted at `<home>/oracle`.
#[derive(Debug, Clone)]
pub struct OracleHome {
    base: PathBuf,
}

impl OracleHome {
    /// Create a handle for base directory `base`. State is stored under
    /// `base/oracle`.
    pub fn new(base: impl Into<PathBuf>) -> Self {
        Self { base: base.into() }
    }

    /// The base QAT home directory.
    pub fn base(&self) -> &Path {
        &self.base
    }

    /// `<home>/oracle`.
    pub fn oracle_root(&self) -> PathBuf {
        self.base.join("oracle")
    }

    /// `<home>/oracle/keys`.
    pub fn keys_dir(&self) -> PathBuf {
        self.oracle_root().join("keys")
    }

    /// `<home>/oracle/requests`.
    pub fn requests_dir(&self) -> PathBuf {
        self.oracle_root().join("requests")
    }

    /// `<home>/oracle/responses`.
    pub fn responses_dir(&self) -> PathBuf {
        self.oracle_root().join("responses")
    }

    /// Request-service seed file.
    pub fn service_key_path(&self) -> PathBuf {
        self.keys_dir().join(SERVICE_KEY_FILE)
    }

    /// Operator seed file.
    pub fn operator_key_path(&self) -> PathBuf {
        self.keys_dir().join(OPERATOR_KEY_FILE)
    }

    /// Request-service public key file.
    pub fn service_pub_path(&self) -> PathBuf {
        self.keys_dir().join(SERVICE_PUB_FILE)
    }

    /// Operator public key file.
    pub fn operator_pub_path(&self) -> PathBuf {
        self.keys_dir().join(OPERATOR_PUB_FILE)
    }

    /// Resolve a request id to its receipt path. The id is validated first, so
    /// ids supplied by an agent cannot traverse outside the requests directory.
    pub fn request_path(&self, request_id: &str) -> Result<PathBuf> {
        validate_request_id(request_id).map_err(OracleError::InvalidArgument)?;
        Ok(self.requests_dir().join(format!("{request_id}.json")))
    }

    /// Resolve a request id to its response path. The id is validated first.
    pub fn response_path(&self, request_id: &str) -> Result<PathBuf> {
        validate_request_id(request_id).map_err(OracleError::InvalidArgument)?;
        Ok(self.responses_dir().join(format!("{request_id}.json")))
    }

    /// Create directories and key pairs. Idempotent: existing keys and public
    /// key files are never overwritten, and a mismatched public-key file is an
    /// error rather than a silent replacement.
    pub fn init(&self) -> Result<InitReport> {
        ensure_private_dir(&self.oracle_root())?;
        ensure_private_dir(&self.keys_dir())?;
        ensure_private_dir(&self.requests_dir())?;
        ensure_private_dir(&self.responses_dir())?;

        let (service_key, created_service_key) =
            load_or_create_signing_key(&self.service_key_path())?;
        let (operator_key, created_operator_key) =
            load_or_create_signing_key(&self.operator_key_path())?;
        let service_public_key = public_key_hex(&service_key);
        let operator_public_key = public_key_hex(&operator_key);
        if service_public_key == operator_public_key {
            return Err(OracleError::InvalidKey(format!(
                "request-service and operator keys must be distinct; delete {} and {} and run init again",
                self.service_key_path().display(),
                self.operator_key_path().display()
            )));
        }
        ensure_public_key_file(&self.service_pub_path(), &service_public_key)?;
        ensure_public_key_file(&self.operator_pub_path(), &operator_public_key)?;

        Ok(InitReport {
            home: self.base.clone(),
            oracle_root: self.oracle_root(),
            keys_dir: self.keys_dir(),
            service_key_path: self.service_key_path(),
            operator_key_path: self.operator_key_path(),
            service_public_key_path: self.service_pub_path(),
            operator_public_key_path: self.operator_pub_path(),
            service_public_key,
            operator_public_key,
            created_service_key,
            created_operator_key,
            note: NOTE_INIT.to_string(),
        })
    }

    /// Load the request-service signing key.
    pub fn load_service_key(&self) -> Result<SigningKey> {
        let path = self.service_key_path();
        keys::load_signing_key(&path).map_err(|error| match error {
            OracleError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
                OracleError::NotInitialized {
                    message: format!(
                        "missing request-service key at {}; run `qat-oracle init --home {}` first",
                        path.display(),
                        self.base.display()
                    ),
                }
            }
            other => other,
        })
    }

    /// Load the operator signing key.
    pub fn load_operator_key(&self) -> Result<SigningKey> {
        let path = self.operator_key_path();
        keys::load_signing_key(&path).map_err(|error| match error {
            OracleError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
                OracleError::NotInitialized {
                    message: format!(
                        "missing operator key at {}; run `qat-oracle init --home {}` first",
                        path.display(),
                        self.base.display()
                    ),
                }
            }
            other => other,
        })
    }

    /// The trusted request-service public key for this home: the `.pub` file if
    /// present, otherwise derived from the private seed file.
    pub fn service_public_key(&self) -> Result<VerifyingKey> {
        if let Some(key) = read_public_key_file(&self.service_pub_path())? {
            return Ok(key);
        }
        match self.load_service_key() {
            Ok(signing) => Ok(signing.verifying_key()),
            Err(OracleError::NotInitialized { .. }) => Err(self.not_initialized()),
            Err(error) => Err(error),
        }
    }

    /// The trusted operator public key for this home: the `.pub` file if
    /// present, otherwise derived from the private seed file.
    pub fn operator_public_key(&self) -> Result<VerifyingKey> {
        if let Some(key) = read_public_key_file(&self.operator_pub_path())? {
            return Ok(key);
        }
        match self.load_operator_key() {
            Ok(signing) => Ok(signing.verifying_key()),
            Err(OracleError::NotInitialized { .. }) => Err(self.not_initialized()),
            Err(error) => Err(error),
        }
    }

    /// Pinned service and operator public keys for this home.
    pub fn pinned_keys(&self) -> Result<PinnedKeys> {
        let service = self.service_public_key()?;
        let operator = self.operator_public_key()?;
        PinnedKeys::from_verifying_keys(service, operator)
    }

    fn not_initialized(&self) -> OracleError {
        OracleError::NotInitialized {
            message: format!(
                "Oracle home {} is not initialized; run `qat-oracle init --home {}` first",
                self.oracle_root().display(),
                self.base.display()
            ),
        }
    }

    /// Persist a signed request. Fails if the request file already exists.
    pub fn save_request(&self, request: &Request) -> Result<PathBuf> {
        let path = self.request_path(&request.request_id)?;
        // Store compact JSON. Whitespace is not signed, and compact storage
        // keeps the on-disk size close to the canonical size for deeply nested
        // action/context values (pretty-printing can expand dramatically).
        let mut text = serde_json::to_string(request)
            .map_err(|error| OracleError::Serialization(error.to_string()))?;
        text.push('\n');
        write_new_file(&path, text.as_bytes(), false)?;
        Ok(path)
    }

    /// Persist a signed response. Fails with [`OracleError::ResponseExists`] if
    /// a response for the request already exists; decisions are final and are
    /// never overwritten by this crate.
    pub fn save_response(&self, response: &Response) -> Result<PathBuf> {
        let path = self.response_path(&response.request_id)?;
        let mut text = serde_json::to_string(response)
            .map_err(|error| OracleError::Serialization(error.to_string()))?;
        text.push('\n');
        match write_new_file(&path, text.as_bytes(), false) {
            Ok(()) => Ok(path),
            Err(OracleError::AlreadyExists { .. }) => {
                Err(OracleError::ResponseExists(response.request_id.clone()))
            }
            Err(error) => Err(error),
        }
    }

    /// Load a request receipt by id.
    pub fn load_request(&self, request_id: &str) -> Result<Request> {
        let path = self.request_path(request_id)?;
        match load_json_file::<Request>(&path, MAX_RECEIPT_BYTES) {
            Ok(request) => Ok(request),
            Err(OracleError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                Err(OracleError::RequestNotFound(request_id.to_string()))
            }
            Err(error) => Err(error),
        }
    }

    /// Load a response receipt by id, or `None` when the operator has not
    /// answered yet.
    pub fn load_response(&self, request_id: &str) -> Result<Option<Response>> {
        let path = self.response_path(request_id)?;
        match read_limited_optional(&path, MAX_RECEIPT_BYTES)? {
            None => Ok(None),
            Some(bytes) => {
                serde_json::from_slice(&bytes)
                    .map(Some)
                    .map_err(|error| OracleError::InvalidJson {
                        path,
                        message: error.to_string(),
                    })
            }
        }
    }
}

/// The default base home: `$QAT_HOME` if set, else `~/.qat` (`%USERPROFILE%`
/// on Windows), else `./.qat`. State is stored under `<base>/oracle`.
pub fn default_home() -> PathBuf {
    if let Some(value) = std::env::var_os("QAT_HOME") {
        if !value.is_empty() {
            return PathBuf::from(value);
        }
    }
    if let Some(value) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        if !value.is_empty() {
            return PathBuf::from(value).join(".qat");
        }
    }
    if let (Some(drive), Some(path)) = (std::env::var_os("HOMEDRIVE"), std::env::var_os("HOMEPATH"))
    {
        if !drive.is_empty() && !path.is_empty() {
            let mut home = PathBuf::from(drive);
            home.push(path);
            return home.join(".qat");
        }
    }
    PathBuf::from(".qat")
}

/// Initialize an Oracle home. See [`OracleHome::init`].
pub fn init_home(home: &OracleHome) -> Result<InitReport> {
    home.init()
}

/// Load a request receipt from an explicit file path (offline verification).
pub fn load_request_file(path: &Path) -> Result<Request> {
    load_json_file::<Request>(path, MAX_RECEIPT_BYTES)
}

/// Load a response receipt from an explicit file path (offline verification).
pub fn load_response_file(path: &Path) -> Result<Response> {
    load_json_file::<Response>(path, MAX_RECEIPT_BYTES)
}

/// Load a request/response pair from explicit paths.
pub fn load_receipt_files(request_path: &Path, response_path: &Path) -> Result<ReceiptPair> {
    Ok(ReceiptPair {
        request: load_request_file(request_path)?,
        response: load_response_file(response_path)?,
    })
}

fn load_or_create_signing_key(path: &Path) -> Result<(SigningKey, bool)> {
    if path.exists() {
        return keys::load_signing_key(path).map(|key| (key, false));
    }
    let generated = keys::generate_signing_key();
    if write_signing_key_new(path, &generated)? {
        Ok((generated, true))
    } else {
        // Another process created the key concurrently; use the existing seed.
        keys::load_signing_key(path).map(|key| (key, false))
    }
}

fn ensure_public_key_file(path: &Path, expected_hex: &str) -> Result<()> {
    if path.exists() {
        let found = load_verifying_key(path)?;
        if keys::verifying_key_hex(&found) != expected_hex {
            return Err(OracleError::InvalidKey(format!(
                "{} does not match the private key in {}; refusing to overwrite it",
                path.display(),
                path.parent()
                    .map(|parent| parent.display().to_string())
                    .unwrap_or_else(|| "the key directory".to_string())
            )));
        }
        return Ok(());
    }
    let _ = parse_verifying_key_hex(expected_hex)?;
    if write_public_key_new(path, expected_hex)? {
        return Ok(());
    }
    let found = load_verifying_key(path)?;
    if keys::verifying_key_hex(&found) == expected_hex {
        Ok(())
    } else {
        Err(OracleError::InvalidKey(format!(
            "{} was created concurrently with different contents",
            path.display()
        )))
    }
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    match fs::metadata(path) {
        Ok(metadata) => {
            if metadata.is_dir() {
                return Ok(());
            }
            return Err(OracleError::InvalidArgument(format!(
                "{} exists but is not a directory",
                path.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(OracleError::Io {
                path: path.to_path_buf(),
                source: error,
            })
        }
    }
    fs::create_dir_all(path).map_err(|error| OracleError::Io {
        path: path.to_path_buf(),
        source: error,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn io_error(path: &Path, source: std::io::Error) -> OracleError {
    OracleError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Read at most `limit` bytes from `path`. Refuses larger files before reading
/// their full contents.
pub(crate) fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(|error| io_error(path, error))?;
    read_open_limited(path, file, limit)
}

/// Read at most `limit` bytes, returning `Ok(None)` when the file is missing.
pub(crate) fn read_limited_optional(path: &Path, limit: usize) -> Result<Option<Vec<u8>>> {
    match File::open(path) {
        Ok(file) => read_open_limited(path, file, limit).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_error(path, error)),
    }
}

fn read_open_limited(path: &Path, file: File, limit: usize) -> Result<Vec<u8>> {
    let metadata = file.metadata().map_err(|error| io_error(path, error))?;
    if metadata.len() > limit as u64 {
        return Err(OracleError::FileTooLarge {
            path: path.to_path_buf(),
            limit,
        });
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| io_error(path, error))?;
    if bytes.len() > limit {
        return Err(OracleError::FileTooLarge {
            path: path.to_path_buf(),
            limit,
        });
    }
    Ok(bytes)
}

fn load_json_file<T: DeserializeOwned>(path: &Path, limit: usize) -> Result<T> {
    let bytes = read_limited(path, limit)?;
    serde_json::from_slice(&bytes).map_err(|error| OracleError::InvalidJson {
        path: path.to_path_buf(),
        message: error.to_string(),
    })
}

/// Atomically create a new file without overwriting an existing path.
///
/// The bytes are written to a temporary file in the same directory and
/// fsynced, then published with a hard link (which fails if the destination
/// exists). Filesystems without hard links fall back to a checked rename.
/// Parent-directory sync is best-effort on Unix; Windows power-loss durability
/// is not guaranteed.
pub(crate) fn write_new_file(path: &Path, bytes: &[u8], secret: bool) -> Result<()> {
    #[cfg(not(unix))]
    let _ = secret;
    let parent = path.parent().ok_or_else(|| {
        OracleError::InvalidArgument(format!("{} has no parent directory", path.display()))
    })?;
    let file_name = path
        .file_name()
        .ok_or_else(|| {
            OracleError::InvalidArgument(format!("{} has no file name", path.display()))
        })?
        .to_string_lossy()
        .into_owned();
    fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;

    let mut temporary = None;
    for attempt in 0..32u32 {
        let candidate = parent.join(format!(
            ".{file_name}.{}.{}.{attempt}.tmp",
            process::id(),
            unique_nonce()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if secret {
                options.mode(0o600);
            }
        }
        match options.open(&candidate) {
            Ok(mut file) => {
                let write_result = file.write_all(bytes).and_then(|_| file.sync_all());
                drop(file);
                if let Err(error) = write_result {
                    let _ = fs::remove_file(&candidate);
                    return Err(io_error(&candidate, error));
                }
                temporary = Some(candidate);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(io_error(&candidate, error)),
        }
    }
    let temporary = temporary.ok_or_else(|| OracleError::Io {
        path: path.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate a temporary file name",
        ),
    })?;

    let publish_result = publish_new(&temporary, path);
    let _ = fs::remove_file(&temporary);
    match publish_result {
        Ok(()) => {
            sync_directory_best_effort(parent);
            Ok(())
        }
        Err(OracleError::AlreadyExists { .. }) => Err(OracleError::AlreadyExists {
            path: path.to_path_buf(),
        }),
        Err(error) => Err(error),
    }
}

fn publish_new(temporary: &Path, path: &Path) -> Result<()> {
    match fs::hard_link(temporary, path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(OracleError::AlreadyExists {
                path: path.to_path_buf(),
            })
        }
        Err(_) => {
            if path.exists() {
                return Err(OracleError::AlreadyExists {
                    path: path.to_path_buf(),
                });
            }
            fs::rename(temporary, path).map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    OracleError::AlreadyExists {
                        path: path.to_path_buf(),
                    }
                } else {
                    io_error(path, error)
                }
            })
        }
    }
}

fn sync_directory_best_effort(parent: &Path) {
    #[cfg(unix)]
    {
        if let Ok(directory) = File::open(parent) {
            let _ = directory.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
    }
}

fn unique_nonce() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_use_the_oracle_subdirectory_and_reject_traversal() {
        let home = OracleHome::new("/tmp/example-home");
        assert_eq!(
            home.oracle_root(),
            PathBuf::from("/tmp/example-home/oracle")
        );
        assert_eq!(
            home.request_path("req-0123456789abcdef0123456789abcdef")
                .unwrap(),
            home.requests_dir()
                .join("req-0123456789abcdef0123456789abcdef.json")
        );
        assert!(home.request_path("../../outside").is_err());
        assert!(home.response_path("req-../../etc").is_err());
    }

    #[test]
    fn write_new_file_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file.txt");
        write_new_file(&path, b"first", false).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first");
        let error = write_new_file(&path, b"second", false).unwrap_err();
        assert!(matches!(error, OracleError::AlreadyExists { .. }));
        assert_eq!(fs::read(&path).unwrap(), b"first");
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temporary files must be cleaned up");
    }
}
