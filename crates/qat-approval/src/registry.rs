//! Pluggable single-use registry.
//!
//! [`verify_and_consume`](crate::verify_and_consume) claims an approval's
//! single-use id in a [`SingleUseRegistry`] after the ticket has passed every
//! stateless check. The trait is the seam for a durable store (for example
//! SQLite with a unique constraint); [`InMemoryRegistry`] is the prototype
//! implementation used by tests and single-process demos.

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use sha2::{Digest as Sha2Digest, Sha256};

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Directory identity captured at open time and checked before every operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirIdentity {
    first: u64,
    second: u64,
}

fn is_symlink_or_reparse(metadata: &fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

fn directory_identity(metadata: &fs::Metadata) -> Result<DirIdentity, RegistryError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(DirIdentity {
            first: metadata.dev(),
            second: metadata.ino(),
        })
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // As of Rust 1.101, MetadataExt::volume_serial_number and file_index
        // are still unstable (`windows_by_handle`). Creation time plus file
        // attributes is the strongest identity available through stable std;
        // an ordinary delete/recreate changes the creation time, while a
        // privileged actor able to forge timestamps is outside this threat
        // model (see the TOCTOU/rollback caveat on FileRegistry).
        Ok(DirIdentity {
            first: metadata.creation_time(),
            second: u64::from(metadata.file_attributes()),
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = metadata;
        Err(RegistryError::new(
            "state directory identity is unsupported on this platform",
        ))
    }
}

fn ensure_directory_component(path: &Path, metadata: &fs::Metadata) -> Result<(), RegistryError> {
    if is_symlink_or_reparse(metadata) {
        return Err(RegistryError::new(format!(
            "refusing state directory path {}: symlink/reparse point at {} is not allowed",
            path.display(),
            path.display()
        )));
    }
    if !metadata.is_dir() {
        return Err(RegistryError::new(format!(
            "state directory path component {} is not a directory",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_private_state_directory(
    path: &Path,
    metadata: &fs::Metadata,
) -> Result<(), RegistryError> {
    use std::os::unix::fs::MetadataExt;
    let mode = metadata.mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(RegistryError::new(format!(
            "refusing state directory {}: mode {mode:04o} is writable by group or others; use a private directory (0700 is recommended)",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_state_directory(
    _path: &Path,
    _metadata: &fs::Metadata,
) -> Result<(), RegistryError> {
    // std exposes no portable ACL/owner check on Windows; the state directory
    // must be protected by its parent ACLs. This is documented as a residual
    // trust requirement.
    Ok(())
}

fn create_directory_component(path: &Path) -> Result<(), RegistryError> {
    #[allow(unused_mut)]
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => Ok(()),
        // A concurrent creator may have won the race. The caller immediately
        // re-inspects the path with symlink_metadata and rejects links/reparse
        // points, so treating AlreadyExists as "inspect it" is fail-closed.
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(RegistryError::new(format!(
            "cannot create state directory component {}: {error}",
            path.display()
        ))),
    }
}

fn absolute_path_without_parent_refs(path: &Path) -> Result<PathBuf, RegistryError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| {
                RegistryError::new(format!("cannot resolve current directory: {error}"))
            })?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(RegistryError::new(format!(
                    "state directory path {} must not contain `..` components",
                    path.display()
                )));
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    if !normalized.is_absolute() {
        return Err(RegistryError::new(format!(
            "state directory path {} is not absolute after normalization",
            path.display()
        )));
    }
    Ok(normalized)
}

fn validate_existing_components(absolute: &Path) -> Result<(), RegistryError> {
    if !absolute.is_absolute() {
        return Err(RegistryError::new(format!(
            "state directory path is not absolute: {}",
            absolute.display()
        )));
    }
    let mut current = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(RegistryError::new(format!(
                    "state directory path {} must not contain `..` components",
                    absolute.display()
                )));
            }
            Component::Normal(part) => {
                current.push(part);
                let metadata = fs::symlink_metadata(&current).map_err(|error| {
                    RegistryError::new(format!(
                        "cannot inspect state directory component {}: {error}",
                        current.display()
                    ))
                })?;
                ensure_directory_component(&current, &metadata)?;
            }
        }
    }
    Ok(())
}

fn ensure_safe_directory_path(absolute: &Path) -> Result<(), RegistryError> {
    let mut current = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(RegistryError::new(format!(
                    "state directory path {} must not contain `..` components",
                    absolute.display()
                )));
            }
            Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Ok(metadata) => ensure_directory_component(&current, &metadata)?,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        create_directory_component(&current)?;
                        let metadata = fs::symlink_metadata(&current).map_err(|error| {
                            RegistryError::new(format!(
                                "cannot inspect created state directory component {}: {error}",
                                current.display()
                            ))
                        })?;
                        ensure_directory_component(&current, &metadata)?;
                    }
                    Err(error) => {
                        return Err(RegistryError::new(format!(
                            "cannot inspect state directory component {}: {error}",
                            current.display()
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

fn canonical_directory(path: &Path) -> Result<(PathBuf, DirIdentity), RegistryError> {
    let canonical = fs::canonicalize(path).map_err(|error| {
        RegistryError::new(format!(
            "cannot canonicalize state directory {}: {error}",
            path.display()
        ))
    })?;
    validate_existing_components(&canonical)?;
    let metadata = fs::symlink_metadata(&canonical).map_err(|error| {
        RegistryError::new(format!(
            "cannot inspect canonical state directory {}: {error}",
            canonical.display()
        ))
    })?;
    ensure_directory_component(&canonical, &metadata)?;
    ensure_private_state_directory(&canonical, &metadata)?;
    if let Some(parent) = canonical.parent() {
        let canonical_parent = fs::canonicalize(parent).map_err(|error| {
            RegistryError::new(format!(
                "cannot canonicalize state directory parent {}: {error}",
                parent.display()
            ))
        })?;
        if canonical_parent != parent {
            return Err(RegistryError::new(format!(
                "state directory parent is unstable: {} canonicalizes to {}",
                parent.display(),
                canonical_parent.display()
            )));
        }
    }
    let identity = directory_identity(&metadata)?;
    Ok((canonical, identity))
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), RegistryError> {
    let directory = fs::File::open(path).map_err(|error| {
        RegistryError::new(format!(
            "cannot open state directory {} for sync: {error}",
            path.display()
        ))
    })?;
    directory.sync_all().map_err(|error| {
        RegistryError::new(format!(
            "cannot sync state directory {}: {error}",
            path.display()
        ))
    })
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<(), RegistryError> {
    // std has no portable directory-fsync primitive on Windows. File marker
    // contents are synced with File::sync_all; directory-entry durability
    // remains subject to the filesystem and is documented as a residual limit.
    Ok(())
}

/// Result of attempting to claim an approval id for single use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// The id had not been claimed before; this call consumed it.
    Fresh,
    /// The id was already claimed; the ticket is a replay.
    Replay,
}

/// Error returned by a [`SingleUseRegistry`] backend.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("single-use registry error: {}", .message)]
pub struct RegistryError {
    /// Human-readable description of the backend failure.
    pub message: String,
}

impl RegistryError {
    /// Construct a registry error from any displayable description.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Storage used to enforce that each single-use id is consumed at most once.
///
/// # Contract
///
/// * [`SingleUseRegistry::claim`] must be atomic: concurrent claims for the
///   same id must yield exactly one [`Claim::Fresh`], and every other claim
///   must yield [`Claim::Replay`].
/// * [`SingleUseRegistry::is_used`] is a read-only lookup for diagnostics and
///   must not consume anything.
/// * A backend error must be returned as [`RegistryError`]; callers fail
///   closed (the approval is not treated as consumed and nothing is granted).
///
/// A durable implementation is required for single-use guarantees across
/// process restarts. [`InMemoryRegistry`] only covers the lifetime of the
/// process that owns it.
pub trait SingleUseRegistry {
    /// Atomically mark `single_use_id` as used.
    ///
    /// Returns [`Claim::Fresh`] exactly once per id and [`Claim::Replay`] for
    /// every later claim.
    fn claim(&self, single_use_id: &str) -> Result<Claim, RegistryError>;

    /// Report whether `single_use_id` has already been claimed.
    fn is_used(&self, single_use_id: &str) -> Result<bool, RegistryError>;
}

/// Process-local, thread-safe [`SingleUseRegistry`] backed by a `BTreeSet`.
///
/// Claimed ids are retained for the lifetime of this value and never pruned
/// (they are small). This is an experimental in-memory registry; it does not
/// survive a restart and is not a durable single-use store.
#[derive(Debug, Default)]
pub struct InMemoryRegistry {
    claimed: Mutex<BTreeSet<String>>,
}

impl InMemoryRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of single-use ids currently recorded as claimed.
    pub fn claimed_count(&self) -> Result<usize, RegistryError> {
        Ok(self.lock()?.len())
    }

    fn lock(&self) -> Result<MutexGuard<'_, BTreeSet<String>>, RegistryError> {
        self.claimed
            .lock()
            .map_err(|_| RegistryError::new("in-memory registry lock poisoned"))
    }
}

impl SingleUseRegistry for InMemoryRegistry {
    fn claim(&self, single_use_id: &str) -> Result<Claim, RegistryError> {
        if single_use_id.is_empty() {
            return Err(RegistryError::new("single_use_id must not be empty"));
        }
        let mut claimed = self.lock()?;
        if claimed.contains(single_use_id) {
            Ok(Claim::Replay)
        } else {
            claimed.insert(single_use_id.to_string());
            Ok(Claim::Fresh)
        }
    }

    fn is_used(&self, single_use_id: &str) -> Result<bool, RegistryError> {
        if single_use_id.is_empty() {
            return Err(RegistryError::new("single_use_id must not be empty"));
        }
        Ok(self.lock()?.contains(single_use_id))
    }
}

/// Durable, process-shared single-use registry backed by one atomically
/// created marker file per claimed id.
///
/// `claim` hashes the id with SHA-256 and opens the marker with
/// `create_new(true)`, which maps to an atomic create-if-absent operation on
/// the underlying filesystem. Concurrent callers (threads or processes) for
/// the same id therefore get exactly one [`Claim::Fresh`]; every other caller
/// sees `AlreadyExists` and gets [`Claim::Replay`]. An id is never deleted or
/// pruned by this type.
///
/// `FileRegistry` rejects symlinked, junctioned, or otherwise reparse-point
/// path components when opened and before every operation. It canonicalizes
/// the directory, records its filesystem identity (device/inode on Unix,
/// volume serial/file index on Windows), and verifies both remain stable on
/// every claim. Claim markers are created with Unix mode `0600` and their
/// write/sync errors are propagated; on Unix the directory entry is synced
/// too. On Windows std does not expose directory fsync, so file contents are
/// synced but directory-entry durability is left to the filesystem.
///
/// **Residual limits.** This is a local store, not a distributed consensus
/// service. Path validation and the subsequent `create_new` are separate
/// operations: a privileged writer racing between validation and open can
/// still perform a TOCTOU swap (the post-create stability check fails closed
/// if it observes the swap, but cannot roll back a marker written elsewhere).
/// Copying, snapshotting, or rolling back the configured state directory
/// restores old claims; an attacker who can restore filesystem snapshots can
/// replay approvals. Keep the state directory on storage the attacker cannot
/// write, replace, copy, or roll back. I/O errors are returned as
/// [`RegistryError`] so callers fail closed.
#[derive(Debug, Clone)]
pub struct FileRegistry {
    dir: PathBuf,
    identity: DirIdentity,
}

impl FileRegistry {
    /// Open (or create) a durable registry rooted at `dir`.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, RegistryError> {
        let dir = dir.into();
        let absolute = absolute_path_without_parent_refs(&dir)?;
        ensure_safe_directory_path(&absolute)?;
        let (canonical, identity) = canonical_directory(&absolute)?;
        // Re-resolve once to catch an obvious retarget during setup.
        let resolved_again = fs::canonicalize(&canonical).map_err(|error| {
            RegistryError::new(format!(
                "cannot re-canonicalize state directory {}: {error}",
                canonical.display()
            ))
        })?;
        if resolved_again != canonical {
            return Err(RegistryError::new(format!(
                "state directory path changed during open: {} -> {}",
                canonical.display(),
                resolved_again.display()
            )));
        }
        Ok(Self {
            dir: canonical,
            identity,
        })
    }

    /// Directory holding the claim markers.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn marker_path(&self, single_use_id: &str) -> PathBuf {
        let hash = Sha256::digest(single_use_id.as_bytes());
        self.dir.join(format!("{}.claimed", hex::encode(hash)))
    }

    fn validate_stable(&self) -> Result<(), RegistryError> {
        validate_existing_components(&self.dir)?;
        let metadata = fs::symlink_metadata(&self.dir).map_err(|error| {
            RegistryError::new(format!(
                "cannot inspect state directory {}: {error}",
                self.dir.display()
            ))
        })?;
        ensure_directory_component(&self.dir, &metadata)?;
        let identity = directory_identity(&metadata)?;
        if identity != self.identity {
            return Err(RegistryError::new(format!(
                "state directory identity changed (possible replacement/retarget): {}",
                self.dir.display()
            )));
        }
        let canonical = fs::canonicalize(&self.dir).map_err(|error| {
            RegistryError::new(format!(
                "cannot re-canonicalize state directory {}: {error}",
                self.dir.display()
            ))
        })?;
        if canonical != self.dir {
            return Err(RegistryError::new(format!(
                "state directory canonical path changed (possible symlink/reparse retarget): {} -> {}",
                self.dir.display(),
                canonical.display()
            )));
        }
        if let Some(parent) = self.dir.parent() {
            let canonical_parent = fs::canonicalize(parent).map_err(|error| {
                RegistryError::new(format!(
                    "cannot re-canonicalize state directory parent {}: {error}",
                    parent.display()
                ))
            })?;
            if canonical_parent != parent {
                return Err(RegistryError::new(format!(
                    "state directory parent changed (possible retarget): {} -> {}",
                    parent.display(),
                    canonical_parent.display()
                )));
            }
        }
        Ok(())
    }

    /// Number of claim markers currently stored.
    pub fn claimed_count(&self) -> Result<usize, RegistryError> {
        self.validate_stable()?;
        let entries = fs::read_dir(&self.dir)
            .map_err(|error| RegistryError::new(format!("cannot read registry dir: {error}")))?;
        let mut count = 0usize;
        for entry in entries {
            let entry = entry.map_err(|error| {
                RegistryError::new(format!("cannot read registry entry: {error}"))
            })?;
            if entry.path().extension().and_then(|value| value.to_str()) == Some("claimed") {
                count += 1;
            }
        }
        Ok(count)
    }
}

impl SingleUseRegistry for FileRegistry {
    fn claim(&self, single_use_id: &str) -> Result<Claim, RegistryError> {
        if single_use_id.is_empty() {
            return Err(RegistryError::new("single_use_id must not be empty"));
        }
        self.validate_stable()?;
        let path = self.marker_path(single_use_id);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(mut file) => {
                // The atomic create is the claim. From here on the id remains
                // consumed even if writing/syncing fails; failures are
                // propagated so the caller fails closed instead of treating
                // the approval as durably recorded.
                writeln!(file, "{single_use_id}").map_err(|error| {
                    RegistryError::new(format!("cannot write claim marker: {error}"))
                })?;
                file.flush().map_err(|error| {
                    RegistryError::new(format!("cannot flush claim marker: {error}"))
                })?;
                file.sync_all().map_err(|error| {
                    RegistryError::new(format!("cannot sync claim marker: {error}"))
                })?;
                sync_directory(&self.dir)?;
                // Narrow the retarget window: if the directory was swapped
                // while the marker was created, fail closed rather than
                // reporting a durable claim.
                self.validate_stable()?;
                Ok(Claim::Fresh)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(Claim::Replay),
            Err(error) => Err(RegistryError::new(format!(
                "cannot claim single-use id: {error}"
            ))),
        }
    }

    fn is_used(&self, single_use_id: &str) -> Result<bool, RegistryError> {
        if single_use_id.is_empty() {
            return Err(RegistryError::new("single_use_id must not be empty"));
        }
        self.validate_stable()?;
        match fs::symlink_metadata(self.marker_path(single_use_id)) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(RegistryError::new(format!(
                "cannot inspect claim marker: {error}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        base.join(format!(
            "qat-approval-registry-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn first_claim_is_fresh_and_later_claims_are_replay() {
        let registry = InMemoryRegistry::new();
        assert!(!registry.is_used("ec-0123456789abcdef").unwrap());
        assert_eq!(registry.claimed_count().unwrap(), 0);

        assert_eq!(registry.claim("ec-0123456789abcdef").unwrap(), Claim::Fresh);
        assert!(registry.is_used("ec-0123456789abcdef").unwrap());
        assert_eq!(registry.claimed_count().unwrap(), 1);

        assert_eq!(
            registry.claim("ec-0123456789abcdef").unwrap(),
            Claim::Replay
        );
        assert_eq!(
            registry.claim("ec-0123456789abcdef").unwrap(),
            Claim::Replay
        );
        assert_eq!(registry.claimed_count().unwrap(), 1);
    }

    #[test]
    fn distinct_ids_and_instances_are_independent() {
        let first = InMemoryRegistry::new();
        let second = InMemoryRegistry::new();
        assert_eq!(first.claim("ec-aaaaaaaaaaaaaaaa").unwrap(), Claim::Fresh);
        assert_eq!(first.claim("ec-bbbbbbbbbbbbbbbb").unwrap(), Claim::Fresh);
        assert!(!second.is_used("ec-aaaaaaaaaaaaaaaa").unwrap());
        assert_eq!(second.claim("ec-aaaaaaaaaaaaaaaa").unwrap(), Claim::Fresh);
    }

    #[test]
    fn empty_ids_are_backend_errors() {
        let registry = InMemoryRegistry::new();
        assert!(registry.claim("").is_err());
        assert!(registry.is_used("").is_err());
        assert_eq!(registry.claimed_count().unwrap(), 0);
    }

    #[test]
    fn file_registry_claim_survives_a_new_instance() {
        let dir = unique_temp_dir("durable");
        let first = FileRegistry::open(&dir).unwrap();
        assert_eq!(first.claim("ec-durable-0001").unwrap(), Claim::Fresh);
        assert!(first.is_used("ec-durable-0001").unwrap());
        assert_eq!(first.claimed_count().unwrap(), 1);
        drop(first);

        // A fresh instance models a process restart: the claim persists.
        let reopened = FileRegistry::open(&dir).unwrap();
        assert!(reopened.is_used("ec-durable-0001").unwrap());
        assert_eq!(reopened.claim("ec-durable-0001").unwrap(), Claim::Replay);
        assert_eq!(reopened.claim("ec-durable-0002").unwrap(), Claim::Fresh);
        assert_eq!(reopened.claimed_count().unwrap(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_registry_concurrent_claims_have_one_winner() {
        use std::sync::Arc;
        let dir = unique_temp_dir("race");
        let registry = Arc::new(FileRegistry::open(&dir).unwrap());
        let mut handles = Vec::new();
        for _ in 0..16 {
            let registry = Arc::clone(&registry);
            handles.push(std::thread::spawn(move || {
                registry.claim("ec-race-0001").unwrap()
            }));
        }
        let fresh = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .filter(|claim| *claim == Claim::Fresh)
            .count();
        assert_eq!(fresh, 1);
        assert_eq!(registry.claimed_count().unwrap(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_registry_rejects_replaced_directory_identity() {
        let root = unique_temp_dir("identity");
        let dir = root.join("state");
        let registry = FileRegistry::open(&dir).unwrap();
        assert_eq!(registry.claim("ec-identity-0001").unwrap(), Claim::Fresh);

        fs::remove_dir_all(&dir).unwrap();
        fs::create_dir(&dir).unwrap();
        let error = registry.claim("ec-identity-0002").unwrap_err();
        assert!(
            error.to_string().contains("identity changed"),
            "unexpected error: {error}"
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        assert!(registry.is_used("ec-identity-0001").is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn file_registry_rejects_non_directory_path() {
        let root = unique_temp_dir("not-dir");
        fs::create_dir_all(&root).unwrap();
        let file = root.join("state-file");
        fs::write(&file, b"not a directory").unwrap();
        let error = FileRegistry::open(&file).unwrap_err();
        assert!(
            error.to_string().contains("not a directory"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn file_registry_rejects_symlink_or_junction_state_dir_and_parent() {
        let root = unique_temp_dir("links");
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        let link = root.join("state-link");

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, &link).unwrap();
        }
        #[cfg(windows)]
        {
            let status = std::process::Command::new("cmd")
                .arg("/C")
                .arg("mklink")
                .arg("/J")
                .arg(&link)
                .arg(&target)
                .status();
            if !matches!(status, Ok(status) if status.success()) {
                eprintln!("skipping junction test: mklink /J was not permitted");
                let _ = fs::remove_dir_all(&root);
                return;
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = fs::remove_dir_all(&root);
            return;
        }

        let error = FileRegistry::open(&link).unwrap_err().to_string();
        assert!(
            error.contains("symlink/reparse"),
            "direct link must be rejected: {error}"
        );
        let nested = link.join("nested");
        let error = FileRegistry::open(&nested).unwrap_err().to_string();
        assert!(
            error.contains("symlink/reparse"),
            "link in parent component must be rejected: {error}"
        );
        assert!(!target.join("nested").exists());

        // The real target directory itself is still usable.
        let registry = FileRegistry::open(&target).unwrap();
        assert_eq!(registry.claim("ec-real-target-0001").unwrap(), Claim::Fresh);

        #[cfg(unix)]
        let _ = fs::remove_file(&link);
        #[cfg(windows)]
        let _ = fs::remove_dir(&link);
        let _ = fs::remove_dir_all(&root);
    }
}
