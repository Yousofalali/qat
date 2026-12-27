//! Workspace snapshots, trial copies, deterministic diffs and previews.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::crypto::{blake3_hex, canonical_json, sha256_hex, sha256_prefixed};
use crate::policy::AegisPolicy;
use crate::AegisError;

/// Tree manifest schema.
pub const TREE_SCHEMA: &str = "qat-aegis.tree/1";

/// Digest of one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDigest {
    /// SHA-256 hex.
    pub sha256: String,
    /// BLAKE3 hex.
    pub blake3: String,
    /// File length in bytes.
    pub bytes: u64,
}

/// One file in a workspace manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeEntry {
    /// Workspace-relative path with `/` separators.
    pub path: String,
    /// File length in bytes.
    pub size: u64,
    /// SHA-256 hex of the file bytes.
    pub sha256: String,
    /// BLAKE3 hex of the file bytes.
    pub blake3: String,
}

impl TreeEntry {
    fn digest(&self) -> FileDigest {
        FileDigest {
            sha256: self.sha256.clone(),
            blake3: self.blake3.clone(),
            bytes: self.size,
        }
    }
}

/// Deterministic manifest of every observable file in a workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeManifest {
    /// [`TREE_SCHEMA`].
    pub schema: String,
    /// Number of files.
    pub file_count: usize,
    /// Sum of file sizes in bytes.
    pub total_bytes: u64,
    /// Files sorted by path.
    pub files: Vec<TreeEntry>,
}

impl TreeManifest {
    /// Snapshot `root` while excluding `policy.copy_excludes`.
    pub fn from_workspace(root: &Path, policy: &AegisPolicy) -> Result<Self, AegisError> {
        let root = canonical_dir(root)?;
        let mut files = Vec::new();
        let mut total = 0u64;
        walk(&root, &root, "", policy, &mut files, &mut total)?;
        files.sort_by(|a, b| a.path.cmp(&b.path));
        if files.len() > policy.max_workspace_files {
            return Err(AegisError::Snapshot(format!(
                "workspace has more than {} files ({}); raise max_workspace_files explicitly",
                policy.max_workspace_files,
                files.len()
            )));
        }
        Ok(Self {
            schema: TREE_SCHEMA.to_string(),
            file_count: files.len(),
            total_bytes: total,
            files,
        })
    }

    /// Domain-separated SHA-256 of the canonical manifest.
    pub fn root_hash(&self) -> Result<String, AegisError> {
        Ok(sha256_prefixed("qat-aegis/tree/v1", &canonical_json(self)?))
    }

    /// Map of path to manifest entry.
    pub fn by_path(&self) -> BTreeMap<&str, &TreeEntry> {
        self.files
            .iter()
            .map(|entry| (entry.path.as_str(), entry))
            .collect()
    }

    /// Copy the snapshot's files from `source_root` into a fresh directory.
    pub fn copy_to(
        &self,
        source_root: &Path,
        dest_root: &Path,
        policy: &AegisPolicy,
    ) -> Result<(), AegisError> {
        let source_root = canonical_dir(source_root)?;
        fs::create_dir_all(dest_root).map_err(|error| {
            AegisError::Io(format!("creating {}: {error}", dest_root.display()))
        })?;
        let dest_root = canonical_dir(dest_root)?;
        for entry in &self.files {
            if policy.copy_excluded(&entry.path) {
                continue;
            }
            let source = safe_join(&source_root, &entry.path)?;
            let dest = safe_join(&dest_root, &entry.path)?;
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|error| {
                    AegisError::Io(format!("creating {}: {error}", parent.display()))
                })?;
            }
            fs::copy(&source, &dest).map_err(|error| {
                AegisError::Io(format!(
                    "copying {} to {}: {error}",
                    source.display(),
                    dest.display()
                ))
            })?;
            let copied = hash_file(&dest)?;
            if copied.sha256 != entry.sha256
                || copied.blake3 != entry.blake3
                || copied.bytes != entry.size
            {
                return Err(AegisError::Snapshot(format!(
                    "file changed while the trial copy was being made: {}",
                    entry.path
                )));
            }
        }
        Ok(())
    }
}

/// The kind of file effect observed between two trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectKind {
    Created,
    Modified,
    Deleted,
}

/// One deterministic difference between two manifests before policy verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffEntry {
    pub kind: EffectKind,
    pub path: String,
    pub before: Option<FileDigest>,
    pub after: Option<FileDigest>,
    pub bytes_changed: u64,
}

/// Deterministic diff from `before` to `after`, sorted by path.
pub fn diff(before: &TreeManifest, after: &TreeManifest) -> Vec<DiffEntry> {
    let before_map = before.by_path();
    let after_map = after.by_path();
    let mut paths: Vec<&str> = before_map.keys().chain(after_map.keys()).copied().collect();
    paths.sort_unstable();
    paths.dedup();
    let mut out = Vec::new();
    for path in paths {
        let old = before_map.get(path).copied();
        let new = after_map.get(path).copied();
        match (old, new) {
            (Some(old), Some(new)) if old.sha256 == new.sha256 => {}
            (Some(old), Some(new)) => out.push(DiffEntry {
                kind: EffectKind::Modified,
                path: path.to_string(),
                before: Some(old.digest()),
                after: Some(new.digest()),
                bytes_changed: new.size,
            }),
            (None, Some(new)) => out.push(DiffEntry {
                kind: EffectKind::Created,
                path: path.to_string(),
                before: None,
                after: Some(new.digest()),
                bytes_changed: new.size,
            }),
            (Some(old), None) => out.push(DiffEntry {
                kind: EffectKind::Deleted,
                path: path.to_string(),
                before: Some(old.digest()),
                after: None,
                bytes_changed: 0,
            }),
            (None, None) => {}
        }
    }
    out
}

/// Hash a file into a [`FileDigest`].
pub fn hash_file(path: &Path) -> Result<FileDigest, AegisError> {
    let bytes = fs::read(path)
        .map_err(|error| AegisError::Io(format!("reading {}: {error}", path.display())))?;
    Ok(FileDigest {
        sha256: sha256_hex(&bytes),
        blake3: blake3_hex(&bytes),
        bytes: bytes.len() as u64,
    })
}

/// Bounded preview of a file, if it looks like UTF-8 text.
pub fn preview_file(
    root: &Path,
    rel: &str,
    max_bytes: usize,
) -> Result<Option<String>, AegisError> {
    if max_bytes == 0 {
        return Ok(None);
    }
    let path = safe_join(root, rel)?;
    let metadata = match fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(AegisError::Io(format!(
                "reading metadata {}: {error}",
                path.display()
            )))
        }
    };
    if !metadata.is_file() {
        return Ok(None);
    }
    let mut file = File::open(&path)
        .map_err(|error| AegisError::Io(format!("opening {}: {error}", path.display())))?;
    let mut buffer = vec![0u8; max_bytes];
    let mut read = 0usize;
    while read < buffer.len() {
        let n = file
            .read(&mut buffer[read..])
            .map_err(|error| AegisError::Io(format!("reading {}: {error}", path.display())))?;
        if n == 0 {
            break;
        }
        read += n;
    }
    buffer.truncate(read);
    let truncated = metadata.len() > read as u64;
    Ok(preview_bytes(&buffer, truncated))
}

/// Turn raw preview bytes into bounded text, rejecting binary data.
pub fn preview_bytes(bytes: &[u8], truncated: bool) -> Option<String> {
    let mut end = bytes.len();
    while end > 0 {
        if let Ok(text) = std::str::from_utf8(&bytes[..end]) {
            if text.contains('\0') || text.is_empty() {
                return None;
            }
            let mut out = text.to_string();
            if truncated {
                out.push('…');
            }
            return Some(out);
        }
        end -= 1;
    }
    None
}

/// Resolve a workspace-relative path without allowing traversal or absolute paths.
pub fn safe_join(root: &Path, rel: &str) -> Result<PathBuf, AegisError> {
    if rel.is_empty() {
        return Err(AegisError::Invalid("empty effect path".into()));
    }
    let normal = rel.replace('\\', "/");
    let mut path = root.to_path_buf();
    for segment in normal.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(AegisError::Invalid(format!(
                "unsafe workspace path {rel:?}"
            )));
        }
        path.push(segment);
    }
    if !path.starts_with(root) {
        return Err(AegisError::Invalid(format!(
            "path escapes workspace: {rel:?}"
        )));
    }
    Ok(path)
}

fn canonical_dir(path: &Path) -> Result<PathBuf, AegisError> {
    let canonical = fs::canonicalize(path)
        .map_err(|error| AegisError::Snapshot(format!("workspace {}: {error}", path.display())))?;
    if !canonical.is_dir() {
        return Err(AegisError::Snapshot(format!(
            "workspace {} is not a directory",
            canonical.display()
        )));
    }
    Ok(canonical)
}

fn walk(
    root: &Path,
    current: &Path,
    rel_dir: &str,
    policy: &AegisPolicy,
    files: &mut Vec<TreeEntry>,
    total: &mut u64,
) -> Result<(), AegisError> {
    let mut entries: Vec<fs::DirEntry> = fs::read_dir(current)
        .map_err(|error| AegisError::Io(format!("listing {}: {error}", current.display())))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| AegisError::Io(format!("listing {}: {error}", current.display())))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let rel = if rel_dir.is_empty() {
            name_str.to_string()
        } else {
            format!("{rel_dir}/{name_str}")
        };
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| AegisError::Io(format!("stat {}: {error}", path.display())))?;
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            // Excluded tree entries (for example a symlinked node_modules)
            // must not abort an otherwise valid snapshot. The same pattern
            // that hides a directory hides its children.
            let probe = format!("{rel}/__qat_aegis_probe__");
            if policy.copy_excluded(&rel) || policy.copy_excluded(&probe) {
                continue;
            }
            return Err(AegisError::Snapshot(format!(
                "symlink refused in workspace: {} (Aegis does not follow symlinks)",
                rel
            )));
        }
        if file_type.is_dir() {
            let probe = format!("{rel}/__qat_aegis_probe__");
            if policy.copy_excluded(&rel) || policy.copy_excluded(&probe) {
                continue;
            }
            walk(root, &path, &rel, policy, files, total)?;
            continue;
        }
        if !file_type.is_file() {
            return Err(AegisError::Snapshot(format!(
                "unsupported non-file entry in workspace: {rel}"
            )));
        }
        if policy.copy_excluded(&rel) {
            continue;
        }
        if files.len() + 1 > policy.max_workspace_files {
            return Err(AegisError::Snapshot(format!(
                "workspace exceeds max_workspace_files ({}) at {rel}",
                policy.max_workspace_files
            )));
        }
        let size = metadata.len();
        if *total + size > policy.max_workspace_bytes {
            return Err(AegisError::Snapshot(format!(
                "workspace exceeds max_workspace_bytes ({}) at {rel}",
                policy.max_workspace_bytes
            )));
        }
        reject_alternate_streams(&path, &rel)?;
        let bytes = fs::read(&path)
            .map_err(|error| AegisError::Io(format!("reading {}: {error}", path.display())))?;
        if bytes.len() as u64 != size {
            return Err(AegisError::Snapshot(format!(
                "file changed while snapshotting: {rel}"
            )));
        }
        *total += size;
        files.push(TreeEntry {
            path: rel,
            size,
            sha256: sha256_hex(&bytes),
            blake3: blake3_hex(&bytes),
        });
    }
    let _ = root;
    Ok(())
}

/// NTFS alternate data streams are invisible to a plain `read`/copy but can
/// carry payloads or secrets (and Windows' `CopyFile`-based copy would carry
/// them into the trial and back out on commit). Aegis refuses any observable
/// file that has a non-default `:$DATA` stream. Failing closed is deliberate:
/// stream coverage is not part of the v1 tree schema. The FFI lives in
/// `qat-sandbox`; this crate forbids unsafe code.
fn reject_alternate_streams(path: &Path, rel: &str) -> Result<(), AegisError> {
    match qat_sandbox::fguard::first_alternate_stream(path) {
        Ok(Some(stream)) => Err(AegisError::Snapshot(format!(
            "NTFS alternate data stream refused: {rel}{stream} (Aegis only observes and commits the default stream)"
        ))),
        Ok(None) => Ok(()),
        Err(error) => Err(AegisError::Snapshot(format!(
            "cannot enumerate NTFS streams for {rel}; refusing to snapshot an unobservable file: {error}"
        ))),
    }
}

/// Validate that a path has only normal components.
#[allow(dead_code)]
pub fn is_safe_relative(path: &Path) -> bool {
    path.components()
        .all(|component| matches!(component, Component::Normal(_)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::AegisPolicy;

    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/lib.rs"), "pub fn a() {} // v1\n").unwrap();
        fs::write(dir.path().join("README.md"), "# Demo\n").unwrap();
        fs::write(dir.path().join(".env"), "SECRET=not-copied\n").unwrap();
        fs::create_dir_all(dir.path().join(".git")).unwrap();
        fs::write(dir.path().join(".git/config"), "[core]\n").unwrap();
        dir
    }

    #[test]
    fn snapshot_skips_secrets_and_git_and_roots_are_stable() {
        let dir = fixture();
        let policy = AegisPolicy::default();
        let a = TreeManifest::from_workspace(dir.path(), &policy).unwrap();
        let b = TreeManifest::from_workspace(dir.path(), &policy).unwrap();
        assert_eq!(a.root_hash().unwrap(), b.root_hash().unwrap());
        assert_eq!(a.file_count, 2);
        assert!(a.by_path().contains_key("src/lib.rs"));
        assert!(!a.by_path().contains_key(".env"));
        assert!(!a.by_path().contains_key(".git/config"));
    }

    #[test]
    fn diff_reports_created_modified_deleted_sorted() {
        let dir = fixture();
        let policy = AegisPolicy::default();
        let before = TreeManifest::from_workspace(dir.path(), &policy).unwrap();
        fs::write(dir.path().join("src/lib.rs"), "pub fn a() {} // changed\n").unwrap();
        fs::write(dir.path().join("src/new.rs"), "pub fn b() {}\n").unwrap();
        fs::remove_file(dir.path().join("README.md")).unwrap();
        let after = TreeManifest::from_workspace(dir.path(), &policy).unwrap();
        let diff = diff(&before, &after);
        assert_eq!(diff.len(), 3);
        assert_eq!(diff[0].path, "README.md");
        assert_eq!(diff[0].kind, EffectKind::Deleted);
        assert_eq!(diff[1].path, "src/lib.rs");
        assert_eq!(diff[1].kind, EffectKind::Modified);
        assert_eq!(diff[2].path, "src/new.rs");
        assert_eq!(diff[2].kind, EffectKind::Created);
    }

    #[test]
    fn copy_to_excludes_secrets_and_copies_exact_bytes() {
        let dir = fixture();
        let policy = AegisPolicy::default();
        let manifest = TreeManifest::from_workspace(dir.path(), &policy).unwrap();
        let dest = tempfile::tempdir().unwrap();
        manifest.copy_to(dir.path(), dest.path(), &policy).unwrap();
        assert!(dest.path().join("src/lib.rs").is_file());
        assert!(!dest.path().join(".env").exists());
        assert!(!dest.path().join(".git").exists());
    }

    #[test]
    fn symlink_is_refused() {
        let dir = fixture();
        let policy = AegisPolicy::default();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", dir.path().join("link")).unwrap();
        #[cfg(windows)]
        {
            // Creating symlinks on Windows needs privilege; only assert the
            // policy when a symlink can actually be created.
            if std::os::windows::fs::symlink_file("README.md", dir.path().join("link")).is_err() {
                return;
            }
        }
        assert!(TreeManifest::from_workspace(dir.path(), &policy).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn alternate_data_stream_is_refused() {
        let dir = fixture();
        let policy = AegisPolicy::default();
        let stream_path = dir.path().join("src/lib.rs:qat_hidden");
        fs::write(&stream_path, "hidden payload").expect("create ADS");
        let error = TreeManifest::from_workspace(dir.path(), &policy)
            .expect_err("alternate streams must be refused");
        assert!(
            error.to_string().contains("alternate data stream"),
            "unexpected error: {error}"
        );
    }
}
