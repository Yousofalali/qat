//! Signed provenance manifest schema and directory signing / verification.
//!
//! A manifest (`qat-provenance/1`) binds, under one Ed25519 signature by
//! publisher key K:
//!
//! * `name`, `version`, `created_at` (RFC3339, normalized to UTC seconds);
//! * `publisher.key_id` and `publisher.public_key` (K);
//! * `files`: every included file, sorted by relative `/` path, with its
//!   SHA-256 and byte size;
//! * `root_sha256`: SHA-256 of the canonical JSON of the `files` array;
//! * `file_count`;
//! * `capabilities`: the extracted Claude plugin capability inventory.
//!
//! The signature is the Ed25519 signature over the canonical JSON of the
//! manifest with the `signature` field removed (see [`Manifest::signing_bytes`]).
//!
//! Verification requires a public key pinned by the caller. It never trusts
//! the key embedded in the manifest. Directories are scanned without following
//! symlinks; symlinks, path escapes and unsupported file types are refused.
//! `.git` and `__pycache__` directories are excluded from the walk.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canonical::{canonical_json, is_sha256_hex, sha256_hex, validate_relative_path};
use crate::capability::{extract_capabilities, Capabilities};
use crate::error::ProvenanceError;
use crate::keys::{PinnedPublicKey, ProvenanceKey};

/// Manifest schema identifier.
pub const SCHEMA: &str = "qat-provenance/1";
/// Directories skipped at any depth while scanning.
pub const EXCLUDED_DIRS: [&str; 2] = [".git", "__pycache__"];

fn manifest_err(reason: impl Into<String>) -> ProvenanceError {
    ProvenanceError::Manifest(reason.into())
}

fn io_error(path: &Path, source: std::io::Error) -> ProvenanceError {
    ProvenanceError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// One file covered by the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    /// Relative path using `/` separators.
    pub path: String,
    /// Lowercase hex SHA-256 of the file bytes.
    pub sha256: String,
    /// File size in bytes.
    pub size: u64,
}

/// Publisher key recorded in the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Publisher {
    /// Lowercase hex SHA-256 of the raw 32-byte public key.
    pub key_id: String,
    /// Lowercase hex 32-byte Ed25519 public key.
    pub public_key: String,
}

/// Ed25519 signature block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureBlock {
    /// Signature algorithm; always `ed25519`.
    pub algorithm: String,
    /// Lowercase hex 64-byte Ed25519 signature over the signing bytes.
    pub signature: String,
}

/// A `qat-provenance/1` manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Always `qat-provenance/1`.
    pub schema: String,
    /// Artifact name.
    pub name: String,
    /// Artifact version.
    pub version: String,
    /// Creation timestamp, RFC3339.
    pub created_at: String,
    /// Publisher key K.
    pub publisher: Publisher,
    /// SHA-256 of the canonical JSON of `files`.
    pub root_sha256: String,
    /// Number of entries in `files`.
    pub file_count: u64,
    /// Deterministically sorted file list.
    pub files: Vec<FileEntry>,
    /// Extracted capability inventory.
    pub capabilities: Capabilities,
    /// Ed25519 signature over the signing bytes.
    pub signature: SignatureBlock,
}

impl Manifest {
    /// The exact bytes signed by the publisher key: canonical JSON (sorted
    /// keys, no whitespace) of the manifest with `signature` removed.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ProvenanceError> {
        let mut value = serde_json::to_value(self)
            .map_err(|error| manifest_err(format!("cannot encode manifest: {error}")))?;
        match &mut value {
            Value::Object(map) => {
                map.remove("signature");
            }
            _ => return Err(manifest_err("manifest did not encode to a JSON object")),
        }
        Ok(canonical_json(&value).into_bytes())
    }

    /// Sign the manifest under `key`, replacing `publisher` and `signature`.
    ///
    /// Callers that re-sign a modified manifest are responsible for the
    /// contents; verification re-extracts capabilities from disk and fails
    /// closed on any declared/actual drift.
    pub fn sign(&mut self, key: &ProvenanceKey) -> Result<(), ProvenanceError> {
        self.publisher = Publisher {
            key_id: key.key_id(),
            public_key: key.public_key_hex(),
        };
        self.signature = SignatureBlock {
            algorithm: "ed25519".to_string(),
            signature: "00".repeat(64),
        };
        let bytes = self.signing_bytes()?;
        self.signature.signature = key.sign(&bytes);
        Ok(())
    }

    /// Verify the signature against a caller-pinned public key. The key
    /// recorded in the manifest must equal the pinned key.
    pub fn verify_signature(&self, pinned: &PinnedPublicKey) -> Result<(), ProvenanceError> {
        if self.publisher.public_key != pinned.public_key_hex()
            || self.publisher.key_id != pinned.key_id()
        {
            return Err(ProvenanceError::Key(format!(
                "manifest publisher does not match the pinned public key (manifest key_id {}, pinned key_id {}); refusing to verify under a different key",
                self.publisher.key_id,
                pinned.key_id()
            )));
        }
        if self.signature.algorithm != "ed25519" {
            return Err(ProvenanceError::Signature(format!(
                "unsupported signature algorithm {:?}",
                self.signature.algorithm
            )));
        }
        let bytes = self.signing_bytes()?;
        pinned.verify(&bytes, &self.signature.signature)
    }

    /// Validate schema, publisher key consistency, path safety, file ordering,
    /// root digest and file count. Does not verify the signature against a
    /// pinned key and does not touch the filesystem.
    pub fn validate_structure(&self) -> Result<(), ProvenanceError> {
        if self.schema != SCHEMA {
            return Err(manifest_err(format!(
                "unsupported schema {:?} (expected {SCHEMA:?})",
                self.schema
            )));
        }
        validate_label("name", &self.name)?;
        validate_label("version", &self.version)?;
        chrono::DateTime::parse_from_rfc3339(&self.created_at).map_err(|error| {
            manifest_err(format!(
                "created_at {:?} is not an RFC3339 timestamp: {error}",
                self.created_at
            ))
        })?;

        let publisher_key = PinnedPublicKey::from_public_hex(&self.publisher.public_key)
            .map_err(|error| manifest_err(format!("publisher.public_key: {error}")))?;
        if publisher_key.key_id() != self.publisher.key_id {
            return Err(manifest_err(format!(
                "publisher.key_id {:?} is not the SHA-256 of publisher.public_key (expected {:?})",
                self.publisher.key_id,
                publisher_key.key_id()
            )));
        }

        if self.signature.algorithm != "ed25519" {
            return Err(manifest_err(format!(
                "signature.algorithm must be \"ed25519\", got {:?}",
                self.signature.algorithm
            )));
        }
        if !is_lower_hex(&self.signature.signature, 128) {
            return Err(manifest_err(
                "signature.signature must be 128 lowercase hex characters (64 bytes)",
            ));
        }
        if !is_sha256_hex(&self.root_sha256) {
            return Err(manifest_err(
                "root_sha256 must be 64 lowercase hex characters",
            ));
        }

        let mut paths = BTreeSet::new();
        for (index, entry) in self.files.iter().enumerate() {
            validate_relative_path(&entry.path)
                .map_err(|error| manifest_err(format!("files[{index}].path is unsafe: {error}")))?;
            if !paths.insert(entry.path.as_str()) {
                return Err(manifest_err(format!(
                    "files[{index}] duplicates path {:?}",
                    entry.path
                )));
            }
            if index > 0 && !(self.files[index - 1].path < entry.path) {
                return Err(manifest_err(format!(
                    "files[{index}] path {:?} is not in strictly sorted order (previous {:?})",
                    entry.path,
                    self.files[index - 1].path
                )));
            }
            if !is_sha256_hex(&entry.sha256) {
                return Err(manifest_err(format!(
                    "files[{index}].sha256 must be 64 lowercase hex characters"
                )));
            }
        }
        if self.file_count != self.files.len() as u64 {
            return Err(manifest_err(format!(
                "file_count {} does not match files length {}",
                self.file_count,
                self.files.len()
            )));
        }
        let expected_root = compute_root(&self.files)?;
        if expected_root != self.root_sha256 {
            return Err(manifest_err(format!(
                "root_sha256 {:?} does not match the files array (computed {:?})",
                self.root_sha256, expected_root
            )));
        }

        // Declared capabilities must reference paths that exist in the file list
        // and use the documented prefixes.
        let declared_path = |path: &str| -> bool { paths.contains(path) };
        if let Some(plugin) = &self.capabilities.plugin {
            validate_relative_path(&plugin.path)?;
            if !declared_path(&plugin.path) {
                return Err(manifest_err(format!(
                    "capabilities.plugin.path {:?} is not listed in files",
                    plugin.path
                )));
            }
        }
        if let Some(hooks) = &self.capabilities.hooks {
            for source in &hooks.sources {
                validate_relative_path(&source.path)?;
                if !declared_path(&source.path) {
                    return Err(manifest_err(format!(
                        "capabilities.hooks source {:?} is not listed in files",
                        source.path
                    )));
                }
            }
        }
        for skill in &self.capabilities.skills {
            validate_relative_path(&skill.path)?;
            if !declared_path(&skill.path) {
                return Err(manifest_err(format!(
                    "capabilities.skills path {:?} is not listed in files",
                    skill.path
                )));
            }
        }
        for path in &self.capabilities.commands {
            validate_relative_path(path)?;
            if !path.starts_with("commands/") {
                return Err(manifest_err(format!(
                    "capabilities.commands path {path:?} is not below commands/"
                )));
            }
            if !declared_path(path) {
                return Err(manifest_err(format!(
                    "capabilities.commands path {path:?} is not listed in files"
                )));
            }
        }
        for executable in &self.capabilities.executables {
            validate_relative_path(executable)?;
            if !executable.starts_with("bin/") {
                return Err(manifest_err(format!(
                    "capabilities.executables path {executable:?} is not below bin/"
                )));
            }
            if !declared_path(executable) {
                return Err(manifest_err(format!(
                    "capabilities.executables path {executable:?} is not listed in files"
                )));
            }
        }
        for server in &self.capabilities.mcp_servers {
            validate_relative_path(&server.source)?;
            if !declared_path(&server.source) {
                return Err(manifest_err(format!(
                    "capabilities.mcp_servers source {:?} is not listed in files",
                    server.source
                )));
            }
        }
        Ok(())
    }

    /// Parse a manifest and validate its structure (including the embedded
    /// key's internal consistency, but not a signature verification).
    pub fn from_json(text: &str) -> Result<Self, ProvenanceError> {
        let manifest: Manifest = serde_json::from_str(text)
            .map_err(|error| manifest_err(format!("not valid qat-provenance/1 JSON: {error}")))?;
        manifest.validate_structure()?;
        Ok(manifest)
    }

    /// Deterministic pretty JSON with a trailing newline.
    pub fn to_pretty_json(&self) -> Result<String, ProvenanceError> {
        let mut text = serde_json::to_string_pretty(self)
            .map_err(|error| manifest_err(format!("cannot encode manifest: {error}")))?;
        text.push('\n');
        Ok(text)
    }
}

fn validate_label(field: &str, value: &str) -> Result<(), ProvenanceError> {
    if value.trim().is_empty() {
        return Err(manifest_err(format!("{field} must not be empty")));
    }
    if value.chars().any(char::is_control) {
        return Err(manifest_err(format!(
            "{field} must not contain control characters"
        )));
    }
    Ok(())
}

fn is_lower_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Normalize an RFC3339 timestamp to UTC whole seconds (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn normalize_created_at(text: &str) -> Result<String, ProvenanceError> {
    let parsed = chrono::DateTime::parse_from_rfc3339(text.trim())
        .map_err(|error| manifest_err(format!("created_at {text:?} is not RFC3339: {error}")))?;
    Ok(parsed
        .with_timezone(&chrono::Utc)
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

/// SHA-256 of the canonical JSON of the sorted `files` array.
pub fn compute_root(files: &[FileEntry]) -> Result<String, ProvenanceError> {
    let value = serde_json::to_value(files)
        .map_err(|error| manifest_err(format!("cannot encode files: {error}")))?;
    Ok(sha256_hex(canonical_json(&value).as_bytes()))
}

struct ScannedFile {
    bytes: Vec<u8>,
    sha256: String,
    size: u64,
}

/// Read `root/.claude-plugin/plugin.json` (if present) and return its `name`
/// and optional `version`, for defaulting `qat provenance sign` arguments.
pub fn plugin_identity(root: &Path) -> Result<Option<(String, Option<String>)>, ProvenanceError> {
    let path = root.join(".claude-plugin").join("plugin.json");
    if !path.is_file() {
        return Ok(None);
    }
    let bytes = fs::read(&path).map_err(|error| io_error(&path, error))?;
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|error| ProvenanceError::Capability {
            path: crate::capability::PLUGIN_MANIFEST_PATH.to_string(),
            reason: format!("not valid JSON: {error}"),
        })?;
    let object = value
        .as_object()
        .ok_or_else(|| ProvenanceError::Capability {
            path: crate::capability::PLUGIN_MANIFEST_PATH.to_string(),
            reason: "plugin manifest must be an object".to_string(),
        })?;
    let name = object
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.trim().is_empty())
        .ok_or_else(|| ProvenanceError::Capability {
            path: crate::capability::PLUGIN_MANIFEST_PATH.to_string(),
            reason: "plugin manifest requires a non-empty string name".to_string(),
        })?
        .to_string();
    let version = match object.get("version") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) if !text.trim().is_empty() => Some(text.clone()),
        Some(Value::String(_)) => None,
        Some(_) => {
            return Err(ProvenanceError::Capability {
                path: crate::capability::PLUGIN_MANIFEST_PATH.to_string(),
                reason: "plugin.version must be a string".to_string(),
            });
        }
    };
    Ok(Some((name, version)))
}

fn scan_directory(root: &Path) -> Result<BTreeMap<String, ScannedFile>, ProvenanceError> {
    let metadata = fs::metadata(root).map_err(|error| io_error(root, error))?;
    if !metadata.is_dir() {
        return Err(ProvenanceError::Manifest(format!(
            "{} is not a directory",
            root.display()
        )));
    }
    let mut files = BTreeMap::new();
    walk(root, "", &mut files)?;
    Ok(files)
}

fn walk(
    dir: &Path,
    prefix: &str,
    out: &mut BTreeMap<String, ScannedFile>,
) -> Result<(), ProvenanceError> {
    let mut entries: Vec<fs::DirEntry> = fs::read_dir(dir)
        .map_err(|error| io_error(dir, error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| io_error(dir, error))?;
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        let os_name = entry.file_name();
        let name = os_name
            .to_str()
            .ok_or_else(|| ProvenanceError::UnsafePath {
                path: format!("{prefix}{os_name:?}"),
                reason: "non-UTF-8 path",
            })?;
        let relative = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).map_err(|error| io_error(&path, error))?;
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            return Err(ProvenanceError::Symlink(relative));
        }
        if file_type.is_dir() {
            if EXCLUDED_DIRS.contains(&name) {
                continue;
            }
            validate_relative_path(&relative)?;
            walk(&path, &relative, out)?;
        } else if file_type.is_file() {
            validate_relative_path(&relative)?;
            let bytes = fs::read(&path).map_err(|error| io_error(&path, error))?;
            let sha256 = sha256_hex(&bytes);
            let size = bytes.len() as u64;
            out.insert(
                relative,
                ScannedFile {
                    bytes,
                    sha256,
                    size,
                },
            );
        } else {
            return Err(ProvenanceError::UnsafePath {
                path: relative,
                reason: "not a regular file or directory",
            });
        }
    }
    Ok(())
}

/// Scan `root`, extract capabilities, and produce a signed manifest.
///
/// `created_at` is validated and normalized to UTC seconds. Use the same
/// `created_at`, tree bytes and key to obtain byte-identical manifests.
pub fn build_manifest(
    root: &Path,
    name: &str,
    version: &str,
    created_at: &str,
    key: &ProvenanceKey,
) -> Result<Manifest, ProvenanceError> {
    validate_label("name", name)?;
    validate_label("version", version)?;
    let created_at = normalize_created_at(created_at)?;
    let scanned = scan_directory(root)?;
    let files: Vec<FileEntry> = scanned
        .iter()
        .map(|(path, file)| FileEntry {
            path: path.clone(),
            sha256: file.sha256.clone(),
            size: file.size,
        })
        .collect();
    let root_sha256 = compute_root(&files)?;
    let file_count = files.len() as u64;
    let bytes: BTreeMap<String, Vec<u8>> = scanned
        .into_iter()
        .map(|(path, file)| (path, file.bytes))
        .collect();
    let capabilities = extract_capabilities(&bytes)?;
    let mut manifest = Manifest {
        schema: SCHEMA.to_string(),
        name: name.to_string(),
        version: version.to_string(),
        created_at,
        publisher: Publisher {
            key_id: String::new(),
            public_key: String::new(),
        },
        root_sha256,
        file_count,
        files,
        capabilities,
        signature: SignatureBlock {
            algorithm: "ed25519".to_string(),
            signature: "00".repeat(64),
        },
    };
    manifest.sign(key)?;
    manifest.validate_structure()?;
    Ok(manifest)
}

/// Successful verification summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerificationReport {
    /// Manifest schema.
    pub schema: String,
    /// Artifact name.
    pub name: String,
    /// Artifact version.
    pub version: String,
    /// Creation timestamp.
    pub created_at: String,
    /// Pinned publisher key id.
    pub publisher_key_id: String,
    /// Pinned publisher public key.
    pub publisher_public_key: String,
    /// Root digest from the verified manifest.
    pub root_sha256: String,
    /// Number of files whose hashes were verified.
    pub file_count: u64,
}

/// Verify a directory against a manifest under a caller-pinned key.
///
/// Fails closed on: malformed or internally inconsistent manifest, publisher
/// key differing from the pinned key, invalid signature, missing or extra
/// files, file hash/size mismatch, root/file-count mismatch, and capability
/// drift between the declared inventory and the inventory re-extracted from
/// the actual file bytes.
pub fn verify_directory(
    root: &Path,
    manifest: &Manifest,
    pinned: &PinnedPublicKey,
) -> Result<VerificationReport, ProvenanceError> {
    manifest.validate_structure()?;
    manifest.verify_signature(pinned)?;

    let scanned = scan_directory(root)?;
    let declared: BTreeSet<&str> = manifest
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    let actual: BTreeSet<&str> = scanned.keys().map(String::as_str).collect();

    let missing: Vec<&str> = declared.difference(&actual).copied().collect();
    let extra: Vec<&str> = actual.difference(&declared).copied().collect();
    if !missing.is_empty() || !extra.is_empty() {
        return Err(ProvenanceError::Verify(format!(
            "file set mismatch: missing [{}], unexpected [{}]",
            missing.join(", "),
            extra.join(", ")
        )));
    }

    let mut actual_files = Vec::with_capacity(manifest.files.len());
    for entry in &manifest.files {
        let scanned_file = scanned
            .get(&entry.path)
            .ok_or_else(|| ProvenanceError::Verify(format!("missing file {}", entry.path)))?;
        if scanned_file.sha256 != entry.sha256 || scanned_file.size != entry.size {
            return Err(ProvenanceError::Verify(format!(
                "file content mismatch for {}: manifest sha256 {} size {}, actual sha256 {} size {}",
                entry.path, entry.sha256, entry.size, scanned_file.sha256, scanned_file.size
            )));
        }
        actual_files.push(FileEntry {
            path: entry.path.clone(),
            sha256: scanned_file.sha256.clone(),
            size: scanned_file.size,
        });
    }

    let actual_root = compute_root(&actual_files)?;
    if actual_root != manifest.root_sha256 {
        return Err(ProvenanceError::Verify(format!(
            "root mismatch: manifest {}, computed from files on disk {}",
            manifest.root_sha256, actual_root
        )));
    }
    if actual_files.len() as u64 != manifest.file_count {
        return Err(ProvenanceError::Verify(format!(
            "file_count mismatch: manifest {}, actual {}",
            manifest.file_count,
            actual_files.len()
        )));
    }

    let bytes: BTreeMap<String, Vec<u8>> = scanned
        .into_iter()
        .map(|(path, file)| (path, file.bytes))
        .collect();
    let actual_capabilities = extract_capabilities(&bytes)?;
    if actual_capabilities != manifest.capabilities {
        let drifted = drifted_capability_fields(&manifest.capabilities, &actual_capabilities)?;
        return Err(ProvenanceError::Verify(format!(
            "capability drift: declared capabilities do not match capabilities extracted from files on disk (fields: {})",
            drifted.join(", ")
        )));
    }

    Ok(VerificationReport {
        schema: manifest.schema.clone(),
        name: manifest.name.clone(),
        version: manifest.version.clone(),
        created_at: manifest.created_at.clone(),
        publisher_key_id: pinned.key_id().to_string(),
        publisher_public_key: pinned.public_key_hex().to_string(),
        root_sha256: manifest.root_sha256.clone(),
        file_count: manifest.file_count,
    })
}

fn drifted_capability_fields(
    declared: &Capabilities,
    actual: &Capabilities,
) -> Result<Vec<&'static str>, ProvenanceError> {
    let declared = serde_json::to_value(declared)
        .map_err(|error| manifest_err(format!("cannot encode capabilities: {error}")))?;
    let actual = serde_json::to_value(actual)
        .map_err(|error| manifest_err(format!("cannot encode capabilities: {error}")))?;
    let fields = [
        "plugin",
        "hooks",
        "skills",
        "commands",
        "mcp_servers",
        "executables",
    ];
    let mut drifted = Vec::new();
    for field in fields {
        if declared.get(field) != actual.get(field) {
            drifted.push(field);
        }
    }
    Ok(drifted)
}

/// Read and parse a manifest from a file.
pub fn read_manifest(path: &Path) -> Result<Manifest, ProvenanceError> {
    let text = fs::read_to_string(path).map_err(|error| io_error(path, error))?;
    Manifest::from_json(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tempfile::tempdir;

    const CREATED_AT: &str = "2026-01-02T03:04:05Z";

    fn write(root: &Path, relative: &str, content: &str) {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(path, content).expect("write fixture");
    }

    fn fixture(root: &Path) {
        write(
            root,
            ".claude-plugin/plugin.json",
            r#"{
  "name": "demo-plugin",
  "version": "1.2.3",
  "mcpServers": {
    "local": {"type": "stdio", "command": "node", "args": ["server.js"]}
  }
}"#,
        );
        write(
            root,
            "hooks/hooks.json",
            r#"{"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "bash hooks/check.sh"}]}]}}"#,
        );
        write(root, "hooks/check.sh", "#!/bin/sh\necho ok\n");
        write(root, "skills/review/SKILL.md", "# Review skill\n");
        write(root, "commands/review.md", "Review the change.\n");
        write(root, "bin/tool.sh", "#!/bin/sh\necho tool\n");
        write(root, "README.md", "demo plugin\n");
        // Excluded directories must not be included.
        write(root, ".git/config", "[core]\n");
        write(root, "__pycache__/cache.pyc", "not really bytecode");
    }

    fn signed_fixture(root: &Path) -> (ProvenanceKey, Manifest) {
        let key = ProvenanceKey::from_seed([11u8; 32]);
        let manifest =
            build_manifest(root, "demo-plugin", "1.2.3", CREATED_AT, &key).expect("sign");
        (key, manifest)
    }

    #[test]
    fn sign_and_verify_roundtrip_includes_everything_except_excluded_dirs() {
        let dir = tempdir().expect("tempdir");
        fixture(dir.path());
        let (key, manifest) = signed_fixture(dir.path());

        let paths: Vec<&str> = manifest
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(
            paths,
            vec![
                ".claude-plugin/plugin.json",
                "README.md",
                "bin/tool.sh",
                "commands/review.md",
                "hooks/check.sh",
                "hooks/hooks.json",
                "skills/review/SKILL.md",
            ]
        );
        assert!(manifest
            .files
            .windows(2)
            .all(|pair| pair[0].path < pair[1].path));
        assert_eq!(manifest.file_count, manifest.files.len() as u64);
        assert_eq!(manifest.schema, SCHEMA);
        assert_eq!(manifest.created_at, CREATED_AT);
        assert_eq!(manifest.publisher.key_id, key.key_id());
        assert_eq!(manifest.publisher.public_key, key.public_key_hex());
        assert_eq!(
            compute_root(&manifest.files).expect("root"),
            manifest.root_sha256
        );

        let plugin = manifest.capabilities.plugin.as_ref().expect("plugin");
        assert_eq!(plugin.name, "demo-plugin");
        assert_eq!(plugin.version.as_deref(), Some("1.2.3"));
        assert_eq!(manifest.capabilities.commands, vec!["commands/review.md"]);
        assert_eq!(manifest.capabilities.executables, vec!["bin/tool.sh"]);
        assert_eq!(manifest.capabilities.mcp_servers.len(), 1);
        assert_eq!(
            manifest.capabilities.mcp_servers[0].command.as_deref(),
            Some("node")
        );
        assert_eq!(
            manifest.capabilities.hooks.as_ref().expect("hooks").sources[0].entries[0].event,
            "PreToolUse"
        );

        let text = manifest.to_pretty_json().expect("pretty");
        assert!(text.ends_with("}\n"));
        let parsed = Manifest::from_json(&text).expect("parse");
        assert_eq!(parsed, manifest);

        let report = verify_directory(dir.path(), &manifest, &key.pinned()).expect("verify");
        assert_eq!(report.name, "demo-plugin");
        assert_eq!(report.version, "1.2.3");
        assert_eq!(report.file_count, 7);
        assert_eq!(report.root_sha256, manifest.root_sha256);
        assert_eq!(report.publisher_key_id, key.key_id());
    }

    #[test]
    fn manifests_are_deterministic_for_the_same_inputs() {
        let dir = tempdir().expect("tempdir");
        fixture(dir.path());
        let key = ProvenanceKey::from_seed([12u8; 32]);
        let first = build_manifest(dir.path(), "demo-plugin", "1.2.3", CREATED_AT, &key)
            .expect("first")
            .to_pretty_json()
            .expect("pretty");
        let second = build_manifest(dir.path(), "demo-plugin", "1.2.3", CREATED_AT, &key)
            .expect("second")
            .to_pretty_json()
            .expect("pretty");
        assert_eq!(
            first, second,
            "same tree, key and created_at must be byte-identical"
        );

        // A different timestamp changes the signed bytes, as documented.
        let third = build_manifest(
            dir.path(),
            "demo-plugin",
            "1.2.3",
            "2026-01-02T03:04:06Z",
            &key,
        )
        .expect("third");
        let second_manifest = Manifest::from_json(&second).expect("parse");
        assert_ne!(
            third.signature.signature,
            second_manifest.signature.signature
        );

        // Equivalent RFC3339 representations normalize to the same timestamp.
        let offset = build_manifest(
            dir.path(),
            "demo-plugin",
            "1.2.3",
            "2026-01-02T04:04:05+01:00",
            &key,
        )
        .expect("offset");
        assert_eq!(offset.created_at, CREATED_AT);
        assert_eq!(offset.signature, second_manifest.signature);
    }

    #[test]
    fn signing_bytes_exclude_signature_and_are_canonical() {
        let dir = tempdir().expect("tempdir");
        fixture(dir.path());
        let (_, manifest) = signed_fixture(dir.path());
        let bytes = manifest.signing_bytes().expect("bytes");
        let text = String::from_utf8(bytes.clone()).expect("utf8");
        assert!(!text.contains("\"signature\""));
        assert!(!text.contains('\n'));
        let value: Value = serde_json::from_str(&text).expect("json");
        assert_eq!(canonical_json(&value), text);

        let mut other = manifest.clone();
        other.signature.signature = "ab".repeat(64);
        other.name = "renamed".to_string();
        assert_ne!(other.signing_bytes().expect("bytes"), bytes);
        other.name = manifest.name.clone();
        assert_eq!(other.signing_bytes().expect("bytes"), bytes);
    }

    #[test]
    fn tampering_with_a_file_manifest_or_signature_is_rejected() {
        let dir = tempdir().expect("tempdir");
        fixture(dir.path());
        let (key, manifest) = signed_fixture(dir.path());
        let pinned = key.pinned();

        // File content tamper.
        write(dir.path(), "README.md", "tampered\n");
        let error = verify_directory(dir.path(), &manifest, &pinned).expect_err("tamper");
        assert!(
            error
                .to_string()
                .contains("file content mismatch for README.md"),
            "{error}"
        );
        write(dir.path(), "README.md", "demo plugin\n");
        verify_directory(dir.path(), &manifest, &pinned).expect("restored");

        // Manifest name tamper without re-signing.
        let mut tampered = manifest.clone();
        tampered.name = "evil-plugin".to_string();
        let text = tampered.to_pretty_json().expect("pretty");
        let parsed = Manifest::from_json(&text).expect("structure still valid");
        let error = verify_directory(dir.path(), &parsed, &pinned).expect_err("tamper");
        assert!(matches!(error, ProvenanceError::Signature(_)), "{error}");

        // Signature tamper.
        let mut tampered = manifest.clone();
        let mut signature = tampered.signature.signature.clone().into_bytes();
        signature[0] = if signature[0] == b'0' { b'1' } else { b'0' };
        tampered.signature.signature = String::from_utf8(signature).expect("utf8");
        let text = tampered.to_pretty_json().expect("pretty");
        let parsed = Manifest::from_json(&text).expect("structure still valid");
        let error = verify_directory(dir.path(), &parsed, &pinned).expect_err("tamper");
        assert!(matches!(error, ProvenanceError::Signature(_)), "{error}");

        // Root tamper fails structural validation (and would fail verification).
        let mut tampered = manifest.clone();
        tampered.root_sha256 = "00".repeat(32);
        assert!(tampered.validate_structure().is_err());

        // File list tamper fails structural validation.
        let mut tampered = manifest.clone();
        tampered.files[0].sha256 = "00".repeat(32);
        assert!(tampered.validate_structure().is_err());
    }

    #[test]
    fn wrong_pinned_key_and_wrong_algorithm_or_key_id_fail() {
        let dir = tempdir().expect("tempdir");
        fixture(dir.path());
        let (key, manifest) = signed_fixture(dir.path());
        let wrong = ProvenanceKey::from_seed([99u8; 32]);

        let error =
            verify_directory(dir.path(), &manifest, &wrong.pinned()).expect_err("wrong key");
        assert!(matches!(error, ProvenanceError::Key(_)), "{error}");
        assert!(error.to_string().contains("pinned public key"), "{error}");

        // A manifest claiming a key_id that is not derived from its public key.
        let mut bad = manifest.clone();
        bad.publisher.key_id = "00".repeat(32);
        assert!(bad.validate_structure().is_err());

        // Unsupported signature algorithm.
        let mut bad = manifest.clone();
        bad.signature.algorithm = "rsa".to_string();
        assert!(bad.validate_structure().is_err());

        // Manifest signed by a different key is rejected under the pinned key.
        let mut other = build_manifest(dir.path(), "demo-plugin", "1.2.3", CREATED_AT, &wrong)
            .expect("other sign");
        other.name = "x".to_string();
        assert!(verify_directory(dir.path(), &other, &key.pinned()).is_err());
        assert!(verify_directory(dir.path(), &manifest, &key.pinned()).is_ok());
    }

    #[test]
    fn missing_and_extra_files_are_rejected() {
        let dir = tempdir().expect("tempdir");
        fixture(dir.path());
        let (key, manifest) = signed_fixture(dir.path());
        let pinned = key.pinned();

        fs::write(dir.path().join("extra.txt"), "extra").expect("extra");
        let error = verify_directory(dir.path(), &manifest, &pinned).expect_err("extra");
        assert!(
            error.to_string().contains("unexpected [extra.txt]"),
            "{error}"
        );
        fs::remove_file(dir.path().join("extra.txt")).expect("remove");

        fs::remove_file(dir.path().join("bin/tool.sh")).expect("remove");
        let error = verify_directory(dir.path(), &manifest, &pinned).expect_err("missing");
        assert!(
            error.to_string().contains("missing [bin/tool.sh]"),
            "{error}"
        );
    }

    #[test]
    fn capability_drift_fails_closed_even_with_a_valid_signature() {
        let dir = tempdir().expect("tempdir");
        fixture(dir.path());
        let (key, manifest) = signed_fixture(dir.path());
        let pinned = key.pinned();

        // A manifest that under-declares executables, re-signed with the same
        // key: the signature is valid, but declared != extracted.
        let mut drifted = manifest.clone();
        drifted.capabilities.executables.clear();
        drifted.sign(&key).expect("re-sign");
        let error = verify_directory(dir.path(), &drifted, &pinned).expect_err("drift");
        assert!(error.to_string().contains("capability drift"), "{error}");
        assert!(error.to_string().contains("executables"), "{error}");

        // Claims of a command that does not exist also fail structure checks.
        let mut drifted = manifest.clone();
        drifted
            .capabilities
            .commands
            .push("commands/fake.md".to_string());
        drifted.sign(&key).expect("re-sign");
        let text = drifted.to_pretty_json().expect("pretty");
        assert!(Manifest::from_json(&text).is_err());

        // Changing an MCP command in the manifest is signed but still drifts.
        let mut drifted = manifest.clone();
        drifted.capabilities.mcp_servers[0].command = Some("python".to_string());
        drifted.sign(&key).expect("re-sign");
        let error = verify_directory(dir.path(), &drifted, &pinned).expect_err("drift");
        assert!(error.to_string().contains("mcp_servers"), "{error}");
    }

    #[test]
    fn manifest_path_escapes_are_rejected() {
        let dir = tempdir().expect("tempdir");
        fixture(dir.path());
        let (_, manifest) = signed_fixture(dir.path());
        for bad in ["../evil", "/etc/passwd", "a/../../b", "C:/x", "a\\b"] {
            let mut value = serde_json::to_value(&manifest).expect("json");
            value["files"][0]["path"] = Value::String(bad.to_string());
            let error = Manifest::from_json(&value.to_string()).expect_err("escape");
            assert!(
                error.to_string().contains("unsafe") || error.to_string().contains("path"),
                "{bad}: {error}"
            );
        }

        // Files out of sorted order.
        let mut value = serde_json::to_value(&manifest).expect("json");
        value["files"].as_array_mut().expect("array").reverse();
        let error = Manifest::from_json(&value.to_string()).expect_err("order");
        assert!(error.to_string().contains("sorted"), "{error}");
    }

    #[test]
    fn malformed_layout_declarations_refuse_to_sign() {
        let dir = tempdir().expect("tempdir");
        write(
            dir.path(),
            "hooks/hooks.json",
            r#"{"hooks": {"PreToolUse": "nope"}}"#,
        );
        let key = ProvenanceKey::from_seed([13u8; 32]);
        let error =
            build_manifest(dir.path(), "x", "1.0.0", CREATED_AT, &key).expect_err("malformed");
        assert!(
            matches!(error, ProvenanceError::Capability { .. }),
            "{error}"
        );
    }

    #[test]
    fn generic_directories_and_empty_directories_are_supported() {
        let dir = tempdir().expect("tempdir");
        let key = ProvenanceKey::from_seed([14u8; 32]);
        let manifest =
            build_manifest(dir.path(), "empty", "0.1.0", CREATED_AT, &key).expect("empty");
        assert_eq!(manifest.file_count, 0);
        assert_eq!(manifest.capabilities.plugin, None);
        verify_directory(dir.path(), &manifest, &key.pinned()).expect("verify empty");
        assert_eq!(plugin_identity(dir.path()).expect("identity"), None);

        write(dir.path(), "plugin.json", r#"{"name": "raw"}"#);
        let manifest = build_manifest(dir.path(), "raw", "0.1.0", CREATED_AT, &key).expect("raw");
        verify_directory(dir.path(), &manifest, &key.pinned()).expect("verify raw");
    }

    #[test]
    fn plugin_identity_reads_defaults() {
        let dir = tempdir().expect("tempdir");
        fixture(dir.path());
        assert_eq!(
            plugin_identity(dir.path()).expect("identity"),
            Some(("demo-plugin".to_string(), Some("1.2.3".to_string())))
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_refused() {
        let dir = tempdir().expect("tempdir");
        fixture(dir.path());
        std::os::unix::fs::symlink(dir.path().join("README.md"), dir.path().join("link.md"))
            .expect("symlink");
        let key = ProvenanceKey::from_seed([15u8; 32]);
        let error = build_manifest(dir.path(), "demo-plugin", "1.2.3", CREATED_AT, &key)
            .expect_err("symlink");
        assert!(matches!(error, ProvenanceError::Symlink(_)), "{error}");
        assert!(error.to_string().contains("link.md"), "{error}");

        // Symlinked directory is refused too.
        fs::remove_file(dir.path().join("link.md")).expect("remove");
        std::os::unix::fs::symlink(dir.path().join("skills"), dir.path().join("linked-skills"))
            .expect("symlink dir");
        let error = build_manifest(dir.path(), "demo-plugin", "1.2.3", CREATED_AT, &key)
            .expect_err("symlink dir");
        assert!(matches!(error, ProvenanceError::Symlink(_)), "{error}");
    }

    #[cfg(windows)]
    #[test]
    fn directory_junctions_are_refused() {
        use std::process::Command;
        let dir = tempdir().expect("tempdir");
        fixture(dir.path());
        let link = dir.path().join("linked-skills");
        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(dir.path().join("skills"))
            .status();
        let created = status.map(|status| status.success()).unwrap_or(false);
        if !created {
            eprintln!("skipping Windows junction test: mklink /J unavailable in this environment");
            return;
        }
        let key = ProvenanceKey::from_seed([16u8; 32]);
        let error = build_manifest(dir.path(), "demo-plugin", "1.2.3", CREATED_AT, &key)
            .expect_err("junction");
        assert!(matches!(error, ProvenanceError::Symlink(_)), "{error}");
        assert!(error.to_string().contains("linked-skills"), "{error}");
        let _ = fs::remove_dir(&link);
    }

    #[test]
    fn keygen_round_trip_through_files() {
        let dir = tempdir().expect("tempdir");
        let key = ProvenanceKey::generate();
        let private_path = dir.path().join("provenance.key");
        let public_path = dir.path().join("provenance.pub");
        key.write_private(&private_path).expect("private");
        key.write_public(&public_path).expect("public");
        let loaded = ProvenanceKey::load_private(&private_path).expect("load");
        let pinned = PinnedPublicKey::load(&public_path).expect("load public");
        assert_eq!(loaded.key_id(), pinned.key_id());
        assert_eq!(loaded.public_key_hex(), pinned.public_key_hex());
    }
}
