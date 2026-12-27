//! Effect policy: what a transaction is allowed to change.
//!
//! The policy is deliberately about **effects**, not command text. A command
//! may say anything; the verdict is computed over the file mutations that
//! actually happened in the trial workspace.

use serde::{Deserialize, Serialize};

use crate::crypto::canonical_json;
use crate::glob;
use crate::AegisError;

/// Schema identifier of an [`AegisPolicy`].
pub const POLICY_SCHEMA: &str = "qat-aegis.policy/1";

/// Reject writes to files that conventionally carry credentials.
pub const DEFAULT_DENY_WRITE: &[&str] = &[
    "**/.env",
    "**/.env.*",
    "**/.git/**",
    "**/.ssh/**",
    "**/id_rsa*",
    "**/id_ed25519*",
    "**/*.pem",
    "**/*.key",
    "**/.qat/**",
    "**/.aegis/**",
    "**/secrets/**",
    "**/credentials*",
];

/// Files and build directories that are never copied into the trial sandbox.
pub const DEFAULT_COPY_EXCLUDES: &[&str] = &[
    "**/.git/**",
    "**/target/**",
    "**/node_modules/**",
    "**/.qat/**",
    "**/.aegis/**",
    "**/.env",
    "**/.env.*",
    "**/.ssh/**",
    "**/id_rsa*",
    "**/id_ed25519*",
    "**/*.pem",
    "**/*.key",
    "**/secrets/**",
    "**/credentials*",
];

fn defaults() -> Vec<String> {
    vec![
        "src/**".to_string(),
        "docs/**".to_string(),
        "tests/**".to_string(),
        "README.md".to_string(),
    ]
}

fn default_deny_write() -> Vec<String> {
    DEFAULT_DENY_WRITE
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

fn default_copy_excludes() -> Vec<String> {
    DEFAULT_COPY_EXCLUDES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

fn default_id() -> String {
    "qat-aegis/default".to_string()
}

fn default_max_files_changed() -> usize {
    64
}

fn default_max_bytes_changed() -> u64 {
    2 * 1024 * 1024
}

fn default_preview_bytes() -> usize {
    1024
}

fn default_max_workspace_files() -> usize {
    2_000
}

fn default_max_workspace_bytes() -> u64 {
    64 * 1024 * 1024
}

fn default_true() -> bool {
    true
}

/// Declarative effect policy for a QAT Aegis transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AegisPolicy {
    /// [`POLICY_SCHEMA`].
    pub schema: String,
    /// Human label and stable policy identifier.
    #[serde(default = "default_id")]
    pub id: String,
    /// Globs that may be created or modified. An empty list permits no writes.
    #[serde(default = "defaults")]
    pub allow_write: Vec<String>,
    /// Globs that may never be written, even when `allow_write` matches.
    #[serde(default = "default_deny_write")]
    pub deny_write: Vec<String>,
    /// Whether deletes are permitted (the path must also pass `allow_write`).
    #[serde(default)]
    pub allow_delete: bool,
    /// Maximum number of files changed in one transaction.
    #[serde(default = "default_max_files_changed")]
    pub max_files_changed: usize,
    /// Maximum bytes written across created and modified files.
    #[serde(default = "default_max_bytes_changed")]
    pub max_bytes_changed: u64,
    /// Whether the confined child may create processes.
    #[serde(default)]
    pub allow_process_create: bool,
    /// Whether to include bounded before/after text previews in the receipt.
    #[serde(default)]
    pub capture_previews: bool,
    /// Maximum bytes of preview captured per file or stream.
    #[serde(default = "default_preview_bytes")]
    pub preview_bytes: usize,
    /// Globs excluded from the trial copy and from the observable tree.
    #[serde(default = "default_copy_excludes")]
    pub copy_excludes: Vec<String>,
    /// Maximum files allowed in the trial workspace.
    #[serde(default = "default_max_workspace_files")]
    pub max_workspace_files: usize,
    /// Maximum total bytes allowed in the trial workspace.
    #[serde(default = "default_max_workspace_bytes")]
    pub max_workspace_bytes: u64,
    /// Refuse to commit effects when the command exits non-zero or times out.
    #[serde(default = "default_true")]
    pub commit_only_on_success: bool,
}

impl Default for AegisPolicy {
    fn default() -> Self {
        Self {
            schema: POLICY_SCHEMA.to_string(),
            id: default_id(),
            allow_write: defaults(),
            deny_write: default_deny_write(),
            allow_delete: false,
            max_files_changed: default_max_files_changed(),
            max_bytes_changed: default_max_bytes_changed(),
            allow_process_create: false,
            capture_previews: false,
            preview_bytes: default_preview_bytes(),
            copy_excludes: default_copy_excludes(),
            max_workspace_files: default_max_workspace_files(),
            max_workspace_bytes: default_max_workspace_bytes(),
            commit_only_on_success: true,
        }
    }
}

impl AegisPolicy {
    /// Parse a policy from JSON text.
    pub fn from_json(text: &str) -> Result<Self, AegisError> {
        let policy: Self = serde_json::from_str(text)?;
        policy.validate()?;
        Ok(policy)
    }

    /// Read and validate a policy file.
    pub fn load(path: impl AsRef<std::path::Path>) -> Result<Self, AegisError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|error| {
            AegisError::Io(format!("reading policy {}: {error}", path.display()))
        })?;
        Self::from_json(&text)
    }

    /// Check structural invariants. Unknown fields were already rejected by serde.
    pub fn validate(&self) -> Result<(), AegisError> {
        if self.schema != POLICY_SCHEMA {
            return Err(AegisError::Policy(format!(
                "unsupported schema {:?}; expected {POLICY_SCHEMA:?}",
                self.schema
            )));
        }
        if self.id.trim().is_empty() {
            return Err(AegisError::Policy("policy id must not be empty".into()));
        }
        if self.max_files_changed == 0 {
            return Err(AegisError::Policy(
                "max_files_changed must be greater than zero".into(),
            ));
        }
        if self.max_workspace_files == 0 || self.max_workspace_bytes == 0 {
            return Err(AegisError::Policy(
                "workspace limits must be greater than zero".into(),
            ));
        }
        if self.preview_bytes > 64 * 1024 {
            return Err(AegisError::Policy(
                "preview_bytes above 65536 is refused".into(),
            ));
        }
        // The browser verifier computes in IEEE-754 doubles. Refuse limits
        // above 2^53-1 at policy-load/validation time so a legitimate bundle
        // is always representable exactly by both verifiers.
        const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
        if self.max_bytes_changed > MAX_SAFE_INTEGER
            || self.max_workspace_bytes > MAX_SAFE_INTEGER
            || (self.max_workspace_files as u128) > (MAX_SAFE_INTEGER as u128)
            || (self.max_files_changed as u128) > (MAX_SAFE_INTEGER as u128)
            || (self.preview_bytes as u128) > (MAX_SAFE_INTEGER as u128)
        {
            return Err(AegisError::Policy(
                "numeric limits above 2^53-1 are refused; the browser verifier uses exact integers up to that bound"
                    .into(),
            ));
        }
        for group in [
            ("allow_write", &self.allow_write),
            ("deny_write", &self.deny_write),
            ("copy_excludes", &self.copy_excludes),
        ] {
            for pattern in group.1 {
                validate_pattern(pattern).map_err(|reason| {
                    AegisError::Policy(format!("{} pattern {pattern:?}: {reason}", group.0))
                })?;
            }
        }
        Ok(())
    }

    /// Canonical JSON of the complete policy.
    pub fn canonical_json(&self) -> Result<String, AegisError> {
        canonical_json(self)
    }

    /// Domain-separated SHA-256 of the canonical policy.
    pub fn hash(&self) -> Result<String, AegisError> {
        Ok(crate::crypto::sha256_prefixed(
            "qat-aegis/policy/v1",
            &self.canonical_json()?,
        ))
    }

    /// True when the path is permitted by `allow_write`.
    pub fn write_allowed(&self, path: &str) -> bool {
        glob::matches_any(&self.allow_write, path)
    }

    /// True when the path is permitted by `allow_write`, with explicit case semantics.
    pub fn write_allowed_with(&self, path: &str, case_insensitive: bool) -> bool {
        glob::matches_any_with(&self.allow_write, path, case_insensitive)
    }

    /// True when the path is explicitly forbidden.
    pub fn write_denied(&self, path: &str) -> bool {
        glob::matches_any(&self.deny_write, path)
    }

    /// True when the path is explicitly forbidden, with explicit case semantics.
    pub fn write_denied_with(&self, path: &str, case_insensitive: bool) -> bool {
        glob::matches_any_with(&self.deny_write, path, case_insensitive)
    }

    /// True when a path should be excluded from the trial workspace.
    pub fn copy_excluded(&self, path: &str) -> bool {
        glob::matches_any(&self.copy_excludes, path)
    }
}

fn validate_pattern(pattern: &str) -> Result<(), &'static str> {
    let normal = glob::normalize(pattern);
    if normal.is_empty() {
        return Err("pattern must not be empty");
    }
    if normal.starts_with('/') || normal.contains(':') {
        return Err("pattern must be relative");
    }
    if normal.split('/').any(|segment| segment == "..") {
        return Err("pattern must not contain '..'");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_allows_docs_src_tests_and_readme_only() {
        let policy = AegisPolicy::default();
        policy.validate().unwrap();
        assert!(policy.write_allowed("src/lib.rs"));
        assert!(policy.write_allowed("docs/aegis/overview.md"));
        assert!(policy.write_allowed("tests/e2e.rs"));
        assert!(policy.write_allowed("README.md"));
        assert!(!policy.write_allowed("Cargo.toml"));
        assert!(!policy.write_allowed("src/../../outside.txt"));
        assert!(policy.write_denied("src/.env"));
    }

    #[test]
    fn unknown_fields_are_refused() {
        let text = r#"{"schema":"qat-aegis.policy/1","magic":true}"#;
        assert!(AegisPolicy::from_json(text).is_err());
    }

    #[test]
    fn policy_hash_is_stable_and_changes_with_policy() {
        let a = AegisPolicy::default();
        let b = AegisPolicy::default();
        assert_eq!(a.hash().unwrap(), b.hash().unwrap());
        let mut c = AegisPolicy::default();
        c.allow_delete = true;
        assert_ne!(a.hash().unwrap(), c.hash().unwrap());
    }

    #[test]
    fn absolute_and_parent_patterns_are_refused() {
        let mut policy = AegisPolicy::default();
        policy.allow_write.push("/etc/**".into());
        assert!(policy.validate().is_err());
        policy.allow_write = vec!["../**".into()];
        assert!(policy.validate().is_err());
    }
}
