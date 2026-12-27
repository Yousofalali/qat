//! Error types for signed provenance manifests.

use std::path::PathBuf;

use thiserror::Error;

/// Everything that can make signing, verification, key handling or inspection fail.
#[derive(Debug, Error)]
pub enum ProvenanceError {
    /// A filesystem operation failed.
    #[error("io error at {path}: {source}")]
    Io {
        /// The path that was being read or written.
        path: PathBuf,
        /// The underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// A key file is malformed or inconsistent.
    #[error("key error: {0}")]
    Key(String),
    /// A path is absolute, escapes the root, or is otherwise not a safe relative path.
    #[error("unsafe path {path:?}: {reason}")]
    UnsafePath {
        /// The rejected path.
        path: String,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// A symlink was found inside a tree that must contain only regular files and directories.
    #[error("symlink refused: {0} (only regular files and directories are allowed)")]
    Symlink(String),
    /// The manifest is malformed or internally inconsistent.
    #[error("invalid manifest: {0}")]
    Manifest(String),
    /// A Claude plugin layout file could not be interpreted as a capability declaration.
    #[error("capability extraction failed in {path}: {reason}")]
    Capability {
        /// The relative path of the offending file.
        path: String,
        /// What could not be interpreted.
        reason: String,
    },
    /// The Ed25519 signature does not verify under the pinned key.
    #[error("signature verification failed: {0}")]
    Signature(String),
    /// The directory contents do not match the signed manifest.
    #[error("verification failed: {0}")]
    Verify(String),
}
