//! # qat-provenance
//!
//! Offline-verifiable, publisher-signed provenance manifests for Claude Code
//! plugins, skills and MCP directory layouts (`qat-provenance/1`).
//!
//! A manifest proves that the holder of Ed25519 key K signed the exact listed
//! file bytes (by SHA-256) and the declared capability inventory for a
//! directory, and that the directory currently on disk matches them. It does
//! **not** prove who owns K, that the content is safe, that any installer or
//! agent enforces the manifest, that K is unrevoked/unexpired (there is no
//! revocation or expiry field), or that the files do not change between
//! verification and use (TOCTOU). Pin the public key out of band.
//!
//! ```no_run
//! use std::path::Path;
//! use qat_provenance::{build_manifest, verify_directory, PinnedPublicKey, ProvenanceKey};
//!
//! # fn main() -> Result<(), qat_provenance::ProvenanceError> {
//! let key = ProvenanceKey::generate();
//! let manifest = build_manifest(
//!     Path::new("my-plugin"),
//!     "my-plugin",
//!     "1.0.0",
//!     "2026-01-01T00:00:00Z",
//!     &key,
//! )?;
//! let pinned: PinnedPublicKey = key.pinned();
//! let report = verify_directory(Path::new("my-plugin"), &manifest, &pinned)?;
//! assert_eq!(report.publisher_key_id, pinned.key_id());
//! # Ok(())
//! # }
//! ```

pub mod canonical;
pub mod capability;
mod error;
mod keys;
mod manifest;

pub use canonical::{canonical_json, is_sha256_hex, validate_relative_path};
pub use capability::{
    extract_capabilities, Capabilities, HookCapability, HooksInventory, HooksSource,
    McpServerCapability, PluginCapability, SkillCapability, HOOKS_PATH, MCP_JSON_PATH,
    PLUGIN_MANIFEST_PATH,
};
pub use error::ProvenanceError;
pub use keys::{
    PinnedPublicKey, ProvenanceKey, PRIVATE_KEY_FILE, PRIVATE_KEY_FORMAT, PUBLIC_KEY_FILE,
    PUBLIC_KEY_FORMAT,
};
pub use manifest::{
    build_manifest, compute_root, normalize_created_at, plugin_identity, read_manifest,
    verify_directory, FileEntry, Manifest, Publisher, SignatureBlock, VerificationReport,
    EXCLUDED_DIRS, SCHEMA,
};
