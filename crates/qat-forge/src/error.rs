//! Error type shared by every `qat-forge` module.

use thiserror::Error;

/// Errors emitted by the forge engines.
///
/// Scope denials are surfaced as their own variant so callers can distinguish
/// "the capability engine said no" from "the target is broken" without string
/// matching. Every fallible public entry point returns `Result<_, ForgeError>`.
#[derive(Debug, Error)]
pub enum ForgeError {
    /// Filesystem failure while reading a source file, writing a harness or
    /// creating a scratch directory.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Ledger append/checkout failure while recording evidence.
    #[error("ledger error: {0}")]
    Ledger(#[from] qat_core_lib::ledger::LedgerError),
    /// Local bus publish failure while emitting a forge event.
    #[error("mesh bus error: {0}")]
    Mesh(#[from] qat_core_lib::mesh::MeshError),
    /// UTF-8 / JSON serialization failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// The default-deny scope engine refused an active operation.
    #[error("scope denied: {0}")]
    Scope(#[from] qat_core_lib::scope::ScopeDenied),
    /// A harness specification is malformed (bad identifier, zero length...).
    #[error("invalid harness specification: {0}")]
    InvalidHarness(String),
    /// A campaign specification is malformed or its target is unusable.
    #[error("invalid campaign specification: {0}")]
    InvalidCampaign(String),
    /// An input path or source file is not usable for the requested operation.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// No usable C compiler could be located, or the requested compiler mode
    /// is not supported by the detected compiler.
    #[error("compiler unavailable: {0}")]
    CompilerUnavailable(String),
    /// The compiler was launched but rejected the translation unit or failed
    /// while linking.
    #[error("compilation failed: {0}")]
    CompilationFailed(String),
    /// A target process could not be spawned or waited on.
    #[error("target launch failed: {0}")]
    TargetLaunch(String),
    /// A unified diff is malformed or does not apply to the supplied source.
    #[error("invalid unified diff: {0}")]
    InvalidDiff(String),
    /// The finding's sink has no sound, generic source rewrite.
    #[error("patch synthesis unsupported: {0}")]
    UnsupportedPatch(String),
}
