//! Error types for the QAT reverse-engineering engine.

use qat_core_lib::QatError;
use qat_ledger::LedgerError;
use qat_scope::ScopeDenied;
use thiserror::Error;

/// Every fallible operation in `qat-re` returns `Result<T, ReError>`.
#[derive(Debug, Error)]
pub enum ReError {
    /// Filesystem failure while reading an artifact or maintaining the store.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// A tool emitted JSON that did not conform to the expected structure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// An argument was rejected before any process was started.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// A path was empty, missing, not a regular file, or unsafe to hand to a tool.
    #[error("rejected path: {0}")]
    PathRejected(String),
    /// An external tool is not installed or an explicit override is not usable.
    #[error("tool `{tool}` is unavailable: {hint}")]
    ToolUnavailable {
        /// Canonical tool name (`zword`, `objdump`, ...).
        tool: String,
        /// Installation guidance or the reason the configured binary was rejected.
        hint: String,
    },
    /// A tool exceeded the wall-clock deadline and was terminated.
    #[error("tool `{tool}` exceeded its {timeout_ms} ms deadline")]
    Timeout {
        /// Canonical tool name.
        tool: String,
        /// Deadline in milliseconds.
        timeout_ms: u64,
    },
    /// A tool ran but failed without producing a usable JSON answer.
    #[error("tool `{tool}` exited with {exit_code:?}: {stderr}")]
    ProcessFailed {
        /// Canonical tool name.
        tool: String,
        /// Exit status when the process terminated normally.
        exit_code: Option<i32>,
        /// Bounded stderr excerpt.
        stderr: String,
    },
    /// A tool ran but its output could not be interpreted.
    #[error("tool `{tool}` returned output that could not be parsed: {message}")]
    InvalidOutput {
        /// Canonical tool name.
        tool: String,
        /// What was wrong with the output.
        message: String,
    },
    /// The capability engine denied an active operation.
    #[error("scope denied: {0}")]
    ScopeDenied(#[from] ScopeDenied),
    /// The evidence ledger rejected an append.
    #[error("ledger: {0}")]
    Ledger(#[from] LedgerError),
    /// The local mesh bus rejected a publication.
    #[error("mesh: {0}")]
    Mesh(#[from] qat_core_lib::mesh::MeshError),
    /// A `qat-core` runtime helper failed.
    #[error("runtime: {0}")]
    Core(#[from] QatError),
}
