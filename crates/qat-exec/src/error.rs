//! Typed error type for the `qat-exec` kernel.

use thiserror::Error;

/// Everything that can go wrong around a `qat-exec` run.
///
/// A denied *capability* is not an `ExecError`: denials are returned to the
/// guest as negative `i32`/`i64` codes and recorded in
/// [`crate::ExecReport::capabilities`]. `ExecError` covers host-side failures
/// and guest traps that end the run.
#[derive(Debug, Error)]
pub enum ExecError {
    /// Host-side I/O failure (reading a module, certificate or issuer key).
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON encoding/decoding failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// Wasmtime compilation, instantiation or execution failure.
    #[error("wasmtime error: {0}")]
    Wasm(#[from] wasmtime::Error),
    /// Invalid caller-supplied input (malformed issuer key, limits, export
    /// signature, ...).
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// The module neither exports `run() -> i64` nor `_start() -> ()`.
    #[error("guest does not export `_start` or `run`")]
    MissingEntryPoint,
    /// The guest trapped for a reason other than the configured resource limits.
    #[error("guest trapped: {0}")]
    Trap(String),
    /// A configured sandbox limit was exceeded (fuel, epoch deadline, memory).
    #[error("guest exceeded a sandbox limit: {0}")]
    Limit(String),
}

/// Convenience result alias.
pub type ExecResult<T> = Result<T, ExecError>;
