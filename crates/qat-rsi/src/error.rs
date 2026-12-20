//! Error types for the QAT recursive self-improvement engine.

use thiserror::Error;

/// Every fallible operation in `qat-rsi` returns this typed error.
#[derive(Debug, Error)]
pub enum RsiError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// Wasmtime validation, compilation or instantiation failure that is not a
    /// sandbox policy trap.
    #[error("wasmtime error: {0}")]
    Component(#[from] wasmtime::Error),
    #[error("invalid tool name: {0}")]
    InvalidToolName(String),
    #[error("invalid tool version: {0}")]
    InvalidVersion(String),
    #[error("invalid synthesis request: {0}")]
    InvalidRequest(String),
    #[error("expression error: {0}")]
    Expression(String),
    #[error("synthesis error: {0}")]
    Synthesis(String),
    #[error("cargo build error: {0}")]
    Build(String),
    #[error("cargo build timed out after {seconds} seconds: {message}")]
    BuildTimeout { seconds: u64, message: String },
    /// A deterministic sandbox limit was exceeded (fuel, epoch, memory, input
    /// or output size), or a sandbox test assertion failed.
    #[error("sandbox violation: {0}")]
    Sandbox(String),
    /// The guest trapped with a Wasm trap other than the configured limits.
    #[error("tool trapped: {0}")]
    Trap(String),
    #[error("tool `{0}` is not mounted")]
    UnknownTool(String),
    #[error("skill error: {0}")]
    Skill(String),
    #[error("scope denied: {0}")]
    ScopeDenied(String),
    #[error("skill signature verification failed: {0}")]
    SkillVerification(String),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("ledger error: {0}")]
    Ledger(String),
    #[error("bus error: {0}")]
    Bus(String),
}

/// Convenience result alias.
pub type RsiResult<T> = Result<T, RsiError>;
