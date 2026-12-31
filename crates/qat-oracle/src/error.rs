//! Error types for QAT Oracle.

use std::path::PathBuf;

/// Errors returned by the QAT Oracle library, store, and MCP server.
#[derive(Debug, thiserror::Error)]
pub enum OracleError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid JSON at {path}: {message}")]
    InvalidJson { path: PathBuf, message: String },

    #[error("file too large: {path} (limit {limit} bytes)")]
    FileTooLarge { path: PathBuf, limit: usize },

    #[error("file already exists; refusing to overwrite: {path}")]
    AlreadyExists { path: PathBuf },

    #[error("not initialized: {message}")]
    NotInitialized { message: String },

    #[error("request not found: {0}")]
    RequestNotFound(String),

    #[error("no operator response recorded for request: {0}")]
    ResponseNotFound(String),

    #[error("a decision is already recorded for request {0}; decisions are final and cannot be overwritten")]
    ResponseExists(String),

    #[error("request expired at {expires_at}; operator response attempted at {now}")]
    RequestExpired { expires_at: i64, now: i64 },

    #[error("request is not yet valid: created_at {created_at} is after {now}")]
    RequestNotYetValid { created_at: i64, now: i64 },

    #[error("invalid request: {0}")]
    InvalidRequest(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("invalid key: {0}")]
    InvalidKey(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("MCP error: {0}")]
    Mcp(String),
}

impl OracleError {
    /// Stable, machine-readable error code used by the MCP tools.
    pub fn code(&self) -> &'static str {
        match self {
            OracleError::Io { .. } => "io_error",
            OracleError::InvalidJson { .. } => "invalid_json",
            OracleError::FileTooLarge { .. } => "file_too_large",
            OracleError::AlreadyExists { .. } => "already_exists",
            OracleError::NotInitialized { .. } => "not_initialized",
            OracleError::RequestNotFound(_) => "request_not_found",
            OracleError::ResponseNotFound(_) => "response_not_found",
            OracleError::ResponseExists(_) => "already_decided",
            OracleError::RequestExpired { .. } => "request_expired",
            OracleError::RequestNotYetValid { .. } => "request_not_yet_valid",
            OracleError::InvalidRequest(_) => "invalid_request",
            OracleError::InvalidArgument(_) => "invalid_argument",
            OracleError::InvalidKey(_) => "invalid_key",
            OracleError::Serialization(_) => "serialization_error",
            OracleError::Mcp(_) => "mcp_error",
        }
    }
}

/// Convenience result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, OracleError>;
