//! Error taxonomy for the hybrid router.
//!
//! Every failure mode is represented by a typed variant so callers can decide
//! whether a failure is a routing concern, a cloud-transport concern, or a
//! local-model concern without parsing error strings.

use thiserror::Error;

use crate::types::LocalReason;

/// Errors returned by [`crate::HybridRouter`] and the local model backends.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RouterError {
    /// The supplied [`crate::RouterConfig`] is unusable.
    #[error("invalid router configuration: {0}")]
    Config(String),
    /// The supplied [`crate::ChatRequest`] is empty or structurally invalid.
    #[error("invalid chat request: {0}")]
    InvalidRequest(String),
    /// The cloud endpoint could not be reached (DNS, TCP, TLS, timeout, body I/O).
    #[error("cloud transport failure: {0}")]
    CloudTransport(String),
    /// The cloud endpoint answered with a non-success HTTP status.
    #[error("cloud endpoint returned HTTP {status}: {body}")]
    CloudStatus { status: u16, body: String },
    /// The cloud endpoint answered with JSON that is not a chat completion.
    #[error("cloud endpoint returned an invalid chat completion: {0}")]
    CloudProtocol(String),
    /// A required local model file (or its tokenizer metadata) is not available.
    #[error("local model unavailable: {0}")]
    ModelUnavailable(String),
    /// A local ONNX session (or statistical model) failed while running.
    #[error("local inference failed: {0}")]
    Inference(String),
    /// The ONNX runtime environment itself is not usable in this process.
    #[error("local inference backend is unavailable: {0}")]
    BackendUnavailable(String),
    /// Reading or decoding a local model artifact failed.
    #[error("local model artifact error: {0}")]
    Io(String),
    /// The cloud attempt failed and the local survival path could not produce
    /// a response either.
    #[error("cloud request failed ({cloud}) and the local survival path is unavailable: {local}")]
    BothRoutesFailed { cloud: String, local: String },
}

impl RouterError {
    /// Returns the local-route reason that a cloud failure maps to.
    ///
    /// Returns `None` for configuration, request-validation, and local-model
    /// errors: those are not caused by cloud unavailability.
    pub fn cloud_local_reason(&self) -> Option<LocalReason> {
        match self {
            RouterError::CloudTransport(_) => Some(LocalReason::CloudUnreachable),
            RouterError::CloudStatus { .. } => Some(LocalReason::CloudHttpError),
            RouterError::CloudProtocol(_) => Some(LocalReason::CloudProtocolError),
            _ => None,
        }
    }

    /// True when the error came from the cloud leg of a completion.
    pub fn is_cloud_error(&self) -> bool {
        self.cloud_local_reason().is_some()
    }
}
