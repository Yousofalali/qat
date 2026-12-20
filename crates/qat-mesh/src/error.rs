//! Error types for the QAT mesh transport.

use thiserror::Error;

/// Every fallible qat-mesh operation returns this error type.
#[derive(Debug, Error)]
pub enum MeshError {
    /// A [`crate::MeshFrame`] could not be serialized into its rkyv representation.
    #[error("failed to encode mesh frame: {0}")]
    Encode(String),

    /// A validated rkyv frame could not be materialized back into a [`crate::MeshFrame`].
    #[error("failed to decode mesh frame: {0}")]
    Decode(String),

    /// An archived frame failed rkyv validation.
    #[error("failed to validate archived mesh frame: {0}")]
    Archive(String),

    /// The wire bytes do not follow the four-byte big-endian length-prefixed framing.
    #[error("invalid mesh frame: {0}")]
    InvalidFrame(String),

    /// A frame exceeds [`crate::MAX_FRAME_BYTES`].
    #[error("mesh frame of {length} bytes exceeds the maximum of {max} bytes")]
    FrameTooLarge {
        /// Size declared or requested by the caller.
        length: usize,
        /// Hard limit enforced by this crate.
        max: usize,
    },

    /// JSON payload encoding or decoding failed.
    #[error("JSON payload error: {0}")]
    Json(#[from] serde_json::Error),

    /// A local filesystem operation failed.
    #[error("I/O error while {context}: {source}")]
    Io {
        /// Human-readable description of the operation.
        context: String,
        /// Underlying operating-system error.
        #[source]
        source: std::io::Error,
    },

    /// A certificate or private key could not be generated, parsed or installed.
    #[error("certificate error: {0}")]
    Certificate(String),

    /// A rustls or QUIC TLS configuration could not be constructed.
    #[error("TLS configuration error: {0}")]
    Tls(String),

    /// A QUIC connection or stream operation failed.
    #[error("QUIC transport error: {0}")]
    Transport(String),

    /// The supplied node name cannot be used as a safe PKI file stem.
    #[error("invalid mesh node name: {0}")]
    InvalidNodeName(String),

    /// The PKI directory is missing a file required to complete the operation.
    #[error("mesh PKI is incomplete: {0}")]
    IncompletePki(String),

    /// The QUIC endpoint has been closed and cannot accept new connections.
    #[error("mesh endpoint closed")]
    EndpointClosed,

    /// The server name cannot be used for certificate verification.
    #[error("invalid mesh server name: {0}")]
    InvalidServerName(String),
}
