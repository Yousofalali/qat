//! Error types for `qat-ring0`.
//!
//! All errors are `thiserror` enums with `Display`; no public API panics on
//! malformed input, closed sockets or absent runtime state.

use qat_core_lib::ledger::LedgerError;
use qat_core_lib::mesh::MeshError;
use qat_ring0_ebpf::PolicyError;
use thiserror::Error;

/// Errors from the DNS wire codec, sinkhole policy and UDP server.
#[derive(Debug, Error)]
pub enum DnsError {
    /// Socket bind / send / receive failed.
    #[error("dns i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// Packet ended before a required field.
    #[error("dns packet too short ({0} bytes)")]
    PacketTooShort(usize),
    /// A name ran past the end of the packet.
    #[error("truncated dns name at offset {0}")]
    NameTruncated(usize),
    /// A label exceeded 63 bytes.
    #[error("dns label exceeds 63 bytes ({0})")]
    LabelTooLong(usize),
    /// A decoded textual name exceeded 253 characters.
    #[error("dns name exceeds 253 characters")]
    NameTooLong,
    /// A label contained non-printable bytes, a dot, reserved length bits or invalid UTF-8.
    #[error("invalid dns label: {0}")]
    InvalidLabel(String),
    /// A compression pointer pointed outside the packet.
    #[error("dns compression pointer {0} is outside the packet")]
    InvalidPointer(usize),
    /// Compression pointers looped or exceeded the jump budget.
    #[error("dns name compression loop or excessive pointer jumps")]
    CompressionLoop,
    /// The packet had the QR bit set (it is a response, not a query).
    #[error("dns message is a response, not a query")]
    NotAQuery,
    /// Only standard queries (opcode 0) are supported.
    #[error("dns opcode {0} is unsupported (only standard queries)")]
    UnsupportedOpcode(u8),
    /// A query must carry exactly one question.
    #[error("dns query must contain exactly one question, found {0}")]
    QuestionCount(u16),
    /// The question was cut off after the name.
    #[error("truncated dns question")]
    QuestionTruncated,
    /// A textual name passed to the builder was invalid.
    #[error("invalid dns name `{0}`: {1}")]
    InvalidName(String, String),
    /// A sinkhole policy or suffix entry was invalid.
    #[error("invalid dns sinkhole policy: {0}")]
    InvalidPolicy(String),
    /// Starting the server requires a Tokio runtime.
    #[error("no Tokio runtime available to start the DNS sinkhole: {0}")]
    NoRuntime(String),
    /// The sinkhole was stopped and cannot be restarted; bind a new one.
    #[error("dns sinkhole has been stopped and cannot be restarted")]
    Stopped,
}

/// Errors from the HTTP decoy mesh, honeytokens and policy.
#[derive(Debug, Error)]
pub enum DecoyError {
    /// Listener or connection I/O failed.
    #[error("decoy i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// A non-loopback bind was attempted without opting in.
    #[error("refusing to bind decoy mesh to non-loopback address {0}; set allow_non_loopback to opt in explicitly")]
    NonLoopbackBind(std::net::SocketAddr),
    /// Decoy policy, lure set or honeytoken configuration was invalid.
    #[error("invalid decoy policy: {0}")]
    InvalidPolicy(String),
    /// Starting the server requires a Tokio runtime.
    #[error("no Tokio runtime available to start the decoy mesh: {0}")]
    NoRuntime(String),
    /// The OS random source failed while minting honeytokens.
    #[error("could not generate a honeytoken from OS entropy: {0}")]
    Token(String),
    /// The decoy mesh was stopped and cannot be restarted; bind a new one.
    #[error("decoy mesh has been stopped and cannot be restarted")]
    Stopped,
}

/// Unified error for [`crate::engine::Ring0Engine`].
#[derive(Debug, Error)]
pub enum Ring0Error {
    /// Policy compilation or validation failed.
    #[error("policy: {0}")]
    Policy(#[from] PolicyError),
    /// Evaluator construction failed.
    #[error("evaluator: {0}")]
    Evaluator(#[from] qat_ring0_ebpf::evaluator::EvaluatorError),
    /// DNS codec/server error.
    #[error("dns: {0}")]
    Dns(#[from] DnsError),
    /// Decoy mesh error.
    #[error("decoy: {0}")]
    Decoy(#[from] DecoyError),
    /// Ledger append/read failed.
    #[error("ledger: {0}")]
    Ledger(#[from] LedgerError),
    /// Local bus publish failed.
    #[error("bus: {0}")]
    Mesh(#[from] MeshError),
    /// JSON serialization failed.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    /// Generic I/O failure.
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    /// A server was started outside a Tokio runtime.
    #[error("no Tokio runtime: {0}")]
    NoRuntime(String),
    /// Caller supplied an invalid argument (empty process name, bad digest, …).
    #[error("invalid input: {0}")]
    InvalidInput(String),
}
