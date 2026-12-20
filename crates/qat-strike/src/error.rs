//! Error types for `qat-strike`.
//!
//! Every fallible entry point in the crate returns [`StrikeError`]. Scope
//! denials are preserved as the structured [`qat_core_lib::scope::ScopeDenied`]
//! value so callers can inspect the operation, target and reason that the
//! capability engine recorded.

use qat_core_lib::ledger::LedgerError;
use qat_core_lib::mesh::MeshError;
use qat_core_lib::scope::ScopeDenied;

/// Errors raised by the strike control plane.
#[derive(Debug, thiserror::Error)]
pub enum StrikeError {
    /// The capability engine refused the operation. Nothing was executed.
    #[error("scope denied: {0}")]
    ScopeDenied(#[from] ScopeDenied),

    /// An input value failed validation before any work was attempted.
    #[error("invalid strike input: {0}")]
    InvalidInput(String),

    /// The supplied target kind cannot be used for network recon.
    #[error("unsupported recon target `{0}`: expected an IP, CIDR or domain")]
    UnsupportedTarget(String),

    /// A CIDR target expands to more hosts than the configured bound.
    #[error("target expands beyond the configured host limit of {limit}")]
    TargetTooLarge { limit: usize },

    /// More ports were supplied than the configured bound.
    #[error("too many ports requested: {requested} (limit {limit})")]
    TooManyPorts { requested: usize, limit: usize },

    /// The HTTP client used for banner/title probes could not be constructed.
    #[error("recon HTTP client setup failed: {0}")]
    ReconSetup(String),

    /// DNS resolution of the requested domain failed.
    #[error("DNS resolution failed for {host}: {reason}")]
    DnsResolution { host: String, reason: String },

    /// A domain resolved to an address that no capability authorizes.
    #[error("resolved address {address} for {host} is not authorized: {reason}")]
    ResolvedAddressDenied {
        host: String,
        address: String,
        reason: String,
    },

    /// Filesystem access failed.
    #[error("strike I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON encoding or decoding failed.
    #[error("strike JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// A ledger append, checkout or verification failed.
    #[error("ledger error: {0}")]
    Ledger(#[from] LedgerError),

    /// Publishing a frame on the local bus failed.
    #[error("mesh bus error: {0}")]
    Bus(#[from] MeshError),

    /// The append-only agent memory could not be opened, written or verified.
    #[error("agent memory error: {0}")]
    Memory(String),

    /// The hash chain of the persisted agent memory is inconsistent.
    #[error("agent memory integrity failure: {0}")]
    MemoryIntegrity(String),

    /// Spawning or talking to an MCP server failed at the transport layer.
    #[error("MCP transport error: {0}")]
    McpTransport(String),

    /// The MCP server answered with a JSON-RPC error object.
    #[error("MCP protocol error {code}: {message}")]
    McpProtocol { code: i64, message: String },

    /// An MCP request exceeded its configured deadline.
    #[error("MCP request `{method}` timed out after {timeout_ms} ms")]
    McpTimeout { method: String, timeout_ms: u64 },

    /// The MCP server closed its stdout while a request was outstanding.
    #[error("MCP server closed the connection while waiting for `{method}`: {detail}")]
    McpClosed { method: String, detail: String },

    /// A catalogued tool belongs to a facet that is not enabled on the router.
    #[error("MCP tool `{tool}` is gated by the disabled facet `{facet}`")]
    FacetDenied { tool: String, facet: String },

    /// The tool is not part of the catalog and unregistered tools are refused.
    #[error("MCP tool `{tool}` is not registered in the strike tool catalog")]
    ToolUnregistered { tool: String },

    /// A malformed MCP response or invalid MCP call arguments.
    #[error("MCP routing error: {0}")]
    Mcp(String),

    /// Invalid operator-control request or state transition.
    #[error("control plane error: {0}")]
    Control(String),

    /// The control plane refuses to bind anything except a loopback address.
    #[error("control plane refuses non-loopback bind address {0}")]
    NonLoopbackBind(String),

    /// A bearer token did not authenticate a session or operator.
    #[error("invalid or missing bearer token")]
    InvalidToken,

    /// The referenced operator session is unknown or its lease has expired.
    #[error("operator session is unknown or expired")]
    SessionUnavailable,

    /// An HTTP request to the control plane was malformed or unsupported.
    #[error("control-plane HTTP error: {0}")]
    Http(String),

    /// A mission plan lookup or transition was invalid.
    #[error("mission plan error: {0}")]
    Mission(String),

    /// A red-team probe or policy definition was invalid.
    #[error("red-team error: {0}")]
    RedTeam(String),
}
