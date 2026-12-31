//! Error type for the QAT evidence ledger.

use std::path::PathBuf;

/// Every fallible ledger operation returns `Result<T, LedgerError>`.
///
/// Verification of an untrusted ledger database or Sijill proof is expressed
/// through [`crate::IntegrityReport`] (for [`crate::Ledger::verify`]) and
/// [`LedgerError::ProofInvalid`] (for [`crate::SijillBundle::verify`]); all
/// other variants describe an operation that could not be carried out.
#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    /// SQLite reported an error while opening, reading, or writing the ledger.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// A filesystem operation failed. The path is carried for diagnostics.
    #[error("i/o error on {path}: {source}")]
    Io {
        /// Path that was being accessed.
        path: PathBuf,
        /// Underlying operating-system error.
        #[source]
        source: std::io::Error,
    },

    /// The ledger path argument is unusable (empty, or not a file/directory).
    #[error("invalid ledger path: {0}")]
    InvalidPath(String),

    /// The Ed25519 key file could not be parsed or failed its own consistency
    /// checks (secret key does not derive the recorded public key, bad hex,
    /// unknown format, and so on).
    #[error("key store error: {0}")]
    KeyStore(String),

    /// The ledger has an established public key but its key file is gone.
    /// The ledger refuses to silently rotate its signing key.
    #[error("key file missing at {0}; the existing ledger key will not be replaced")]
    KeyMissing(PathBuf),

    /// The key file exists but belongs to a different key than the one recorded
    /// in the ledger metadata.
    #[error(
        "key file {path} does not match the ledger public key: expected {expected}, found {actual}"
    )]
    KeyMismatch {
        /// Key file that was inspected.
        path: PathBuf,
        /// Public key recorded in the ledger metadata.
        expected: String,
        /// Public key derived from the key file.
        actual: String,
    },

    /// A record body could not be encoded or decoded (rkyv archive failure,
    /// malformed attributes, unsupported body version).
    #[error("record codec error: {0}")]
    Codec(String),

    /// The caller supplied a draft that violates the ledger's input rules.
    #[error("invalid draft: {0}")]
    InvalidDraft(String),

    /// A node reference (parent, edge endpoint) does not resolve to a node.
    #[error("node reference not found: {0}")]
    NodeNotFound(String),

    /// A node reference is a prefix that matches more than one node.
    #[error("ambiguous node reference {reference}: matches {candidates:?}")]
    AmbiguousReference {
        /// The prefix that was supplied.
        reference: String,
        /// Full ids that matched the prefix.
        candidates: Vec<String>,
    },

    /// The draft asked for a timestamp older than the newest record.
    #[error(
        "non-monotonic timestamp: requested {requested_us} us, last record is at {last_us} us"
    )]
    NonMonotonicTimestamp {
        /// Timestamp requested by the draft.
        requested_us: i64,
        /// Timestamp of the current head record.
        last_us: i64,
    },

    /// A checkout target is well-formed but matches no record or time boundary.
    #[error("checkout target not found: {0}")]
    CheckoutNotFound(String),

    /// A checkout hash prefix matches more than one record.
    #[error("ambiguous checkout target {target}: matches {candidates:?}")]
    AmbiguousCheckout {
        /// The prefix that was supplied.
        target: String,
        /// Full record ids that matched the prefix.
        candidates: Vec<String>,
    },

    /// A checkout target is not a hash, timestamp, or empty head selector.
    #[error("invalid checkout target: {0}")]
    InvalidCheckoutTarget(String),

    /// The standalone cryptographic verification of a Sijill proof failed.
    #[error("sijill proof verification failed: {0}")]
    ProofInvalid(String),

    /// The ledger's `meta` table is missing, malformed, or inconsistent with a
    /// format this crate understands.
    #[error("ledger metadata error: {0}")]
    Metadata(String),

    /// A panic in another thread poisoned the ledger's connection mutex.
    #[error("ledger state lock was poisoned")]
    LockPoisoned,
}

impl LedgerError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
