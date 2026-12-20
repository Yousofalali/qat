//! Error and denial types for the capability scope engine.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Errors raised while configuring, minting, reading, or maintaining scopes.
///
/// Authorization failures are *not* represented by this enum: they are
/// returned as [`ScopeDenied`] by [`crate::ScopeEngine::authorize`] and
/// [`crate::ScopeEngine::authorize_at`].
#[derive(Debug, thiserror::Error)]
pub enum ScopeError {
    /// A filesystem operation against the key or scope directory failed.
    #[error("scope storage I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// An existing issuer key file could not be decoded. It is never replaced
    /// automatically, because doing so would silently invalidate every token.
    #[error("issuer key at {path} is invalid: {reason}")]
    InvalidIssuerKey {
        /// Path of the unreadable issuer key file.
        path: PathBuf,
        /// Why the key file was rejected.
        reason: String,
    },

    /// A TTL string was malformed, zero, negative, or too large.
    #[error("invalid TTL {input:?}: {reason}")]
    InvalidTtl {
        /// The TTL expression that was supplied.
        input: String,
        /// Why the expression was rejected.
        reason: String,
    },

    /// A target string did not describe a concrete IP, CIDR, domain, process,
    /// or SHA-256 digest.
    #[error("invalid scope target {input:?}: {reason}")]
    InvalidTarget {
        /// The target expression that was supplied.
        input: String,
        /// Why the expression was rejected.
        reason: String,
    },

    /// A grant entry supplied to [`crate::ScopeEngine::mint`] was invalid.
    #[error("invalid capability grant: {0}")]
    InvalidGrant(String),

    /// A mint request was structurally invalid (e.g. empty subject or TTL).
    #[error("invalid mint request: {0}")]
    InvalidMintRequest(String),

    /// A signed token could not be produced or validated.
    #[error("invalid capability token: {0}")]
    InvalidToken(String),

    /// A token identifier passed to [`crate::ScopeEngine::revoke`] was unusable.
    #[error("invalid token id: {0}")]
    InvalidTokenId(String),

    /// JSON (de)serialization of token or revocation state failed.
    #[error("scope JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// A timestamp computation would overflow `i64` microseconds.
    #[error("timestamp arithmetic overflow")]
    TimeOverflow,

    /// The system clock is before the Unix epoch and cannot supply a time.
    #[error("system clock is before the Unix epoch")]
    Clock,
}

/// The structured result of a denied authorization request.
///
/// `target` is the canonical [`std::fmt::Display`] rendering of the requested
/// [`crate::ScopeTarget`], and `reason` is a human-readable explanation that
/// never contains secret key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("scope denied: {reason} (operation: {operation}, target: {target})")]
pub struct ScopeDenied {
    /// Why the request was refused.
    pub reason: String,
    /// The operation that was requested.
    pub operation: String,
    /// The canonical string rendering of the requested target.
    pub target: String,
}

impl ScopeDenied {
    /// Construct a denial record.
    pub fn new(
        reason: impl Into<String>,
        operation: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        Self {
            reason: reason.into(),
            operation: operation.into(),
            target: target.into(),
        }
    }
}
