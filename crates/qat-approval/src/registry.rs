//! Pluggable single-use registry.
//!
//! [`verify_and_consume`](crate::verify_and_consume) claims an approval's
//! single-use id in a [`SingleUseRegistry`] after the ticket has passed every
//! stateless check. The trait is the seam for a durable store (for example
//! SQLite with a unique constraint); [`InMemoryRegistry`] is the prototype
//! implementation used by tests and single-process demos.

use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard};

/// Result of attempting to claim an approval id for single use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// The id had not been claimed before; this call consumed it.
    Fresh,
    /// The id was already claimed; the ticket is a replay.
    Replay,
}

/// Error returned by a [`SingleUseRegistry`] backend.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("single-use registry error: {}", .message)]
pub struct RegistryError {
    /// Human-readable description of the backend failure.
    pub message: String,
}

impl RegistryError {
    /// Construct a registry error from any displayable description.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Storage used to enforce that each single-use id is consumed at most once.
///
/// # Contract
///
/// * [`SingleUseRegistry::claim`] must be atomic: concurrent claims for the
///   same id must yield exactly one [`Claim::Fresh`], and every other claim
///   must yield [`Claim::Replay`].
/// * [`SingleUseRegistry::is_used`] is a read-only lookup for diagnostics and
///   must not consume anything.
/// * A backend error must be returned as [`RegistryError`]; callers fail
///   closed (the approval is not treated as consumed and nothing is granted).
///
/// A durable implementation is required for single-use guarantees across
/// process restarts. [`InMemoryRegistry`] only covers the lifetime of the
/// process that owns it.
pub trait SingleUseRegistry {
    /// Atomically mark `single_use_id` as used.
    ///
    /// Returns [`Claim::Fresh`] exactly once per id and [`Claim::Replay`] for
    /// every later claim.
    fn claim(&self, single_use_id: &str) -> Result<Claim, RegistryError>;

    /// Report whether `single_use_id` has already been claimed.
    fn is_used(&self, single_use_id: &str) -> Result<bool, RegistryError>;
}

/// Process-local, thread-safe [`SingleUseRegistry`] backed by a `BTreeSet`.
///
/// Claimed ids are retained for the lifetime of this value and never pruned
/// (they are small). This is an experimental in-memory registry; it does not
/// survive a restart and is not a durable single-use store.
#[derive(Debug, Default)]
pub struct InMemoryRegistry {
    claimed: Mutex<BTreeSet<String>>,
}

impl InMemoryRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of single-use ids currently recorded as claimed.
    pub fn claimed_count(&self) -> Result<usize, RegistryError> {
        Ok(self.lock()?.len())
    }

    fn lock(&self) -> Result<MutexGuard<'_, BTreeSet<String>>, RegistryError> {
        self.claimed
            .lock()
            .map_err(|_| RegistryError::new("in-memory registry lock poisoned"))
    }
}

impl SingleUseRegistry for InMemoryRegistry {
    fn claim(&self, single_use_id: &str) -> Result<Claim, RegistryError> {
        if single_use_id.is_empty() {
            return Err(RegistryError::new("single_use_id must not be empty"));
        }
        let mut claimed = self.lock()?;
        if claimed.contains(single_use_id) {
            Ok(Claim::Replay)
        } else {
            claimed.insert(single_use_id.to_string());
            Ok(Claim::Fresh)
        }
    }

    fn is_used(&self, single_use_id: &str) -> Result<bool, RegistryError> {
        if single_use_id.is_empty() {
            return Err(RegistryError::new("single_use_id must not be empty"));
        }
        Ok(self.lock()?.contains(single_use_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_claim_is_fresh_and_later_claims_are_replay() {
        let registry = InMemoryRegistry::new();
        assert!(!registry.is_used("ec-0123456789abcdef").unwrap());
        assert_eq!(registry.claimed_count().unwrap(), 0);

        assert_eq!(registry.claim("ec-0123456789abcdef").unwrap(), Claim::Fresh);
        assert!(registry.is_used("ec-0123456789abcdef").unwrap());
        assert_eq!(registry.claimed_count().unwrap(), 1);

        assert_eq!(
            registry.claim("ec-0123456789abcdef").unwrap(),
            Claim::Replay
        );
        assert_eq!(
            registry.claim("ec-0123456789abcdef").unwrap(),
            Claim::Replay
        );
        assert_eq!(registry.claimed_count().unwrap(), 1);
    }

    #[test]
    fn distinct_ids_and_instances_are_independent() {
        let first = InMemoryRegistry::new();
        let second = InMemoryRegistry::new();
        assert_eq!(first.claim("ec-aaaaaaaaaaaaaaaa").unwrap(), Claim::Fresh);
        assert_eq!(first.claim("ec-bbbbbbbbbbbbbbbb").unwrap(), Claim::Fresh);
        assert!(!second.is_used("ec-aaaaaaaaaaaaaaaa").unwrap());
        assert_eq!(second.claim("ec-aaaaaaaaaaaaaaaa").unwrap(), Claim::Fresh);
    }

    #[test]
    fn empty_ids_are_backend_errors() {
        let registry = InMemoryRegistry::new();
        assert!(registry.claim("").is_err());
        assert!(registry.is_used("").is_err());
        assert_eq!(registry.claimed_count().unwrap(), 0);
    }
}
