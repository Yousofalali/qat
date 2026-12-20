//! `qat-scope` — the default-deny capability scope engine of PROJECT QAT.
//!
//! Every action performed by a QAT engine must be authorized against a signed
//! capability token. Tokens are minted by an operator-controlled Ed25519
//! issuer key, persisted as JSON files with the `.qat-scope` extension, and
//! evaluated deterministically by [`ScopeEngine::authorize_at`].
//!
//! # Quick tour
//!
//! ```
//! use qat_scope::{
//!     parse_scope_target, parse_ttl, ActionRequest, MintRequest, ScopeEngine,
//! };
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let dir = tempfile::tempdir()?;
//! let engine = ScopeEngine::open(dir.path().join("keys"), dir.path().join("scopes"))?;
//! assert!(engine
//!     .authorize(ActionRequest::new("recon", parse_scope_target("10.0.0.5")?))
//!     .is_err()); // default deny: no tokens yet
//!
//! let token = engine.mint(MintRequest {
//!     subject: "operator".to_string(),
//!     cidrs: vec!["10.0.0.0/24".to_string()],
//!     domains: vec!["*.example.com".to_string()],
//!     processes: Vec::new(),
//!     binary_sha256: Vec::new(),
//!     operations: vec!["recon".to_string()],
//!     ttl_secs: parse_ttl("15m")?,
//! })?;
//! let authorization = engine.authorize(ActionRequest::new("recon", parse_scope_target("10.0.0.5")?))?;
//! assert_eq!(authorization.token_id, token.id);
//! assert!(engine
//!     .authorize(ActionRequest::new("recon", parse_scope_target("10.0.1.5")?))
//!     .is_err());
//! # Ok(())
//! # }
//! ```
//!
//! # Semantics
//!
//! * **Default deny.** A fresh engine has no tokens and approves nothing. An
//!   empty grant list denies that target kind, and an empty `operations` list
//!   denies every operation (`*` is the explicit all-operations wildcard).
//! * **Authenticity.** A token is accepted only when its `issuer_public_key`
//!   is this engine's issuer key and its Ed25519 signature verifies over the
//!   canonical signing payload (domain-separated JSON covering every field
//!   except `signature`). Wrong-issuer, tampered, and malformed tokens are
//!   rejected.
//! * **Time.** Validity is the half-open interval
//!   `not_before_us <= now_us < expires_at_us`. `mint_at` and `authorize_at`
//!   take explicit microsecond timestamps, making decisions fully
//!   deterministic and testable without sleeping.
//! * **Target matching.** IP targets match any granted CIDR containing them;
//!   CIDR targets must be wholly contained in a granted CIDR; domains match
//!   exactly or, for `*.example.com` grants, any strict subdomain (not the
//!   apex); processes match exact names (ASCII case-insensitive on Windows);
//!   SHA-256 digests match exactly after lowercase normalization.
//! * **Revocation.** [`ScopeEngine::revoke`] removes the token file and records
//!   a tombstone so that a copied-back token file is still refused.
//! * **Determinism.** For fixed inputs and timestamp, authorization is
//!   repeatable. When multiple active tokens match, the latest expiry wins and
//!   the lexicographically smallest token id breaks ties.
//!
//! Authorization failures are [`ScopeDenied`] values; configuration, storage,
//! and malformed-input failures are [`ScopeError`] values.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod engine;
mod error;
mod target;
mod token;
mod ttl;

pub use engine::{ScopeEngine, ISSUER_KEY_FILE, REVOCATIONS_FILE, TOKEN_FILE_EXTENSION};
pub use error::{ScopeDenied, ScopeError};
pub use target::{parse_scope_target, ScopeTarget};
pub use token::{ActionRequest, Authorization, CapabilityGrant, CapabilityToken, MintRequest};
pub use ttl::parse_ttl;
