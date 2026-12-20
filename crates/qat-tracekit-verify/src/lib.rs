//! Independent verifier for Tracekit `tracekit.bundle.v2` evidence.
//!
//! Written from the published format (`docs/format-v2.md`), the verdict
//! description, the event schema, and the test vectors. The library reads a
//! bundle and a trust config and returns the integrity verdict, the assurance
//! level, and one line per check.
//!
//! Verification establishes that the records were signed by keys the log
//! declared, that each run is an unbroken chain, and that the run's ends are
//! included in a tree whose checkpoint the pinned log key signed. It does not
//! establish that the signer recorded every action, that a tool result is true,
//! or that the signing key was out of the agent's reach.

#![forbid(unsafe_code)]

pub mod b64;
pub mod ed25519;
pub mod jcs;
pub mod json;
pub mod labels;
pub mod merkle;
pub mod note;
pub mod schema;
pub mod sha256;
pub mod verify;
pub mod zip;

pub use verify::{verify, Report, FORMAT_VERSION};
