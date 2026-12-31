//! Pinned-key appraisal of COSE_Sign1 EAT/CWT attestation tokens and export of
//! `qat-attestation-binding/1` records for embedding in QAT receipts.
//!
//! This crate verifies a COSE_Sign1 signature under a caller-pinned P-256 or
//! Ed25519 key, parses RFC 8392 CWT and RFC 9711 EAT claims from the CBOR
//! payload, checks caller-supplied nonce / measurement / subject-digest
//! expectations, checks time claims, and applies an explicit `dbgstat`
//! allowlist. It does **not** verify hardware quotes, endorsement chains or
//! vendor trust roots, and it never has a verify-any-key mode.

#![forbid(unsafe_code)]

pub mod appraise;
pub mod binding;
pub mod claims;
pub mod crypto;
pub mod error;
pub mod hexbytes;
pub mod token;

pub use appraise::{
    appraise, Appraisal, AppraisalIssue, AppraisalPolicy, Verdict, APPRAISAL_SCHEMA,
};
pub use binding::{
    export_binding, reappraise_binding, verify_binding, AppraisedFlags, AttestationBinding,
    BINDING_SCHEMA, BINDING_VERIFICATION_SCHEMA, EVIDENCE_FORMAT_COSE_SIGN1_CWT,
};
pub use claims::{Audience, Claims, DebugStatus};
pub use crypto::{AttestationAlgorithm, TrustKey};
pub use error::{AttestError, Result};
pub use hexbytes::HexBytes;
pub use token::{parse_cose_sign1, ParsedToken};

use sha2::{Digest, Sha256};

/// Appraiser identity recorded in bindings. Version follows the workspace
/// package version and is part of binding verification.
pub const APPRAISER_VERSION: &str = concat!("qat-attest/", env!("CARGO_PKG_VERSION"));

/// Lowercase SHA-256 hex digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
