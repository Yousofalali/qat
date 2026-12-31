//! # qat-passport
//!
//! Signed `qat-passport/2` credentials with two real predicate proof modes:
//!
//! * **Selective disclosure** (`qat-passport.disclosure/1`): reveal public
//!   claims or full `numeric_private` openings (value + blinding). The
//!   verifier reconstructs the issuer-signed Merkle root from leaf openings
//!   and sibling paths and never needs the full passport. This mode is
//!   plaintext, **not** zero-knowledge.
//! * **Zero-knowledge range predicates** (`qat-passport.range/1`): two single
//!   Bulletproofs range proofs (lower and upper side) over Ristretto Pedersen
//!   commitments, bound to the issuer root, attribute path, bounds, bit width
//!   and commitment through the Fiat-Shamir transcript. The verifier checks
//!   the issuer's Ed25519 signature, Merkle inclusion of the commitment leaf,
//!   and both Bulletproofs. It never learns the value or blinding.
//!
//! `qat-passport.presentation/1` combines both under one header.
//!
//! The same verifier compiles to `wasm32-unknown-unknown` for the offline
//! browser page `docs/passport-zk.html`.

use std::fmt;

pub mod issue;
pub mod merkle;
pub mod model;
#[cfg(feature = "native")]
pub mod prove;
pub mod range;
pub mod util;
pub mod verify;
pub mod wasm;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassportError(pub String);

impl PassportError {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for PassportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for PassportError {}

pub type Result<T> = std::result::Result<T, PassportError>;

pub use issue::{
    commitment_hex, commitment_point, public_key_from_seed, validate_openings,
    verify_passport_self, IssueOutput,
};
#[cfg(feature = "native")]
pub use issue::{generate_issuer_seed, issue_passport};
pub use merkle::{leaf_hash, verify_inclusion, MerkleLeaf, MerkleTree};
pub use model::{
    AttributeDescriptor, DisclosureObject, DisclosureReveal, IssueSpec, MerkleProof, Metadata,
    Opening, OpeningsFile, Passport, PassportIssuer, Presentation, PresentationRequest,
    ProofHeader, RangeBounds, RangeItem, RangeProofObject, RangeRequest, ReportChecks, Sibling,
    Side, SpecAttribute, VerifyOptions, VerifyReport, DISCLOSURE_SCHEMA, OPENINGS_SCHEMA,
    PASSPORT_SCHEMA, PASSPORT_VERSION, PRESENTATION_SCHEMA, RANGE_SCHEMA, VERIFY_REPORT_SCHEMA,
};
#[cfg(feature = "native")]
pub use prove::{prove_disclosure, prove_presentation, prove_range};
pub use range::{
    make_transcript, transcript_context, verify_range_proofs, verify_range_proofs_with_seed,
    RANGE_CONTEXT_KEY, RANGE_TRANSCRIPT_LABEL,
};
pub use verify::{verify_document, verify_json_str};
pub use wasm::verify_envelope_json;

#[cfg(feature = "native")]
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}
