//! Wire formats for `qat-passport/2` and its disclosure, range-proof and
//! presentation objects. All schemas are versioned strings and all binary
//! values on the wire are lowercase hex unless noted otherwise.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PASSPORT_SCHEMA: &str = "qat-passport/2";
pub const PASSPORT_VERSION: u32 = 2;
pub const OPENINGS_SCHEMA: &str = "qat-passport.openings/1";
pub const DISCLOSURE_SCHEMA: &str = "qat-passport.disclosure/1";
pub const RANGE_SCHEMA: &str = "qat-passport.range/1";
pub const PRESENTATION_SCHEMA: &str = "qat-passport.presentation/1";
pub const VERIFY_REPORT_SCHEMA: &str = "qat-passport.verify-report/1";

pub const METADATA_PATH: &str = "$metadata";
pub const METADATA_KIND: &str = "metadata";

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    Left,
    Right,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Sibling {
    pub side: Side,
    pub hash: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleProof {
    pub siblings: Vec<Sibling>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeBounds {
    pub min: u64,
    pub max: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PassportIssuer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Ed25519 public key, 32 bytes as 64 lowercase hex characters.
    pub public_key: String,
}

/// An attribute as it appears in the issued passport. Secret values and
/// Pedersen blindings of `numeric_private` attributes never appear here.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AttributeDescriptor {
    Public {
        path: String,
        value: Value,
    },
    NumericPrivate {
        path: String,
        bits: u8,
        range: RangeBounds,
        /// Compressed Ristretto Pedersen commitment, 32 bytes hex.
        commitment: String,
    },
}

impl AttributeDescriptor {
    pub fn path(&self) -> &str {
        match self {
            Self::Public { path, .. } | Self::NumericPrivate { path, .. } => path,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Public { .. } => "public",
            Self::NumericPrivate { .. } => "numeric_private",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Passport {
    pub schema: String,
    pub version: u32,
    pub issuer: PassportIssuer,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub issued_at: u64,
    pub expires_at: u64,
    pub attributes: Vec<AttributeDescriptor>,
    pub issuer_root: String,
    pub signature: String,
}

/// Signed header committed by the dedicated `$metadata` Merkle leaf. It
/// contains only the schema/issuer/validity window; the subject, attribute
/// descriptors, and claims live in separate leaves, so a range-only
/// presentation reveals this header and no other claim metadata.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub schema: String,
    pub version: u32,
    pub issuer: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub path: String,
    pub kind: String,
    pub value: u64,
    /// 32-byte Pedersen blinding scalar encoding, hex.
    pub blinding: String,
    pub commitment: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OpeningsFile {
    pub schema: String,
    pub issuer_root: String,
    pub openings: Vec<Opening>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct SpecAttribute {
    pub path: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub value: Value,
    #[serde(default)]
    pub bits: Option<u8>,
    #[serde(default)]
    pub range: Option<RangeBounds>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct IssueSpec {
    #[serde(default)]
    pub subject: Option<String>,
    /// Optional human label for the issuer (not a trusted identity claim).
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub expires_in_days: Option<u64>,
    /// Optional absolute expiry (Unix seconds). Takes precedence over
    /// `expires_in_days` when present.
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub attributes: Vec<SpecAttribute>,
}

/// Shared signed/public header of a standalone proof or combined presentation.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProofHeader {
    pub issuer: String,
    pub issuer_root: String,
    pub signature: String,
    pub expires_at: u64,
    pub metadata: Metadata,
    pub metadata_proof: MerkleProof,
}

/// One opening, either a plaintext public claim or a fully disclosed
/// `numeric_private` opening (value + blinding).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DisclosureReveal {
    pub path: String,
    pub kind: String,
    pub value: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blinding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commitment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_hash: Option<String>,
    pub siblings: Vec<Sibling>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DisclosureObject {
    pub schema: String,
    pub proof_path: String,
    pub nonce: String,
    #[serde(flatten)]
    pub header: ProofHeader,
    pub reveals: Vec<DisclosureReveal>,
}

/// The public statement of one numeric range predicate, without the shared
/// header. Appears inside `Presentation` and is flattened into a standalone
/// `RangeProofObject`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RangeItem {
    pub path: String,
    /// Compressed Ristretto Pedersen commitment, 32 bytes hex.
    pub commitment: String,
    pub min: u64,
    pub max: u64,
    /// Bulletproof range width `n` (one of 8, 16, 32, 64).
    pub bits: u8,
    /// Single Bulletproof for `v - min` in `[0, 2^bits)`, hex.
    pub proof_lower: String,
    /// Single Bulletproof for `max - v` in `[0, 2^bits)`, hex.
    pub proof_upper: String,
    pub siblings: Vec<Sibling>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RangeProofObject {
    pub schema: String,
    #[serde(flatten)]
    pub header: ProofHeader,
    #[serde(flatten)]
    pub item: RangeItem,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Presentation {
    pub schema: String,
    pub nonce: String,
    #[serde(flatten)]
    pub header: ProofHeader,
    #[serde(default)]
    pub disclosures: Vec<DisclosureReveal>,
    #[serde(default)]
    pub range_proofs: Vec<RangeItem>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RangeRequest {
    pub path: String,
    pub min: u64,
    pub max: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct PresentationRequest {
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub disclose: Vec<String>,
    #[serde(default)]
    pub ranges: Vec<RangeRequest>,
}

#[derive(Clone, Debug)]
pub struct VerifyOptions {
    pub now_unix: u64,
    pub expected_issuer_public_key: Option<String>,
    pub expected_root: Option<String>,
    pub expected_nonce: Option<String>,
    /// Optional fresh 32-byte verifier randomness for the portable WASM
    /// verifier's Bulletproof batching scalar. Native verification ignores
    /// this field because `RangeProof::verify_single` uses OS/thread RNG.
    pub rng_seed: Option<[u8; 32]>,
}

impl VerifyOptions {
    pub fn at(now_unix: u64) -> Self {
        Self {
            now_unix,
            expected_issuer_public_key: None,
            expected_root: None,
            expected_nonce: None,
            rng_seed: None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RangeCheckReport {
    pub path: String,
    pub valid: bool,
    pub merkle_inclusion_valid: bool,
    pub proof_lower_valid: bool,
    pub proof_upper_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportChecks {
    pub schema_supported: bool,
    pub metadata_binding_valid: bool,
    pub metadata_inclusion_valid: bool,
    pub issuer_signature_valid: bool,
    pub leaf_inclusions_valid: bool,
    pub range_proofs_valid: bool,
    pub not_expired: bool,
    pub issued_at_not_in_future: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_issuer_matches: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_root_matches: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_nonce_matches: Option<bool>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    pub schema: String,
    /// `zk_range`, `disclosure`, `presentation`, or `unknown`.
    pub mode: String,
    pub issuer_signature_valid: bool,
    pub merkle_inclusion_valid: bool,
    pub zk_range_proof_valid: bool,
    /// True only when a pure range presentation (no plaintext disclosures)
    /// passed every check.
    pub zero_knowledge: bool,
    /// True whenever at least one plaintext disclosure is present in the
    /// presentation, even if the presentation is otherwise invalid.
    pub disclosures_are_plaintext: bool,
    pub expired: bool,
    pub verdict: String,
    pub disclosure_count: usize,
    pub range_count: usize,
    pub range_proofs: Vec<RangeCheckReport>,
    pub checks: ReportChecks,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub checked_at: u64,
}

impl VerifyReport {
    pub fn is_valid(&self) -> bool {
        self.verdict == "valid"
    }
}
