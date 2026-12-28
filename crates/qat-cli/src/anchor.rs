//! Experimental offline anchoring primitives.
//!
//! Two deliberately separate layers live here:
//!
//! 1. **Deterministic RFC 6962 / RFC 9162 Merkle checkpoints** over ordered
//!    receipt/checkpoint digests. Leaves are `SHA-256(0x00 || digest)`, nodes
//!    are `SHA-256(0x01 || left || right)`, and inclusion and consistency
//!    proofs are checked locally with no network or keys.
//! 2. **A narrow RFC 3161 timestamp-token profile.** DER `TimeStampReq`,
//!    `TimeStampResp`, CMS `SignedData`, and `TSTInfo` are parsed with a
//!    strict, size-limited DER reader. `verify_timestamp_artifact` checks the
//!    CMS signature, signed attributes, TSTInfo message imprint, signer
//!    certificate validity at `genTime`, the critical `id-kp-timeStamping`
//!    EKU, and a minimal certificate chain to a caller-pinned TSA certificate.
//!
//! This is an experimental profile, not a general CMS or RFC 5280 stack. It
//! does not do revocation, OCSP, CRL, name constraints, policy mapping, trust
//! list discovery, or network requests. `inspect` is structural only and
//! never claims cryptographic verification.
//!
//! This module never handles private keys or network secrets. Tests generate
//! ephemeral signing keys and fixtures in memory.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Result};
use base64::Engine as _;
use chrono::{NaiveDate, TimeZone, Utc};
use clap::{Args, Subcommand};
use ring::signature;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::FromDer;

pub const CHECKPOINT_FORMAT: &str = "qat-anchor-checkpoint/1";
pub const INCLUSION_FORMAT: &str = "qat-anchor-inclusion/1";
pub const CONSISTENCY_FORMAT: &str = "qat-anchor-consistency/1";
pub const MERKLE_SCHEME: &str = "rfc6962-sha256";
pub const RFC3161_PROFILE: &str = "qat-anchor-rfc3161-profile/1";

const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
const OID_SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
const OID_SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";
const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ECDSA_WITH_SHA512: &str = "1.2.840.10045.4.3.4";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_CURVE_P256: &str = "1.2.840.10045.3.1.7";
const OID_CURVE_P384: &str = "1.3.132.0.34";

const MAX_DER_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROOF_HASHES: usize = 64;
const MAX_CHAIN_LINKS: usize = 8;

/// Error from anchor parsing, proof construction, or verification. Every
/// malformed or failing input returns one of these; verification never
/// degrades to a warning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorError(pub String);

impl fmt::Display for AnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AnchorError {}

type AnchorResult<T> = std::result::Result<T, AnchorError>;

fn fail<T>(message: impl Into<String>) -> AnchorResult<T> {
    Err(AnchorError(message.into()))
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn sha384(data: &[u8]) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn sha512(data: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn decode_hex_fixed<const N: usize>(value: &str, what: &str) -> AnchorResult<[u8; N]> {
    let bytes =
        hex::decode(value).map_err(|_| AnchorError(format!("{what} is not valid hexadecimal")))?;
    if bytes.len() != N {
        return fail(format!(
            "{what} must be exactly {N} bytes, got {}",
            bytes.len()
        ));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn decode_digest_hex(value: &str, what: &str) -> AnchorResult<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return fail(format!("{what} must be a 64-character hexadecimal digest"));
    }
    decode_hex_fixed::<32>(value, what)
}

// ---------------------------------------------------------------------------
// CLI surface
// ---------------------------------------------------------------------------

/// Arguments for `qat anchor`.
#[derive(Debug, Args, Clone)]
pub struct AnchorArgs {
    #[command(subcommand)]
    pub command: AnchorCommands,
}

/// Experimental offline anchoring commands.
#[derive(Debug, Subcommand, Clone)]
pub enum AnchorCommands {
    /// Build a deterministic RFC 6962 checkpoint from ordered digests or a verified Sijill proof.
    Checkpoint(AnchorCheckpointArgs),
    /// Build an RFC 6962 SHA-256 inclusion proof for one digest.
    Include(AnchorIncludeArgs),
    /// Verify an inclusion proof offline, optionally pinned to a checkpoint or root.
    VerifyInclusion(AnchorVerifyInclusionArgs),
    /// Build an RFC 6962 consistency proof from a prefix size to the full digest list.
    Consistency(AnchorConsistencyArgs),
    /// Verify a consistency proof offline, optionally pinned to old/new checkpoints.
    VerifyConsistency(AnchorVerifyConsistencyArgs),
    /// Build an offline RFC 3161 TimeStampReq (DER) for the raw bytes of a checkpoint file.
    Request(AnchorRequestArgs),
    /// Structurally parse a TimeStampResp or TimeStampToken; never verifies signatures.
    Inspect(AnchorInspectArgs),
    /// Verify an RFC 3161 TimeStampResp or TimeStampToken offline against pinned TSA roots.
    VerifyTimestamp(AnchorVerifyTimestampArgs),
}

#[derive(Debug, Args, Clone)]
pub struct AnchorCheckpointArgs {
    /// Ordered digest list JSON/text, or a signed `.qat-proof` Sijill bundle.
    #[arg(long)]
    pub input: PathBuf,
    /// Write the checkpoint JSON here instead of stdout.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args, Clone)]
pub struct AnchorIncludeArgs {
    /// Ordered digest list JSON/text, or a signed `.qat-proof` Sijill bundle.
    #[arg(long)]
    pub input: PathBuf,
    /// Zero-based leaf index.
    #[arg(long)]
    pub index: u64,
    /// Optional checkpoint to pin; it must match the input digests.
    #[arg(long)]
    pub checkpoint: Option<PathBuf>,
    /// Write the inclusion proof JSON here instead of stdout.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args, Clone)]
pub struct AnchorVerifyInclusionArgs {
    /// Inclusion proof JSON emitted by `qat anchor include`.
    #[arg(long)]
    pub proof: PathBuf,
    /// Optional checkpoint pin; root, tree size, and checkpoint digest must match.
    #[arg(long)]
    pub checkpoint: Option<PathBuf>,
    /// Optional explicit root pin (64 hex characters).
    #[arg(long)]
    pub root: Option<String>,
    /// Optional explicit tree-size pin.
    #[arg(long)]
    pub tree_size: Option<u64>,
}

#[derive(Debug, Args, Clone)]
pub struct AnchorConsistencyArgs {
    /// Ordered digest list JSON/text, or a signed `.qat-proof` Sijill bundle.
    #[arg(long)]
    pub input: PathBuf,
    /// Older tree size (zero is allowed: the empty tree is a prefix of every tree).
    #[arg(long)]
    pub old_size: u64,
    /// Optional older checkpoint to pin against the first `old_size` digests.
    #[arg(long)]
    pub old_checkpoint: Option<PathBuf>,
    /// Optional newer checkpoint to pin against all input digests.
    #[arg(long)]
    pub checkpoint: Option<PathBuf>,
    /// Write the consistency proof JSON here instead of stdout.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args, Clone)]
pub struct AnchorVerifyConsistencyArgs {
    /// Consistency proof JSON emitted by `qat anchor consistency`.
    #[arg(long)]
    pub proof: PathBuf,
    /// Optional older checkpoint pin.
    #[arg(long)]
    pub old_checkpoint: Option<PathBuf>,
    /// Optional newer checkpoint pin.
    #[arg(long)]
    pub new_checkpoint: Option<PathBuf>,
}

#[derive(Debug, Args, Clone)]
pub struct AnchorRequestArgs {
    /// File whose raw bytes are hashed with SHA-256 for the RFC 3161 message imprint.
    #[arg(long)]
    pub input: PathBuf,
    /// Write the DER TimeStampReq here.
    #[arg(long)]
    pub out: PathBuf,
    /// Optional nonce (unsigned decimal integer).
    #[arg(long)]
    pub nonce: Option<u64>,
    /// Optional requested TSA policy OID.
    #[arg(long)]
    pub policy: Option<String>,
    /// Ask the TSA to include its certificate in the response.
    #[arg(long)]
    pub cert_req: bool,
}

#[derive(Debug, Args, Clone)]
pub struct AnchorInspectArgs {
    /// DER TimeStampResp or TimeStampToken (ContentInfo).
    #[arg(long)]
    pub token: PathBuf,
}

#[derive(Debug, Args, Clone)]
pub struct AnchorVerifyTimestampArgs {
    /// DER TimeStampResp or TimeStampToken (ContentInfo).
    #[arg(long)]
    pub token: PathBuf,
    /// Pinned TSA trust certificate (PEM or DER). Repeat for multiple pins.
    #[arg(long = "tsa-root", required = true)]
    pub tsa_roots: Vec<PathBuf>,
    /// Checkpoint file whose raw bytes must match the token's message imprint.
    #[arg(long)]
    pub checkpoint: Option<PathBuf>,
    /// Expected message imprint bytes as hex; length must match the token hash algorithm.
    #[arg(long)]
    pub imprint_hex: Option<String>,
    /// Require the token nonce to equal this unsigned decimal integer.
    #[arg(long)]
    pub nonce: Option<u64>,
    /// Require the token policy OID to equal this value.
    #[arg(long)]
    pub policy: Option<String>,
    /// Override verification time (Unix seconds) for reproducible checks.
    #[arg(long)]
    pub now: Option<i64>,
}

fn emit_json<T: Serialize>(out: Option<&Path>, value: &T, summary: Value) -> Result<()> {
    let pretty = serde_json::to_string_pretty(value)?;
    match out {
        Some(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)
                        .map_err(|error| anyhow!("cannot create {}: {error}", parent.display()))?;
                }
            }
            let mut bytes = pretty.into_bytes();
            bytes.push(b'\n');
            fs::write(path, bytes)
                .map_err(|error| anyhow!("cannot write {}: {error}", path.display()))?;
            let mut report = summary;
            if let Some(object) = report.as_object_mut() {
                object.insert("out".to_string(), json!(path.display().to_string()));
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        None => {
            println!("{pretty}");
            Ok(())
        }
    }
}

fn read_checkpoint(path: &Path) -> AnchorResult<AnchorCheckpoint> {
    let raw = fs::read_to_string(path)
        .map_err(|error| AnchorError(format!("cannot read {}: {error}", path.display())))?;
    let checkpoint: AnchorCheckpoint = serde_json::from_str(&raw)
        .map_err(|error| AnchorError(format!("invalid checkpoint JSON: {error}")))?;
    validate_checkpoint_shape(&checkpoint)?;
    Ok(checkpoint)
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path, what: &str) -> AnchorResult<T> {
    let raw = fs::read_to_string(path)
        .map_err(|error| AnchorError(format!("cannot read {}: {error}", path.display())))?;
    serde_json::from_str(&raw).map_err(|error| AnchorError(format!("invalid {what} JSON: {error}")))
}

/// Run one `qat anchor` subcommand.
pub fn run_anchor(args: &AnchorArgs) -> Result<()> {
    match &args.command {
        AnchorCommands::Checkpoint(args) => {
            let source = load_digest_source(&args.input)?;
            let checkpoint = build_checkpoint(
                &source.digests,
                &source.source,
                source.source_head.as_deref(),
            );
            emit_json(
                args.out.as_deref(),
                &checkpoint,
                json!({
                    "command": "anchor checkpoint",
                    "format": checkpoint.format,
                    "scheme": checkpoint.scheme,
                    "tree_size": checkpoint.tree_size,
                    "root": checkpoint.root,
                    "digests_sha256": checkpoint.digests_sha256,
                    "source": checkpoint.source,
                }),
            )
        }
        AnchorCommands::Include(args) => {
            let source = load_digest_source(&args.input)?;
            let checkpoint = if let Some(path) = args.checkpoint.as_deref() {
                let pinned = read_checkpoint(path)?;
                check_checkpoint_against_digests(&pinned, &source.digests)?;
                pinned
            } else {
                build_checkpoint(
                    &source.digests,
                    &source.source,
                    source.source_head.as_deref(),
                )
            };
            let proof = make_inclusion_document(&source.digests, args.index, &checkpoint)?;
            emit_json(
                args.out.as_deref(),
                &proof,
                json!({
                    "command": "anchor include",
                    "format": proof.format,
                    "tree_size": proof.tree_size,
                    "leaf_index": proof.leaf_index,
                    "root": proof.root,
                    "leaf_digest": proof.leaf_digest,
                    "audit_path_len": proof.audit_path.len(),
                }),
            )
        }
        AnchorCommands::VerifyInclusion(args) => {
            let proof: InclusionProofDocument = read_json(&args.proof, "inclusion proof")?;
            let checkpoint = match args.checkpoint.as_deref() {
                Some(path) => Some(read_checkpoint(path)?),
                None => None,
            };
            let expected_root = match args.root.as_deref() {
                Some(root) => Some(decode_digest_hex(root, "expected root")?),
                None => None,
            };
            match verify_inclusion_document(
                &proof,
                checkpoint.as_ref(),
                expected_root.as_ref(),
                args.tree_size,
            ) {
                Ok(()) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "command": "anchor verify-inclusion",
                            "valid": true,
                            "scheme": proof.scheme,
                            "tree_size": proof.tree_size,
                            "leaf_index": proof.leaf_index,
                            "root": proof.root,
                            "leaf_digest": proof.leaf_digest,
                            "checkpoint_sha256": proof.checkpoint_sha256,
                            "checks": [
                                "proof format and scheme",
                                "leaf hash recomputed from leaf digest",
                                "audit path reconstructs root for tree size and leaf index",
                                "optional checkpoint/root/tree-size pins match"
                            ],
                        }))?
                    );
                    Ok(())
                }
                Err(error) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "command": "anchor verify-inclusion",
                            "valid": false,
                            "error": error.to_string(),
                        }))?
                    );
                    Err(anyhow!("inclusion proof rejected: {error}"))
                }
            }
        }
        AnchorCommands::Consistency(args) => {
            let source = load_digest_source(&args.input)?;
            if args.old_size > source.digests.len() as u64 {
                return Err(anyhow!(
                    "old size {} is larger than the {} available digests",
                    args.old_size,
                    source.digests.len()
                ));
            }
            let new_checkpoint = if let Some(path) = args.checkpoint.as_deref() {
                let pinned = read_checkpoint(path)?;
                check_checkpoint_against_digests(&pinned, &source.digests)?;
                pinned
            } else {
                build_checkpoint(
                    &source.digests,
                    &source.source,
                    source.source_head.as_deref(),
                )
            };
            let old_prefix = &source.digests[..args.old_size as usize];
            let old_checkpoint = if let Some(path) = args.old_checkpoint.as_deref() {
                let pinned = read_checkpoint(path)?;
                check_checkpoint_against_digests(&pinned, old_prefix)?;
                pinned
            } else {
                build_checkpoint(old_prefix, "derived-prefix/1", None)
            };
            let proof = make_consistency_document(
                &source.digests,
                args.old_size,
                &old_checkpoint,
                &new_checkpoint,
            )?;
            emit_json(
                args.out.as_deref(),
                &proof,
                json!({
                    "command": "anchor consistency",
                    "format": proof.format,
                    "old_tree_size": proof.old_tree_size,
                    "new_tree_size": proof.new_tree_size,
                    "old_root": proof.old_root,
                    "new_root": proof.new_root,
                    "proof_len": proof.proof.len(),
                }),
            )
        }
        AnchorCommands::VerifyConsistency(args) => {
            let proof: ConsistencyProofDocument = read_json(&args.proof, "consistency proof")?;
            let old_checkpoint = match args.old_checkpoint.as_deref() {
                Some(path) => Some(read_checkpoint(path)?),
                None => None,
            };
            let new_checkpoint = match args.new_checkpoint.as_deref() {
                Some(path) => Some(read_checkpoint(path)?),
                None => None,
            };
            match verify_consistency_document(
                &proof,
                old_checkpoint.as_ref(),
                new_checkpoint.as_ref(),
            ) {
                Ok(()) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "command": "anchor verify-consistency",
                            "valid": true,
                            "scheme": proof.scheme,
                            "old_tree_size": proof.old_tree_size,
                            "new_tree_size": proof.new_tree_size,
                            "old_root": proof.old_root,
                            "new_root": proof.new_root,
                            "old_checkpoint_sha256": proof.old_checkpoint_sha256,
                            "new_checkpoint_sha256": proof.new_checkpoint_sha256,
                            "checks": [
                                "proof format and scheme",
                                "size range and equal-size rule",
                                "RFC 6962 consistency path connects old root to new root",
                                "optional old/new checkpoint pins match"
                            ],
                        }))?
                    );
                    Ok(())
                }
                Err(error) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "command": "anchor verify-consistency",
                            "valid": false,
                            "error": error.to_string(),
                        }))?
                    );
                    Err(anyhow!("consistency proof rejected: {error}"))
                }
            }
        }
        AnchorCommands::Request(args) => {
            let raw = fs::read(&args.input)
                .map_err(|error| anyhow!("cannot read {}: {error}", args.input.display()))?;
            let imprint = sha256(&raw);
            let request = build_timestamp_request_sha256(
                &imprint,
                args.nonce,
                args.policy.as_deref(),
                args.cert_req,
            )
            .map_err(|error| anyhow!(error))?;
            if let Some(parent) = args.out.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)
                        .map_err(|error| anyhow!("cannot create {}: {error}", parent.display()))?;
                }
            }
            fs::write(&args.out, &request)
                .map_err(|error| anyhow!("cannot write {}: {error}", args.out.display()))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "command": "anchor request",
                    "out": args.out.display().to_string(),
                    "profile": RFC3161_PROFILE,
                    "hash_algorithm": "sha256",
                    "message_imprint": hex::encode(imprint),
                    "nonce": args.nonce.map(|value| value.to_string()),
                    "policy_oid": args.policy,
                    "cert_req": args.cert_req,
                    "request_sha256": hex::encode(sha256(&request)),
                    "request_bytes": request.len(),
                    "network": "none",
                }))?
            );
            Ok(())
        }
        AnchorCommands::Inspect(args) => {
            let der = fs::read(&args.token)
                .map_err(|error| anyhow!("cannot read {}: {error}", args.token.display()))?;
            let artifact = parse_timestamp_artifact(&der).map_err(|error| anyhow!(error))?;
            let mut report = json!({
                "command": "anchor inspect",
                "verified": false,
                "verification": "not-performed: structural DER parse only",
                "profile": RFC3161_PROFILE,
                "input_bytes": der.len(),
                "input_sha256": hex::encode(sha256(&der)),
            });
            match artifact {
                TimestampArtifact::Response(response) => {
                    report["artifact"] = json!("TimeStampResp");
                    report["response"] = serde_json::to_value(&response)?;
                }
                TimestampArtifact::Token(token) => {
                    report["artifact"] = json!("TimeStampToken");
                    report["token"] = serde_json::to_value(&token)?;
                }
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        AnchorCommands::VerifyTimestamp(args) => {
            if args.checkpoint.is_none() && args.imprint_hex.is_none() {
                return Err(anyhow!(
                    "verify-timestamp requires --checkpoint or --imprint-hex to bind the timestamp to expected bytes"
                ));
            }
            let der = fs::read(&args.token)
                .map_err(|error| anyhow!("cannot read {}: {error}", args.token.display()))?;
            let mut anchors = Vec::new();
            for path in &args.tsa_roots {
                anchors.extend(load_cert_file(path).map_err(|error| anyhow!(error))?);
            }
            let checkpoint_bytes = match args.checkpoint.as_deref() {
                Some(path) => Some(
                    fs::read(path)
                        .map_err(|error| anyhow!("cannot read {}: {error}", path.display()))?,
                ),
                None => None,
            };
            let checkpoint_imprint = checkpoint_bytes.as_deref().map(sha256);
            let explicit_imprint = match args.imprint_hex.as_deref() {
                Some(value) => Some(
                    hex::decode(value).map_err(|_| anyhow!("--imprint-hex is not hexadecimal"))?,
                ),
                None => None,
            };
            let expected_imprint = match (checkpoint_imprint.as_ref(), explicit_imprint.as_ref()) {
                (Some(a), Some(b)) if a.as_slice() != b.as_slice() => {
                    return Err(anyhow!(
                        "--checkpoint SHA-256 and --imprint-hex disagree; refusing ambiguous pin"
                    ));
                }
                (Some(a), _) => Some(a.as_slice()),
                (None, Some(b)) => Some(b.as_slice()),
                (None, None) => None,
            };
            let nonce = args.nonce.map(integer_from_u64);
            let now_unix = args.now.unwrap_or_else(|| Utc::now().timestamp());
            let options = TimestampVerifyOptions {
                expected_imprint,
                expected_nonce: nonce.as_deref(),
                expected_policy_oid: args.policy.as_deref(),
                now_unix: Some(now_unix),
                max_future_skew_secs: 300,
            };
            match verify_timestamp_artifact(&der, &anchors, &options) {
                Ok(verified) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "command": "anchor verify-timestamp",
                            "verified": true,
                            "profile": RFC3161_PROFILE,
                            "timestamp": verified,
                            "limits": "experimental profile: pinned TSA certificate chain, signature, message imprint, nonce/policy, EKU and genTime checked; no revocation, OCSP/CRL, name constraints, policy mapping, or independent clock",
                        }))?
                    );
                    Ok(())
                }
                Err(error) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "command": "anchor verify-timestamp",
                            "verified": false,
                            "profile": RFC3161_PROFILE,
                            "error": error.to_string(),
                        }))?
                    );
                    Err(anyhow!("RFC 3161 timestamp rejected: {error}"))
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// RFC 6962 / RFC 9162 Merkle tree, inclusion proofs, consistency proofs
// ---------------------------------------------------------------------------

fn empty_root() -> [u8; 32] {
    sha256(&[])
}

fn leaf_hash(digest: &[u8; 32]) -> [u8; 32] {
    let mut input = [0u8; 33];
    input[0] = 0x00;
    input[1..].copy_from_slice(digest);
    sha256(&input)
}

fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut input = [0u8; 65];
    input[0] = 0x01;
    input[1..33].copy_from_slice(left);
    input[33..].copy_from_slice(right);
    sha256(&input)
}

fn largest_power_of_two_below(n: usize) -> usize {
    debug_assert!(n > 1);
    let mut power = 1usize;
    while power <= (n - 1) / 2 {
        power *= 2;
    }
    power
}

fn subtree_root(digests: &[[u8; 32]]) -> [u8; 32] {
    match digests.len() {
        0 => empty_root(),
        1 => leaf_hash(&digests[0]),
        n => {
            let split = largest_power_of_two_below(n);
            node_hash(
                &subtree_root(&digests[..split]),
                &subtree_root(&digests[split..]),
            )
        }
    }
}

/// Deterministic Merkle Tree Hash over ordered 32-byte digests.
///
/// `digests` are receipt or checkpoint digest *preimages*; each is
/// domain-separated into a leaf as `SHA-256(0x00 || digest)`.
pub fn merkle_root(digests: &[[u8; 32]]) -> [u8; 32] {
    subtree_root(digests)
}

fn audit_path(digests: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    if digests.len() <= 1 {
        return Vec::new();
    }
    let split = largest_power_of_two_below(digests.len());
    if index < split {
        let mut path = audit_path(&digests[..split], index);
        path.push(subtree_root(&digests[split..]));
        path
    } else {
        let mut path = audit_path(&digests[split..], index - split);
        path.push(subtree_root(&digests[..split]));
        path
    }
}

/// Build an RFC 6962 inclusion audit path for `index`.
pub fn inclusion_audit_path(digests: &[[u8; 32]], index: u64) -> AnchorResult<Vec<[u8; 32]>> {
    let len = digests.len() as u64;
    if len == 0 {
        return fail("cannot build an inclusion proof for an empty tree");
    }
    if index >= len {
        return fail(format!("leaf index {index} is outside tree size {len}"));
    }
    Ok(audit_path(digests, index as usize))
}

/// Verify an RFC 6962 / RFC 9162 inclusion proof against an expected root.
///
/// This checks every structural edge: empty trees, out-of-range indices,
/// malformed path lengths, wrong leaves, wrong tree sizes, and wrong roots
/// all fail closed.
pub fn verify_inclusion_proof(
    tree_size: u64,
    leaf_index: u64,
    leaf_digest: &[u8; 32],
    proof: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> AnchorResult<()> {
    if tree_size == 0 {
        return fail("inclusion proof rejected: tree size is zero");
    }
    if leaf_index >= tree_size {
        return fail(format!(
            "inclusion proof rejected: leaf index {leaf_index} is outside tree size {tree_size}"
        ));
    }
    if proof.len() > MAX_PROOF_HASHES {
        return fail("inclusion proof rejected: audit path is longer than 64 hashes");
    }
    let mut fn_index = leaf_index;
    let mut sn = tree_size - 1;
    let mut hash = leaf_hash(leaf_digest);
    for sibling in proof {
        if sn == 0 {
            return fail("inclusion proof rejected: audit path is longer than the tree");
        }
        if fn_index % 2 == 1 || fn_index == sn {
            hash = node_hash(sibling, &hash);
            if fn_index % 2 == 0 {
                while fn_index % 2 == 0 && fn_index != 0 {
                    fn_index /= 2;
                    sn /= 2;
                }
            }
        } else {
            hash = node_hash(&hash, sibling);
        }
        fn_index /= 2;
        sn /= 2;
    }
    if sn != 0 {
        return fail("inclusion proof rejected: audit path is shorter than the tree");
    }
    if &hash != expected_root {
        return fail(
            "inclusion proof rejected: reconstructed root does not match expected root (wrong root, tree size, index, leaf, or proof)",
        );
    }
    Ok(())
}

fn consistency_subproof(digests: &[[u8; 32]], old_size: usize, complete: bool) -> Vec<[u8; 32]> {
    if old_size == digests.len() {
        return if complete {
            Vec::new()
        } else {
            vec![subtree_root(digests)]
        };
    }
    let split = largest_power_of_two_below(digests.len());
    if old_size <= split {
        let mut proof = consistency_subproof(&digests[..split], old_size, complete);
        proof.push(subtree_root(&digests[split..]));
        proof
    } else {
        let mut proof = consistency_subproof(&digests[split..], old_size - split, false);
        proof.push(subtree_root(&digests[..split]));
        proof
    }
}

/// Build an RFC 6962 consistency proof from the prefix of length `old_size`
/// to the whole digest list. `old_size == 0` and `old_size == len` produce
/// empty proofs.
pub fn consistency_proof(digests: &[[u8; 32]], old_size: u64) -> AnchorResult<Vec<[u8; 32]>> {
    let len = digests.len() as u64;
    if old_size > len {
        return fail(format!(
            "consistency proof requested for old size {old_size}, larger than new size {len}"
        ));
    }
    if old_size == 0 || old_size == len {
        return Ok(Vec::new());
    }
    Ok(consistency_subproof(digests, old_size as usize, true))
}

/// Verify an RFC 6962 / RFC 9162 consistency proof.
///
/// `first == 0` accepts only an empty proof and requires `first_root` to be
/// the RFC 6962 empty-tree hash `SHA-256("")`. Equal sizes require an empty
/// proof and identical roots. Larger old sizes, truncated/extended paths,
/// mutated hashes, wrong roots, and inconsistent prefixes are rejected.
pub fn verify_consistency_proof(
    first: u64,
    second: u64,
    first_root: &[u8; 32],
    second_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> AnchorResult<()> {
    if first > second {
        return fail(format!(
            "consistency proof rejected: old size {first} is larger than new size {second}"
        ));
    }
    if proof.len() > MAX_PROOF_HASHES {
        return fail("consistency proof rejected: proof is longer than 64 hashes");
    }
    if first == 0 {
        if *first_root != empty_root() {
            return fail(
                "consistency proof rejected: size-zero old root is not the RFC 6962 empty-tree hash",
            );
        }
        if !proof.is_empty() {
            return fail("consistency proof rejected: proof must be empty when old size is zero");
        }
        if second == 0 && *second_root != empty_root() {
            return fail(
                "consistency proof rejected: size-zero new root is not the RFC 6962 empty-tree hash",
            );
        }
        return Ok(());
    }
    if first == second {
        if !proof.is_empty() {
            return fail("consistency proof rejected: equal sizes require an empty proof");
        }
        if first_root != second_root {
            return fail(
                "consistency proof rejected: equal-size roots differ for the same tree size",
            );
        }
        return Ok(());
    }

    let mut path = proof.to_vec();
    if first.is_power_of_two() {
        path.insert(0, *first_root);
    }
    if path.is_empty() {
        return fail("consistency proof rejected: proof is empty");
    }
    let mut fn_index = first - 1;
    let mut sn = second - 1;
    while fn_index % 2 == 1 {
        fn_index /= 2;
        sn /= 2;
    }
    let mut fr = path[0];
    let mut sr = path[0];
    for step in path.iter().skip(1) {
        if sn == 0 {
            return fail("consistency proof rejected: proof is too long");
        }
        if fn_index % 2 == 1 || fn_index == sn {
            fr = node_hash(step, &fr);
            sr = node_hash(step, &sr);
            while fn_index % 2 == 0 && fn_index != 0 {
                fn_index /= 2;
                sn /= 2;
            }
        } else {
            sr = node_hash(&sr, step);
        }
        fn_index /= 2;
        sn /= 2;
    }
    if sn != 0 {
        return fail("consistency proof rejected: proof is too short");
    }
    if &fr != first_root || &sr != second_root {
        return fail(
            "consistency proof rejected: proof does not connect the old root and new root (inconsistent history or wrong root)",
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Deterministic checkpoints and proof documents
// ---------------------------------------------------------------------------

/// Compact deterministic checkpoint. The ordering of `digests_sha256` inputs
/// is fixed by the source list; the checkpoint itself does not carry the
/// leaves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorCheckpoint {
    pub format: String,
    pub scheme: String,
    pub tree_size: u64,
    pub root: String,
    pub digests_sha256: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_head: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InclusionProofDocument {
    pub format: String,
    pub scheme: String,
    pub tree_size: u64,
    pub leaf_index: u64,
    pub leaf_digest: String,
    pub leaf_hash: String,
    pub root: String,
    pub checkpoint_sha256: String,
    pub audit_path: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsistencyProofDocument {
    pub format: String,
    pub scheme: String,
    pub old_tree_size: u64,
    pub new_tree_size: u64,
    pub old_root: String,
    pub new_root: String,
    pub old_checkpoint_sha256: String,
    pub new_checkpoint_sha256: String,
    pub proof: Vec<String>,
}

/// Domain-separated commitment to the ordered digest list.
pub fn digests_commitment(digests: &[[u8; 32]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"qat-anchor/digests/v1\0");
    hasher.update((digests.len() as u64).to_be_bytes());
    for digest in digests {
        hasher.update(digest);
    }
    hasher.finalize().into()
}

/// Build a deterministic checkpoint from ordered digests.
pub fn build_checkpoint(
    digests: &[[u8; 32]],
    source: &str,
    source_head: Option<&str>,
) -> AnchorCheckpoint {
    AnchorCheckpoint {
        format: CHECKPOINT_FORMAT.to_string(),
        scheme: MERKLE_SCHEME.to_string(),
        tree_size: digests.len() as u64,
        root: hex::encode(merkle_root(digests)),
        digests_sha256: hex::encode(digests_commitment(digests)),
        source: source.to_string(),
        source_head: source_head.map(str::to_string),
    }
}

/// Validate checkpoint field shapes without needing the original digests.
pub fn validate_checkpoint_shape(checkpoint: &AnchorCheckpoint) -> AnchorResult<()> {
    if checkpoint.format != CHECKPOINT_FORMAT {
        return fail(format!(
            "unexpected checkpoint format {:?} (expected {CHECKPOINT_FORMAT:?})",
            checkpoint.format
        ));
    }
    if checkpoint.scheme != MERKLE_SCHEME {
        return fail(format!(
            "unsupported checkpoint scheme {:?} (expected {MERKLE_SCHEME:?})",
            checkpoint.scheme
        ));
    }
    decode_digest_hex(&checkpoint.root, "checkpoint root")?;
    decode_digest_hex(&checkpoint.digests_sha256, "checkpoint digests_sha256")?;
    if checkpoint.tree_size == 0 && checkpoint.root != hex::encode(empty_root()) {
        return fail("size-zero checkpoint root is not the RFC 6962 empty-tree hash");
    }
    if checkpoint.source.is_empty() {
        return fail("checkpoint source must not be empty");
    }
    if let Some(head) = &checkpoint.source_head {
        decode_digest_hex(head, "checkpoint source_head")?;
    }
    Ok(())
}

/// SHA-256 of the deterministic compact JSON encoding of a checkpoint.
/// Proofs carry this value so a checkpoint file pin can be checked after
/// deserialization, independent of whitespace or trailing newlines.
pub fn checkpoint_sha256(checkpoint: &AnchorCheckpoint) -> AnchorResult<[u8; 32]> {
    validate_checkpoint_shape(checkpoint)?;
    let encoded = serde_json::to_vec(checkpoint)
        .map_err(|error| AnchorError(format!("cannot encode checkpoint: {error}")))?;
    Ok(sha256(&encoded))
}

fn check_checkpoint_against_digests(
    checkpoint: &AnchorCheckpoint,
    digests: &[[u8; 32]],
) -> AnchorResult<()> {
    validate_checkpoint_shape(checkpoint)?;
    if checkpoint.tree_size != digests.len() as u64 {
        return fail(format!(
            "checkpoint tree_size {} does not match {} supplied digests",
            checkpoint.tree_size,
            digests.len()
        ));
    }
    let expected_root = hex::encode(merkle_root(digests));
    if checkpoint.root != expected_root {
        return fail(format!(
            "checkpoint root {} does not match digests root {expected_root}",
            checkpoint.root
        ));
    }
    let expected_commitment = hex::encode(digests_commitment(digests));
    if checkpoint.digests_sha256 != expected_commitment {
        return fail(format!(
            "checkpoint digests_sha256 {} does not match ordered digests commitment {expected_commitment}",
            checkpoint.digests_sha256
        ));
    }
    Ok(())
}

/// Build a proof document for one leaf against a checkpoint.
pub fn make_inclusion_document(
    digests: &[[u8; 32]],
    leaf_index: u64,
    checkpoint: &AnchorCheckpoint,
) -> AnchorResult<InclusionProofDocument> {
    check_checkpoint_against_digests(checkpoint, digests)?;
    let path = inclusion_audit_path(digests, leaf_index)?;
    let leaf = digests[leaf_index as usize];
    Ok(InclusionProofDocument {
        format: INCLUSION_FORMAT.to_string(),
        scheme: MERKLE_SCHEME.to_string(),
        tree_size: checkpoint.tree_size,
        leaf_index,
        leaf_digest: hex::encode(leaf),
        leaf_hash: hex::encode(leaf_hash(&leaf)),
        root: checkpoint.root.clone(),
        checkpoint_sha256: hex::encode(checkpoint_sha256(checkpoint)?),
        audit_path: path.iter().map(hex::encode).collect(),
    })
}

/// Verify an inclusion proof document, with optional checkpoint, root, and
/// tree-size pinning. Any failed pin rejects the proof.
pub fn verify_inclusion_document(
    document: &InclusionProofDocument,
    checkpoint: Option<&AnchorCheckpoint>,
    expected_root: Option<&[u8; 32]>,
    expected_tree_size: Option<u64>,
) -> AnchorResult<()> {
    if document.format != INCLUSION_FORMAT {
        return fail(format!(
            "unexpected inclusion proof format {:?}",
            document.format
        ));
    }
    if document.scheme != MERKLE_SCHEME {
        return fail(format!(
            "unsupported inclusion proof scheme {:?}",
            document.scheme
        ));
    }
    let leaf_digest = decode_digest_hex(&document.leaf_digest, "inclusion leaf_digest")?;
    let recomputed_leaf_hash = leaf_hash(&leaf_digest);
    let claimed_leaf_hash = decode_digest_hex(&document.leaf_hash, "inclusion leaf_hash")?;
    if recomputed_leaf_hash != claimed_leaf_hash {
        return fail("inclusion proof rejected: leaf_hash does not match leaf_digest");
    }
    let root = decode_digest_hex(&document.root, "inclusion root")?;
    let claimed_checkpoint_sha =
        decode_digest_hex(&document.checkpoint_sha256, "inclusion checkpoint_sha256")?;
    if document.audit_path.len() > MAX_PROOF_HASHES {
        return fail("inclusion proof rejected: audit path is longer than 64 hashes");
    }
    let mut path = Vec::with_capacity(document.audit_path.len());
    for (index, entry) in document.audit_path.iter().enumerate() {
        path.push(decode_digest_hex(
            entry,
            &format!("inclusion audit_path[{index}]"),
        )?);
    }
    verify_inclusion_proof(
        document.tree_size,
        document.leaf_index,
        &leaf_digest,
        &path,
        &root,
    )?;

    if let Some(expected_tree_size) = expected_tree_size {
        if document.tree_size != expected_tree_size {
            return fail(format!(
                "inclusion proof rejected: tree size {} does not match pinned tree size {expected_tree_size}",
                document.tree_size
            ));
        }
    }
    if let Some(expected_root) = expected_root {
        if &root != expected_root {
            return fail(format!(
                "inclusion proof rejected: root {} does not match pinned root {}",
                document.root,
                hex::encode(expected_root)
            ));
        }
    }
    if let Some(checkpoint) = checkpoint {
        validate_checkpoint_shape(checkpoint)?;
        if checkpoint.tree_size != document.tree_size {
            return fail(format!(
                "inclusion proof rejected: tree size {} does not match checkpoint tree_size {}",
                document.tree_size, checkpoint.tree_size
            ));
        }
        let checkpoint_root = decode_digest_hex(&checkpoint.root, "checkpoint root")?;
        if checkpoint_root != root {
            return fail(format!(
                "inclusion proof rejected: proof root {} does not match checkpoint root {}",
                document.root, checkpoint.root
            ));
        }
        let expected_checkpoint_sha = checkpoint_sha256(checkpoint)?;
        if expected_checkpoint_sha != claimed_checkpoint_sha {
            return fail(
                "inclusion proof rejected: checkpoint_sha256 does not match the supplied checkpoint",
            );
        }
    }
    Ok(())
}

/// Build a consistency proof document from digests and pinned/derived
/// checkpoints. The old and new checkpoints are checked against the prefix
/// and full digest lists respectively before any proof is emitted.
pub fn make_consistency_document(
    digests: &[[u8; 32]],
    old_size: u64,
    old_checkpoint: &AnchorCheckpoint,
    new_checkpoint: &AnchorCheckpoint,
) -> AnchorResult<ConsistencyProofDocument> {
    let len = digests.len() as u64;
    if old_size > len {
        return fail(format!("old size {old_size} is larger than new size {len}"));
    }
    let old_prefix = &digests[..old_size as usize];
    check_checkpoint_against_digests(old_checkpoint, old_prefix)?;
    check_checkpoint_against_digests(new_checkpoint, digests)?;
    let proof = consistency_proof(digests, old_size)?;
    Ok(ConsistencyProofDocument {
        format: CONSISTENCY_FORMAT.to_string(),
        scheme: MERKLE_SCHEME.to_string(),
        old_tree_size: old_size,
        new_tree_size: len,
        old_root: old_checkpoint.root.clone(),
        new_root: new_checkpoint.root.clone(),
        old_checkpoint_sha256: hex::encode(checkpoint_sha256(old_checkpoint)?),
        new_checkpoint_sha256: hex::encode(checkpoint_sha256(new_checkpoint)?),
        proof: proof.iter().map(hex::encode).collect(),
    })
}

/// Verify a consistency proof document, optionally pinned to old/new
/// checkpoints. Any mismatch rejects the proof.
pub fn verify_consistency_document(
    document: &ConsistencyProofDocument,
    old_checkpoint: Option<&AnchorCheckpoint>,
    new_checkpoint: Option<&AnchorCheckpoint>,
) -> AnchorResult<()> {
    if document.format != CONSISTENCY_FORMAT {
        return fail(format!(
            "unexpected consistency proof format {:?}",
            document.format
        ));
    }
    if document.scheme != MERKLE_SCHEME {
        return fail(format!(
            "unsupported consistency proof scheme {:?}",
            document.scheme
        ));
    }
    let old_root = decode_digest_hex(&document.old_root, "consistency old_root")?;
    let new_root = decode_digest_hex(&document.new_root, "consistency new_root")?;
    let old_cp_sha = decode_digest_hex(
        &document.old_checkpoint_sha256,
        "consistency old_checkpoint_sha256",
    )?;
    let new_cp_sha = decode_digest_hex(
        &document.new_checkpoint_sha256,
        "consistency new_checkpoint_sha256",
    )?;
    if document.proof.len() > MAX_PROOF_HASHES {
        return fail("consistency proof rejected: proof is longer than 64 hashes");
    }
    let mut proof = Vec::with_capacity(document.proof.len());
    for (index, entry) in document.proof.iter().enumerate() {
        proof.push(decode_digest_hex(
            entry,
            &format!("consistency proof[{index}]"),
        )?);
    }
    verify_consistency_proof(
        document.old_tree_size,
        document.new_tree_size,
        &old_root,
        &new_root,
        &proof,
    )?;

    if let Some(checkpoint) = old_checkpoint {
        validate_checkpoint_shape(checkpoint)?;
        if checkpoint.tree_size != document.old_tree_size {
            return fail(format!(
                "consistency proof rejected: old tree size {} does not match old checkpoint tree_size {}",
                document.old_tree_size, checkpoint.tree_size
            ));
        }
        let checkpoint_root = decode_digest_hex(&checkpoint.root, "old checkpoint root")?;
        if checkpoint_root != old_root {
            return fail(format!(
                "consistency proof rejected: proof old_root {} does not match old checkpoint root {}",
                document.old_root, checkpoint.root
            ));
        }
        if checkpoint_sha256(checkpoint)? != old_cp_sha {
            return fail(
                "consistency proof rejected: old_checkpoint_sha256 does not match the supplied old checkpoint",
            );
        }
    }
    if let Some(checkpoint) = new_checkpoint {
        validate_checkpoint_shape(checkpoint)?;
        if checkpoint.tree_size != document.new_tree_size {
            return fail(format!(
                "consistency proof rejected: new tree size {} does not match new checkpoint tree_size {}",
                document.new_tree_size, checkpoint.tree_size
            ));
        }
        let checkpoint_root = decode_digest_hex(&checkpoint.root, "new checkpoint root")?;
        if checkpoint_root != new_root {
            return fail(format!(
                "consistency proof rejected: proof new_root {} does not match new checkpoint root {}",
                document.new_root, checkpoint.root
            ));
        }
        if checkpoint_sha256(checkpoint)? != new_cp_sha {
            return fail(
                "consistency proof rejected: new_checkpoint_sha256 does not match the supplied new checkpoint",
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Digest source loading
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct DigestSource {
    digests: Vec<[u8; 32]>,
    source: String,
    source_head: Option<String>,
}

fn load_digest_source(path: &Path) -> AnchorResult<DigestSource> {
    let raw = fs::read(path)
        .map_err(|error| AnchorError(format!("cannot read {}: {error}", path.display())))?;
    load_digest_source_bytes(&raw)
}

fn parse_digest_array(values: &[Value], what: &str) -> AnchorResult<Vec<[u8; 32]>> {
    let mut digests = Vec::with_capacity(values.len());
    for (index, value) in values.iter().enumerate() {
        let text = value
            .as_str()
            .ok_or_else(|| AnchorError(format!("{what}[{index}] is not a string")))?;
        digests.push(decode_digest_hex(text, &format!("{what}[{index}]"))?);
    }
    Ok(digests)
}

fn load_digest_source_bytes(raw: &[u8]) -> AnchorResult<DigestSource> {
    if raw.len() > 32 * 1024 * 1024 {
        return fail("digest source is larger than 32 MiB");
    }
    let parsed_json: std::result::Result<Value, _> = serde_json::from_slice(raw);
    match parsed_json {
        Err(json_error) => {
            let text = std::str::from_utf8(raw).map_err(|_| {
                AnchorError(format!(
                    "digest source is neither valid JSON ({json_error}) nor UTF-8 text"
                ))
            })?;
            let mut digests = Vec::new();
            for (line_index, line) in text.lines().enumerate() {
                let line = line.split('#').next().unwrap_or("").trim();
                if line.is_empty() {
                    continue;
                }
                digests.push(decode_digest_hex(
                    line,
                    &format!("digest line {}", line_index + 1),
                )?);
            }
            if digests.is_empty() {
                return fail("digest source contains no digests");
            }
            Ok(DigestSource {
                digests,
                source: "digest-list/1".to_string(),
                source_head: None,
            })
        }
        Ok(Value::Array(values)) => Ok(DigestSource {
            digests: parse_digest_array(&values, "digests")?,
            source: "digest-list/1".to_string(),
            source_head: None,
        }),
        Ok(Value::Object(object)) => {
            if object.get("format").and_then(Value::as_str) == Some("qat-sijill/1") {
                let text = std::str::from_utf8(raw)
                    .map_err(|_| AnchorError("Sijill proof is not UTF-8 JSON".to_string()))?;
                let bundle = qat_core_lib::ledger::SijillBundle::verify_json(text).map_err(|error| {
                    AnchorError(format!(
                        "Sijill proof failed verification before anchoring: {error}"
                    ))
                })?;
                let mut digests = Vec::with_capacity(bundle.snapshot.records.len());
                for (index, record) in bundle.snapshot.records.iter().enumerate() {
                    let value = serde_json::to_value(record).map_err(|error| {
                        AnchorError(format!("cannot encode Sijill record {index}: {error}"))
                    })?;
                    let id = value
                        .get("node")
                        .and_then(|node| node.get("id"))
                        .or_else(|| value.get("edge").and_then(|edge| edge.get("id")))
                        .or_else(|| value.get("id"))
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            AnchorError(format!("Sijill record {index} has no node/edge id"))
                        })?;
                    digests.push(decode_digest_hex(
                        id,
                        &format!("Sijill record {index} id"),
                    )?);
                }
                let source_head = if bundle.snapshot.head.is_empty() {
                    None
                } else {
                    Some(bundle.snapshot.head.clone())
                };
                return Ok(DigestSource {
                    digests,
                    source: "qat-sijill/1".to_string(),
                    source_head,
                });
            }
            if let Some(values) = object.get("digests").and_then(Value::as_array) {
                return Ok(DigestSource {
                    digests: parse_digest_array(values, "digests")?,
                    source: "digest-list/1".to_string(),
                    source_head: None,
                });
            }
            fail(
                "JSON object is not a verified qat-sijill/1 proof and has no `digests` array; compact checkpoints do not contain leaves, so supply the original digest source",
            )
        }
        Ok(_) => fail("digest source JSON must be an array, an object with `digests`, or a qat-sijill/1 proof"),
    }
}

fn load_cert_file(path: &Path) -> AnchorResult<Vec<Vec<u8>>> {
    let raw = fs::read(path).map_err(|error| {
        AnchorError(format!(
            "cannot read certificate {}: {error}",
            path.display()
        ))
    })?;
    if raw.len() > MAX_DER_BYTES {
        return fail(format!(
            "certificate file {} is larger than the DER size limit",
            path.display()
        ));
    }
    if raw.windows(11).any(|window| window == b"-----BEGIN ") {
        let text = std::str::from_utf8(&raw)
            .map_err(|_| AnchorError("PEM certificate file is not UTF-8".to_string()))?;
        let mut certs = Vec::new();
        let mut current: Option<String> = None;
        for line in text.lines() {
            let line = line.trim();
            if line == "-----BEGIN CERTIFICATE-----" {
                if current.is_some() {
                    return fail("nested PEM CERTIFICATE blocks are invalid");
                }
                current = Some(String::new());
            } else if line == "-----END CERTIFICATE-----" {
                let Some(body) = current.take() else {
                    return fail("PEM END CERTIFICATE without BEGIN");
                };
                let der = base64::engine::general_purpose::STANDARD
                    .decode(body.split_whitespace().collect::<String>().as_bytes())
                    .map_err(|_| {
                        AnchorError("PEM certificate body is not valid base64".to_string())
                    })?;
                if der.is_empty() {
                    return fail("PEM certificate body is empty");
                }
                certs.push(der);
            } else if let Some(body) = current.as_mut() {
                if !line.is_empty() {
                    body.push_str(line);
                }
            } else if !line.is_empty() {
                return fail("unexpected text outside PEM CERTIFICATE block");
            }
        }
        if current.is_some() {
            return fail("unterminated PEM CERTIFICATE block");
        }
        if certs.is_empty() {
            return fail("PEM file contained no CERTIFICATE blocks");
        }
        Ok(certs)
    } else {
        Ok(vec![raw])
    }
}

// ---------------------------------------------------------------------------
// Strict DER reader
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    full: &'a [u8],
}

struct DerReader<'a> {
    data: &'a [u8],
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.first().copied()
    }

    fn remaining(&self) -> &'a [u8] {
        self.data
    }

    fn read(&mut self) -> AnchorResult<Tlv<'a>> {
        if self.data.len() < 2 {
            return fail("malformed DER: truncated TLV header");
        }
        let tag = self.data[0];
        if tag == 0x00 {
            return fail("malformed DER: end-of-contents tag is not valid in DER");
        }
        if tag & 0x1f == 0x1f {
            return fail("unsupported DER high-tag-number form");
        }
        let first_length = self.data[1];
        let (length, header_len) = if first_length & 0x80 == 0 {
            (first_length as usize, 2usize)
        } else {
            let count = (first_length & 0x7f) as usize;
            if count == 0 {
                return fail("malformed DER: indefinite length is forbidden");
            }
            if count > 4 {
                return fail("malformed DER: length field is too large");
            }
            if self.data.len() < 2 + count {
                return fail("malformed DER: truncated long-form length");
            }
            if self.data[2] == 0 {
                return fail("malformed DER: non-minimal length with leading zero");
            }
            let mut length = 0usize;
            for &byte in &self.data[2..2 + count] {
                length = length
                    .checked_mul(256)
                    .and_then(|value| value.checked_add(byte as usize))
                    .ok_or_else(|| AnchorError("malformed DER: length overflow".to_string()))?;
            }
            if length < 128 {
                return fail("malformed DER: long-form length used for a short value");
            }
            (length, 2 + count)
        };
        if length > MAX_DER_BYTES {
            return fail("malformed DER: value exceeds the 4 MiB size limit");
        }
        let end = header_len
            .checked_add(length)
            .ok_or_else(|| AnchorError("malformed DER: length overflow".to_string()))?;
        if end > self.data.len() {
            return fail("malformed DER: value is truncated");
        }
        let full = &self.data[..end];
        let content = &self.data[header_len..end];
        self.data = &self.data[end..];
        Ok(Tlv { tag, content, full })
    }

    fn read_expected(&mut self, expected_tag: u8, what: &str) -> AnchorResult<Tlv<'a>> {
        let tlv = self.read()?;
        if tlv.tag != expected_tag {
            return fail(format!(
                "{what}: expected DER tag 0x{expected_tag:02x}, got 0x{:02x}",
                tlv.tag
            ));
        }
        Ok(tlv)
    }

    fn finish(self, what: &str) -> AnchorResult<()> {
        if self.data.is_empty() {
            Ok(())
        } else {
            fail(format!(
                "{what}: {} trailing byte(s) after DER value",
                self.data.len()
            ))
        }
    }
}

fn parse_single<'a>(data: &'a [u8], tag: u8, what: &str) -> AnchorResult<Tlv<'a>> {
    if data.len() > MAX_DER_BYTES {
        return fail(format!("{what}: input exceeds the 4 MiB DER size limit"));
    }
    let mut reader = DerReader::new(data);
    let tlv = reader.read_expected(tag, what)?;
    reader.finish(what)?;
    Ok(tlv)
}

fn parse_nonnegative_integer<'a>(tlv: Tlv<'a>, what: &str) -> AnchorResult<&'a [u8]> {
    if tlv.tag != 0x02 {
        return fail(format!("{what}: expected INTEGER"));
    }
    let content = tlv.content;
    if content.is_empty() {
        return fail(format!("{what}: empty INTEGER"));
    }
    if content[0] & 0x80 != 0 {
        return fail(format!("{what}: negative INTEGER is not accepted"));
    }
    if content.len() > 1 && content[0] == 0 && content[1] & 0x80 == 0 {
        return fail(format!("{what}: non-minimal DER INTEGER"));
    }
    Ok(content)
}

fn parse_integer_u64(tlv: Tlv<'_>, what: &str) -> AnchorResult<u64> {
    let content = parse_nonnegative_integer(tlv, what)?;
    let sliced = if content.len() > 1 && content[0] == 0 {
        &content[1..]
    } else {
        content
    };
    if sliced.len() > 8 {
        return fail(format!("{what}: integer does not fit in u64"));
    }
    let mut value = 0u64;
    for &byte in sliced {
        value = (value << 8) | byte as u64;
    }
    Ok(value)
}

fn canonical_integer_bytes(content: &[u8]) -> Vec<u8> {
    let mut start = 0usize;
    while start + 1 < content.len() && content[start] == 0 {
        start += 1;
    }
    content[start..].to_vec()
}

fn integer_from_u64(value: u64) -> Vec<u8> {
    if value == 0 {
        return vec![0];
    }
    let bytes = value.to_be_bytes();
    let first = bytes.iter().position(|&byte| byte != 0).unwrap_or(7);
    let mut out = bytes[first..].to_vec();
    if out[0] & 0x80 != 0 {
        out.insert(0, 0x00);
    }
    out
}

fn decode_oid(content: &[u8]) -> AnchorResult<String> {
    if content.is_empty() {
        return fail("malformed DER OID: empty");
    }
    let mut arcs: Vec<u64> = Vec::new();
    let mut value = 0u64;
    let mut at_start = true;
    for &byte in content {
        if at_start && byte == 0x80 {
            return fail("malformed DER OID: non-minimal base-128 component");
        }
        value = value
            .checked_mul(128)
            .and_then(|current| current.checked_add((byte & 0x7f) as u64))
            .ok_or_else(|| AnchorError("malformed DER OID: arc overflow".to_string()))?;
        if byte & 0x80 == 0 {
            arcs.push(value);
            value = 0;
            at_start = true;
        } else {
            at_start = false;
        }
    }
    if !at_start {
        return fail("malformed DER OID: truncated base-128 component");
    }
    let first_combined = arcs[0];
    let (first, second) = if first_combined < 40 {
        (0, first_combined)
    } else if first_combined < 80 {
        (1, first_combined - 40)
    } else {
        (2, first_combined - 80)
    };
    let mut out = vec![first.to_string(), second.to_string()];
    out.extend(arcs.iter().skip(1).map(ToString::to_string));
    Ok(out.join("."))
}

fn validate_null_or_absent(parameters: Option<&Tlv<'_>>, what: &str) -> AnchorResult<()> {
    if let Some(tlv) = parameters {
        if tlv.tag != 0x05 || !tlv.content.is_empty() {
            return fail(format!(
                "{what}: AlgorithmIdentifier parameters must be absent or DER NULL"
            ));
        }
    }
    Ok(())
}

fn validate_absent(parameters: Option<&Tlv<'_>>, what: &str) -> AnchorResult<()> {
    if parameters.is_some() {
        return fail(format!(
            "{what}: AlgorithmIdentifier parameters must be absent"
        ));
    }
    Ok(())
}

fn parse_algorithm_identifier_parts<'a>(
    tlv: Tlv<'a>,
    what: &str,
) -> AnchorResult<(String, Option<Tlv<'a>>)> {
    if tlv.tag != 0x30 {
        return fail(format!("{what}: expected SEQUENCE"));
    }
    let mut reader = DerReader::new(tlv.content);
    let oid = decode_oid(reader.read_expected(0x06, &format!("{what} OID"))?.content)?;
    let parameters = if reader.is_empty() {
        None
    } else {
        Some(reader.read()?)
    };
    reader.finish(what)?;
    Ok((oid, parameters))
}

// ---------------------------------------------------------------------------
// RFC 3161 data model and DER parsing
// ---------------------------------------------------------------------------

/// Digest algorithms accepted by this experimental RFC 3161 profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TimestampHash {
    Sha256,
    Sha384,
    Sha512,
}

impl TimestampHash {
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    pub fn oid(self) -> &'static str {
        match self {
            Self::Sha256 => OID_SHA256,
            Self::Sha384 => OID_SHA384,
            Self::Sha512 => OID_SHA512,
        }
    }

    pub fn from_oid(oid: &str) -> AnchorResult<Self> {
        match oid {
            OID_SHA256 => Ok(Self::Sha256),
            OID_SHA384 => Ok(Self::Sha384),
            OID_SHA512 => Ok(Self::Sha512),
            other => fail(format!("unsupported digest algorithm OID {other}")),
        }
    }

    pub fn length(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => sha256(data).to_vec(),
            Self::Sha384 => sha384(data).to_vec(),
            Self::Sha512 => sha512(data).to_vec(),
        }
    }
}

impl fmt::Display for TimestampHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Parsed RFC 3161 `MessageImprint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MessageImprint {
    pub hash_algorithm: TimestampHash,
    pub hash_algorithm_oid: String,
    pub hashed_message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TimestampAccuracy {
    pub seconds: Option<u64>,
    pub millis: Option<u64>,
    pub micros: Option<u64>,
}

/// Parsed `TSTInfo` content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TstInfo {
    pub version: u64,
    pub policy_oid: String,
    pub message_imprint: MessageImprint,
    pub serial_number: String,
    pub gen_time: String,
    pub gen_time_unix: i64,
    pub accuracy: Option<TimestampAccuracy>,
    pub ordering: bool,
    pub nonce: Option<String>,
    pub tsa_present: bool,
}

/// Parsed `TimeStampReq`. This is a data model and DER builder/parser; it
/// never performs network I/O.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TimestampRequest {
    pub version: u64,
    pub message_imprint: MessageImprint,
    pub req_policy_oid: Option<String>,
    pub nonce: Option<String>,
    pub cert_req: bool,
}

/// Structural-only token summary. This type is produced without checking any
/// signature. `parse_timestamp_token` and `inspect` never set a verified bit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ParsedTimestampToken {
    pub structure_only: bool,
    pub tst_info: TstInfo,
    pub signer_cert_sha256: String,
    pub signer_subject: String,
    pub signer_issuer: String,
    pub digest_algorithm: String,
    pub signature_algorithm: String,
    pub signed_attrs_sha256: String,
    pub certificate_sha256: Vec<String>,
    pub econtent_sha256: String,
    pub signature_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TimestampResponse {
    pub status: u64,
    pub status_label: String,
    pub status_string: Vec<String>,
    pub fail_info: Option<String>,
    pub has_token: bool,
    pub token: Option<ParsedTimestampToken>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TimestampArtifact {
    Response(TimestampResponse),
    Token(ParsedTimestampToken),
}

/// Expected bindings and clock policy for timestamp verification.
#[derive(Debug, Clone)]
pub struct TimestampVerifyOptions<'a> {
    pub expected_imprint: Option<&'a [u8]>,
    pub expected_nonce: Option<&'a [u8]>,
    pub expected_policy_oid: Option<&'a str>,
    pub now_unix: Option<i64>,
    pub max_future_skew_secs: i64,
}

impl Default for TimestampVerifyOptions<'_> {
    fn default() -> Self {
        Self {
            expected_imprint: None,
            expected_nonce: None,
            expected_policy_oid: None,
            now_unix: None,
            max_future_skew_secs: 300,
        }
    }
}

/// Successful cryptographic verification result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifiedTimestamp {
    pub verified: bool,
    pub profile: String,
    pub tst_info: TstInfo,
    pub signer_cert_sha256: String,
    pub signer_subject: String,
    pub signer_issuer: String,
    pub root_cert_sha256: String,
    pub digest_algorithm: String,
    pub signature_algorithm: String,
    pub signed_attrs_sha256: String,
    pub checks: Vec<String>,
}

// --- minimal DER encoder (request building, tests) -------------------------

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else if len < 65536 {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(part);
    }
    der_tlv(0x30, &body)
}

#[cfg(test)]
fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted = parts.to_vec();
    sorted.sort();
    let mut body = Vec::new();
    for part in sorted {
        body.extend_from_slice(&part);
    }
    der_tlv(0x31, &body)
}

fn der_oid(oid: &str) -> AnchorResult<Vec<u8>> {
    let mut numbers = Vec::new();
    for part in oid.split('.') {
        if part.is_empty() || (part.len() > 1 && part.starts_with('0')) {
            return fail(format!("invalid OID component in {oid:?}"));
        }
        let value: u64 = part
            .parse()
            .map_err(|_| AnchorError(format!("invalid OID component in {oid:?}")))?;
        numbers.push(value);
    }
    if numbers.len() < 2 || numbers[0] > 2 || (numbers[0] < 2 && numbers[1] >= 40) {
        return fail(format!("invalid OID {oid:?}"));
    }
    let mut body = Vec::new();
    let first = numbers[0]
        .checked_mul(40)
        .and_then(|value| value.checked_add(numbers[1]))
        .ok_or_else(|| AnchorError(format!("OID overflow in {oid:?}")))?;
    let mut encode_component = |mut value: u64| {
        let mut buffer = vec![(value & 0x7f) as u8];
        value >>= 7;
        while value > 0 {
            buffer.push(((value & 0x7f) as u8) | 0x80);
            value >>= 7;
        }
        buffer.reverse();
        body.extend_from_slice(&buffer);
    };
    encode_component(first);
    for value in numbers.iter().skip(2) {
        encode_component(*value);
    }
    Ok(der_tlv(0x06, &body))
}

fn der_integer_nonnegative(content: &[u8]) -> Vec<u8> {
    let canonical = canonical_integer_bytes(content);
    if canonical == [0] {
        return der_tlv(0x02, &[0]);
    }
    let mut body = canonical;
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    der_tlv(0x02, &body)
}

fn der_octet_string(data: &[u8]) -> Vec<u8> {
    der_tlv(0x04, data)
}

#[cfg(test)]
fn der_generalized_time(unix_seconds: i64) -> Vec<u8> {
    let text = Utc
        .timestamp_opt(unix_seconds, 0)
        .single()
        .expect("valid unix seconds")
        .format("%Y%m%d%H%M%SZ")
        .to_string();
    der_tlv(0x18, text.as_bytes())
}

fn der_algorithm(digest: TimestampHash) -> AnchorResult<Vec<u8>> {
    Ok(der_sequence(&[der_oid(digest.oid())?]))
}

fn build_message_imprint_der(
    digest: TimestampHash,
    hashed_message: &[u8],
) -> AnchorResult<Vec<u8>> {
    if hashed_message.len() != digest.length() {
        return fail(format!(
            "{} message imprint must be {} bytes, got {}",
            digest.name(),
            digest.length(),
            hashed_message.len()
        ));
    }
    Ok(der_sequence(&[
        der_algorithm(digest)?,
        der_octet_string(hashed_message),
    ]))
}

fn build_timestamp_request(
    digest: TimestampHash,
    hashed_message: &[u8],
    nonce: Option<u64>,
    policy_oid: Option<&str>,
    cert_req: bool,
) -> AnchorResult<Vec<u8>> {
    let mut fields = vec![
        der_integer_nonnegative(&[1]),
        build_message_imprint_der(digest, hashed_message)?,
    ];
    if let Some(policy) = policy_oid {
        fields.push(der_oid(policy)?);
    }
    if let Some(nonce) = nonce {
        fields.push(der_integer_nonnegative(&integer_from_u64(nonce)));
    }
    if cert_req {
        fields.push(der_tlv(0x01, &[0xff]));
    }
    Ok(der_sequence(&fields))
}

/// Build an RFC 3161 `TimeStampReq` with a SHA-256 message imprint.
pub fn build_timestamp_request_sha256(
    hashed_message: &[u8],
    nonce: Option<u64>,
    policy_oid: Option<&str>,
    cert_req: bool,
) -> AnchorResult<Vec<u8>> {
    build_timestamp_request(
        TimestampHash::Sha256,
        hashed_message,
        nonce,
        policy_oid,
        cert_req,
    )
}

fn parse_message_imprint(tlv: Tlv<'_>) -> AnchorResult<MessageImprint> {
    if tlv.tag != 0x30 {
        return fail("MessageImprint: expected SEQUENCE");
    }
    let mut reader = DerReader::new(tlv.content);
    let alg_tlv = reader.read_expected(0x30, "MessageImprint hashAlgorithm")?;
    let (oid, params) = parse_algorithm_identifier_parts(alg_tlv, "MessageImprint hashAlgorithm")?;
    validate_null_or_absent(params.as_ref(), "MessageImprint hashAlgorithm")?;
    let digest = TimestampHash::from_oid(&oid)?;
    let hashed = reader.read_expected(0x04, "MessageImprint hashedMessage")?;
    reader.finish("MessageImprint")?;
    if hashed.content.len() != digest.length() {
        return fail(format!(
            "MessageImprint hashedMessage length {} does not match {} ({})",
            hashed.content.len(),
            digest.name(),
            digest.length()
        ));
    }
    Ok(MessageImprint {
        hash_algorithm: digest,
        hash_algorithm_oid: oid,
        hashed_message: hex::encode(hashed.content),
    })
}

/// Parse an RFC 3161 `TimeStampReq` DER message.
pub fn parse_timestamp_request(der: &[u8]) -> AnchorResult<TimestampRequest> {
    let outer = parse_single(der, 0x30, "TimeStampReq")?;
    let mut reader = DerReader::new(outer.content);
    let version = parse_integer_u64(
        reader.read_expected(0x02, "TimeStampReq version")?,
        "TimeStampReq version",
    )?;
    if version != 1 {
        return fail(format!("TimeStampReq version must be 1, got {version}"));
    }
    let message_imprint =
        parse_message_imprint(reader.read_expected(0x30, "TimeStampReq messageImprint")?)?;
    let req_policy_oid = if reader.peek_tag() == Some(0x06) {
        Some(decode_oid(
            reader
                .read_expected(0x06, "TimeStampReq reqPolicy")?
                .content,
        )?)
    } else {
        None
    };
    let nonce = if reader.peek_tag() == Some(0x02) {
        let content = parse_nonnegative_integer(
            reader.read_expected(0x02, "TimeStampReq nonce")?,
            "TimeStampReq nonce",
        )?;
        if content.len() > 32 {
            return fail("TimeStampReq nonce is unreasonably large");
        }
        Some(hex::encode(content))
    } else {
        None
    };
    let cert_req = if reader.peek_tag() == Some(0x01) {
        let boolean = reader.read_expected(0x01, "TimeStampReq certReq")?;
        if boolean.content == [0xff] {
            true
        } else if boolean.content == [0x00] {
            false
        } else {
            return fail("TimeStampReq certReq: non-canonical DER BOOLEAN");
        }
    } else {
        false
    };
    if reader.peek_tag() == Some(0xa0) {
        let _extensions = reader.read_expected(0xa0, "TimeStampReq extensions")?;
    }
    reader.finish("TimeStampReq")?;
    Ok(TimestampRequest {
        version,
        message_imprint,
        req_policy_oid,
        nonce,
        cert_req,
    })
}

fn parse_generalized_time(content: &[u8]) -> AnchorResult<(i64, String)> {
    if content.len() < 15 || content.last() != Some(&b'Z') {
        return fail("GeneralizedTime must be UTC ending in Z");
    }
    let digits = &content[..14];
    if !digits.iter().all(u8::is_ascii_digit) {
        return fail("GeneralizedTime has non-digit date/time fields");
    }
    let fraction = if content.len() == 15 {
        None
    } else {
        if content[14] != b'.' {
            return fail("GeneralizedTime has unexpected timezone or characters before Z");
        }
        let fraction = &content[15..content.len() - 1];
        if fraction.is_empty() || fraction.len() > 9 || !fraction.iter().all(u8::is_ascii_digit) {
            return fail("GeneralizedTime fraction must contain 1..=9 digits");
        }
        Some(std::str::from_utf8(fraction).unwrap_or(""))
    };
    let parse_part = |range: std::ops::Range<usize>| -> AnchorResult<u32> {
        std::str::from_utf8(&digits[range])
            .ok()
            .and_then(|part| part.parse::<u32>().ok())
            .ok_or_else(|| AnchorError("GeneralizedTime field is not numeric".to_string()))
    };
    let year = parse_part(0..4)? as i32;
    let month = parse_part(4..6)?;
    let day = parse_part(6..8)?;
    let hour = parse_part(8..10)?;
    let minute = parse_part(10..12)?;
    let second = parse_part(12..14)?;
    let date = NaiveDate::from_ymd_opt(year, month, day)
        .ok_or_else(|| AnchorError("GeneralizedTime has an invalid calendar date".to_string()))?;
    let time = date
        .and_hms_opt(hour, minute, second)
        .ok_or_else(|| AnchorError("GeneralizedTime has an invalid clock time".to_string()))?;
    let unix = Utc.from_utc_datetime(&time).timestamp();
    let rfc = match fraction {
        None => time.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        Some(fraction) => format!("{}.{}Z", time.format("%Y-%m-%dT%H:%M:%S"), fraction),
    };
    Ok((unix, rfc))
}

fn parse_accuracy(tlv: Tlv<'_>) -> AnchorResult<TimestampAccuracy> {
    if tlv.tag != 0x30 {
        return fail("Accuracy: expected SEQUENCE");
    }
    let mut reader = DerReader::new(tlv.content);
    let seconds = if reader.peek_tag() == Some(0x02) {
        Some(parse_integer_u64(
            reader.read_expected(0x02, "Accuracy seconds")?,
            "Accuracy seconds",
        )?)
    } else {
        None
    };
    let millis = if reader.peek_tag() == Some(0x80) {
        let tlv = reader.read_expected(0x80, "Accuracy millis")?;
        let value = parse_integer_u64(Tlv { tag: 0x02, ..tlv }, "Accuracy millis")?;
        if !(1..=999).contains(&value) {
            return fail("Accuracy millis must be 1..=999");
        }
        Some(value)
    } else {
        None
    };
    let micros = if reader.peek_tag() == Some(0x81) {
        let tlv = reader.read_expected(0x81, "Accuracy micros")?;
        let value = parse_integer_u64(Tlv { tag: 0x02, ..tlv }, "Accuracy micros")?;
        if !(1..=999).contains(&value) {
            return fail("Accuracy micros must be 1..=999");
        }
        Some(value)
    } else {
        None
    };
    reader.finish("Accuracy")?;
    Ok(TimestampAccuracy {
        seconds,
        millis,
        micros,
    })
}

struct ParsedTstInfo {
    info: TstInfo,
    imprint_bytes: Vec<u8>,
    nonce_bytes: Option<Vec<u8>>,
}

fn parse_tst_info_der(data: &[u8]) -> AnchorResult<ParsedTstInfo> {
    let outer = parse_single(data, 0x30, "TSTInfo")?;
    let mut reader = DerReader::new(outer.content);
    let version = parse_integer_u64(
        reader.read_expected(0x02, "TSTInfo version")?,
        "TSTInfo version",
    )?;
    if version != 1 {
        return fail(format!("TSTInfo version must be 1, got {version}"));
    }
    let policy_oid = decode_oid(reader.read_expected(0x06, "TSTInfo policy")?.content)?;
    let message_imprint =
        parse_message_imprint(reader.read_expected(0x30, "TSTInfo messageImprint")?)?;
    let imprint_bytes = hex::decode(&message_imprint.hashed_message)
        .map_err(|_| AnchorError("internal message imprint decode failed".to_string()))?;
    let serial_raw = parse_nonnegative_integer(
        reader.read_expected(0x02, "TSTInfo serialNumber")?,
        "TSTInfo serialNumber",
    )?;
    if serial_raw == [0] {
        return fail("TSTInfo serialNumber must be positive");
    }
    let serial_number = hex::encode(serial_raw);
    let gen_time_tlv = reader.read_expected(0x18, "TSTInfo genTime")?;
    let (gen_time_unix, gen_time) = parse_generalized_time(gen_time_tlv.content)?;
    let accuracy = if reader.peek_tag() == Some(0x30) {
        Some(parse_accuracy(
            reader.read_expected(0x30, "TSTInfo accuracy")?,
        )?)
    } else {
        None
    };
    let ordering = if reader.peek_tag() == Some(0x01) {
        let boolean = reader.read_expected(0x01, "TSTInfo ordering")?;
        if boolean.content == [0xff] {
            true
        } else if boolean.content == [0x00] {
            false
        } else {
            return fail("TSTInfo ordering: non-canonical DER BOOLEAN");
        }
    } else {
        false
    };
    let nonce_bytes = if reader.peek_tag() == Some(0x02) {
        let content = parse_nonnegative_integer(
            reader.read_expected(0x02, "TSTInfo nonce")?,
            "TSTInfo nonce",
        )?;
        if content.len() > 64 {
            return fail("TSTInfo nonce is unreasonably large");
        }
        Some(content.to_vec())
    } else {
        None
    };
    let nonce = nonce_bytes.as_ref().map(hex::encode);
    let tsa_present = if reader.peek_tag() == Some(0xa0) {
        let _tsa = reader.read_expected(0xa0, "TSTInfo tsa")?;
        true
    } else {
        false
    };
    if reader.peek_tag() == Some(0xa1) {
        let _extensions = reader.read_expected(0xa1, "TSTInfo extensions")?;
    }
    reader.finish("TSTInfo")?;
    Ok(ParsedTstInfo {
        info: TstInfo {
            version,
            policy_oid,
            message_imprint,
            serial_number,
            gen_time,
            gen_time_unix,
            accuracy,
            ordering,
            nonce,
            tsa_present,
        },
        imprint_bytes,
        nonce_bytes,
    })
}

// --- CMS SignedData parsing ------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmsSignatureAlgorithm {
    RsaPkcs1,
    EcdsaSha256,
    EcdsaSha384,
    EcdsaSha512,
}

impl CmsSignatureAlgorithm {
    fn name(self) -> &'static str {
        match self {
            Self::RsaPkcs1 => "rsaEncryption (PKCS#1 v1.5)",
            Self::EcdsaSha256 => "ecdsa-with-SHA256",
            Self::EcdsaSha384 => "ecdsa-with-SHA384",
            Self::EcdsaSha512 => "ecdsa-with-SHA512",
        }
    }
}

#[derive(Debug, Clone)]
enum SignerIdentifier {
    IssuerAndSerial {
        issuer_raw: Vec<u8>,
        serial_canonical: Vec<u8>,
    },
    SubjectKeyIdentifier(Vec<u8>),
}

struct ParsedCert<'a> {
    der: &'a [u8],
    cert: X509Certificate<'a>,
    fingerprint: [u8; 32],
    subject_raw: Vec<u8>,
    issuer_raw: Vec<u8>,
    serial_canonical: Vec<u8>,
    subject_text: String,
    issuer_text: String,
}

impl<'a> ParsedCert<'a> {
    fn parse(der: &'a [u8]) -> AnchorResult<Self> {
        if der.len() > MAX_DER_BYTES {
            return fail("certificate exceeds the 4 MiB DER size limit");
        }
        let (remaining, cert) = X509Certificate::from_der(der)
            .map_err(|error| AnchorError(format!("invalid X.509 certificate: {error}")))?;
        if !remaining.is_empty() {
            return fail("invalid X.509 certificate: trailing bytes after certificate");
        }
        Ok(Self {
            der,
            fingerprint: sha256(der),
            subject_raw: cert.subject().as_raw().to_vec(),
            issuer_raw: cert.issuer().as_raw().to_vec(),
            serial_canonical: canonical_integer_bytes(cert.raw_serial()),
            subject_text: cert.subject().to_string(),
            issuer_text: cert.issuer().to_string(),
            cert,
        })
    }

    fn ski(&self) -> Option<Vec<u8>> {
        for extension in self.cert.extensions() {
            if let ParsedExtension::SubjectKeyIdentifier(key_id) = extension.parsed_extension() {
                return Some(key_id.0.to_vec());
            }
        }
        None
    }
}

struct SignedAttrs {
    der: Vec<u8>,
    message_digest: Vec<u8>,
    content_type: String,
}

fn parse_signed_attrs(tlv: Tlv<'_>) -> AnchorResult<SignedAttrs> {
    if tlv.tag != 0xa0 {
        return fail("SignedAttributes: expected implicit [0] SET OF Attribute");
    }
    let mut reader = DerReader::new(tlv.content);
    let mut previous: Option<Vec<u8>> = None;
    let mut seen_oids = BTreeSet::new();
    let mut message_digest: Option<Vec<u8>> = None;
    let mut content_type: Option<String> = None;
    let mut count = 0usize;
    while !reader.is_empty() {
        let attribute = reader.read_expected(0x30, "SignedAttribute")?;
        if let Some(previous) = &previous {
            if previous.as_slice() >= attribute.full {
                return fail(
                    "SignedAttributes: attributes are not strictly sorted in DER SET OF order",
                );
            }
        }
        previous = Some(attribute.full.to_vec());
        let mut attr_reader = DerReader::new(attribute.content);
        let oid = decode_oid(
            attr_reader
                .read_expected(0x06, "SignedAttribute type")?
                .content,
        )?;
        if !seen_oids.insert(oid.clone()) {
            return fail(format!("SignedAttributes: duplicate attribute {oid}"));
        }
        let values = attr_reader.read_expected(0x31, "SignedAttribute values")?;
        attr_reader.finish("SignedAttribute")?;
        let mut value_reader = DerReader::new(values.content);
        if value_reader.is_empty() {
            return fail(format!("SignedAttributes: attribute {oid} has no values"));
        }
        let mut attribute_values = Vec::new();
        while !value_reader.is_empty() {
            attribute_values.push(value_reader.read()?);
        }
        count += 1;
        if oid == OID_CONTENT_TYPE {
            if attribute_values.len() != 1 || attribute_values[0].tag != 0x06 {
                return fail("SignedAttributes: contentType must contain exactly one OID");
            }
            let value = decode_oid(attribute_values[0].content)?;
            if value != OID_TST_INFO {
                return fail(format!(
                    "SignedAttributes: contentType is {value}, expected id-ct-TSTInfo {OID_TST_INFO}"
                ));
            }
            content_type = Some(value);
        } else if oid == OID_MESSAGE_DIGEST {
            if attribute_values.len() != 1 || attribute_values[0].tag != 0x04 {
                return fail(
                    "SignedAttributes: messageDigest must contain exactly one OCTET STRING",
                );
            }
            let digest = attribute_values[0].content;
            if digest.len() != 32 && digest.len() != 48 && digest.len() != 64 {
                return fail("SignedAttributes: messageDigest has an unsupported length");
            }
            message_digest = Some(digest.to_vec());
        }
    }
    if count == 0 {
        return fail("SignedAttributes: empty attribute set");
    }
    let content_type = content_type.ok_or_else(|| {
        AnchorError("SignedAttributes: mandatory contentType is missing".to_string())
    })?;
    let message_digest = message_digest.ok_or_else(|| {
        AnchorError("SignedAttributes: mandatory messageDigest is missing".to_string())
    })?;
    let mut der = tlv.full.to_vec();
    der[0] = 0x31; // [0] IMPLICIT -> SET OF for signature/hash input, RFC 5652 section 5.4
    Ok(SignedAttrs {
        der,
        message_digest,
        content_type,
    })
}

fn parse_signer_info(
    tlv: Tlv<'_>,
    digest_algorithms: &[String],
) -> AnchorResult<(
    SignerIdentifier,
    TimestampHash,
    SignedAttrs,
    CmsSignatureAlgorithm,
    Vec<u8>,
)> {
    if tlv.tag != 0x30 {
        return fail("SignerInfo: expected SEQUENCE");
    }
    let mut reader = DerReader::new(tlv.content);
    let version = parse_integer_u64(
        reader.read_expected(0x02, "SignerInfo version")?,
        "SignerInfo version",
    )?;
    let sid = match reader.peek_tag() {
        Some(0x30) => {
            if version != 1 {
                return fail(format!(
                    "SignerInfo version {version} is invalid for IssuerAndSerialNumber (must be 1)"
                ));
            }
            let sid_tlv = reader.read_expected(0x30, "SignerInfo issuerAndSerialNumber")?;
            let mut sid_reader = DerReader::new(sid_tlv.content);
            let issuer = sid_reader.read_expected(0x30, "SignerInfo issuer")?;
            let serial = parse_nonnegative_integer(
                sid_reader.read_expected(0x02, "SignerInfo serialNumber")?,
                "SignerInfo serialNumber",
            )?;
            sid_reader.finish("SignerInfo issuerAndSerialNumber")?;
            SignerIdentifier::IssuerAndSerial {
                issuer_raw: issuer.full.to_vec(),
                serial_canonical: canonical_integer_bytes(serial),
            }
        }
        Some(0x80) => {
            if version != 3 {
                return fail(format!(
                    "SignerInfo version {version} is invalid for SubjectKeyIdentifier (must be 3)"
                ));
            }
            let key_id = reader.read_expected(0x80, "SignerInfo subjectKeyIdentifier")?;
            if key_id.content.is_empty() {
                return fail("SignerInfo subjectKeyIdentifier is empty");
            }
            SignerIdentifier::SubjectKeyIdentifier(key_id.content.to_vec())
        }
        _ => return fail("SignerInfo: unsupported or missing signer identifier"),
    };

    let (digest_oid, digest_params) = parse_algorithm_identifier_parts(
        reader.read_expected(0x30, "SignerInfo digestAlgorithm")?,
        "SignerInfo digestAlgorithm",
    )?;
    validate_null_or_absent(digest_params.as_ref(), "SignerInfo digestAlgorithm")?;
    let digest_algorithm = TimestampHash::from_oid(&digest_oid)?;
    if !digest_algorithms.iter().any(|oid| oid == &digest_oid) {
        return fail(format!(
            "SignerInfo digestAlgorithm {digest_oid} is not listed in SignedData.digestAlgorithms"
        ));
    }

    let signed_attrs = parse_signed_attrs(reader.read_expected(0xa0, "SignerInfo signedAttrs")?)?;
    if signed_attrs.content_type != OID_TST_INFO {
        return fail("SignerInfo signedAttrs contentType mismatch");
    }

    let (sig_oid, sig_params) = parse_algorithm_identifier_parts(
        reader.read_expected(0x30, "SignerInfo signatureAlgorithm")?,
        "SignerInfo signatureAlgorithm",
    )?;
    let signature_algorithm = match sig_oid.as_str() {
        OID_RSA_ENCRYPTION => {
            validate_null_or_absent(sig_params.as_ref(), "SignerInfo rsaEncryption")?;
            CmsSignatureAlgorithm::RsaPkcs1
        }
        OID_SHA256_WITH_RSA => {
            validate_null_or_absent(sig_params.as_ref(), "SignerInfo sha256WithRSAEncryption")?;
            if digest_algorithm != TimestampHash::Sha256 {
                return fail("SignerInfo sha256WithRSAEncryption requires SHA-256 digestAlgorithm");
            }
            CmsSignatureAlgorithm::RsaPkcs1
        }
        OID_SHA384_WITH_RSA => {
            validate_null_or_absent(sig_params.as_ref(), "SignerInfo sha384WithRSAEncryption")?;
            if digest_algorithm != TimestampHash::Sha384 {
                return fail("SignerInfo sha384WithRSAEncryption requires SHA-384 digestAlgorithm");
            }
            CmsSignatureAlgorithm::RsaPkcs1
        }
        OID_SHA512_WITH_RSA => {
            validate_null_or_absent(sig_params.as_ref(), "SignerInfo sha512WithRSAEncryption")?;
            if digest_algorithm != TimestampHash::Sha512 {
                return fail("SignerInfo sha512WithRSAEncryption requires SHA-512 digestAlgorithm");
            }
            CmsSignatureAlgorithm::RsaPkcs1
        }
        OID_ECDSA_WITH_SHA256 => {
            validate_absent(sig_params.as_ref(), "SignerInfo ecdsa-with-SHA256")?;
            if digest_algorithm != TimestampHash::Sha256 {
                return fail("SignerInfo ecdsa-with-SHA256 requires SHA-256 digestAlgorithm");
            }
            CmsSignatureAlgorithm::EcdsaSha256
        }
        OID_ECDSA_WITH_SHA384 => {
            validate_absent(sig_params.as_ref(), "SignerInfo ecdsa-with-SHA384")?;
            if digest_algorithm != TimestampHash::Sha384 {
                return fail("SignerInfo ecdsa-with-SHA384 requires SHA-384 digestAlgorithm");
            }
            CmsSignatureAlgorithm::EcdsaSha384
        }
        OID_ECDSA_WITH_SHA512 => {
            validate_absent(sig_params.as_ref(), "SignerInfo ecdsa-with-SHA512")?;
            if digest_algorithm != TimestampHash::Sha512 {
                return fail("SignerInfo ecdsa-with-SHA512 requires SHA-512 digestAlgorithm");
            }
            CmsSignatureAlgorithm::EcdsaSha512
        }
        other => return fail(format!("unsupported CMS signature algorithm OID {other}")),
    };

    let signature = reader.read_expected(0x04, "SignerInfo signature")?;
    if signature.content.is_empty() {
        return fail("SignerInfo signature is empty");
    }
    if reader.peek_tag() == Some(0xa1) {
        let _unsigned = reader.read_expected(0xa1, "SignerInfo unsignedAttrs")?;
    }
    reader.finish("SignerInfo")?;
    Ok((
        sid,
        digest_algorithm,
        signed_attrs,
        signature_algorithm,
        signature.content.to_vec(),
    ))
}

struct TokenParts<'a> {
    info: TstInfo,
    imprint_bytes: Vec<u8>,
    nonce_bytes: Option<Vec<u8>>,
    econtent: &'a [u8],
    certs: Vec<ParsedCert<'a>>,
    signer_index: usize,
    digest_algorithm: TimestampHash,
    signature_algorithm: CmsSignatureAlgorithm,
    signed_attrs: SignedAttrs,
    signature: Vec<u8>,
}

impl<'a> TokenParts<'a> {
    fn summary(&self) -> ParsedTimestampToken {
        let signer = &self.certs[self.signer_index];
        ParsedTimestampToken {
            structure_only: true,
            tst_info: self.info.clone(),
            signer_cert_sha256: hex::encode(signer.fingerprint),
            signer_subject: signer.subject_text.clone(),
            signer_issuer: signer.issuer_text.clone(),
            digest_algorithm: self.digest_algorithm.oid().to_string(),
            signature_algorithm: self.signature_algorithm.name().to_string(),
            signed_attrs_sha256: hex::encode(sha256(&self.signed_attrs.der)),
            certificate_sha256: self
                .certs
                .iter()
                .map(|cert| hex::encode(cert.fingerprint))
                .collect(),
            econtent_sha256: hex::encode(sha256(self.econtent)),
            signature_bytes: self.signature.len(),
        }
    }
}

fn parse_token_parts<'a>(der: &'a [u8]) -> AnchorResult<TokenParts<'a>> {
    let content_info = parse_single(der, 0x30, "TimeStampToken ContentInfo")?;
    let mut ci_reader = DerReader::new(content_info.content);
    let content_type = decode_oid(
        ci_reader
            .read_expected(0x06, "ContentInfo contentType")?
            .content,
    )?;
    if content_type != OID_SIGNED_DATA {
        return fail(format!(
            "ContentInfo contentType is {content_type}, expected id-signedData {OID_SIGNED_DATA}"
        ));
    }
    let content_wrapper = ci_reader.read_expected(0xa0, "ContentInfo content")?;
    ci_reader.finish("ContentInfo")?;
    let signed_data = parse_single(content_wrapper.content, 0x30, "SignedData")?;
    let mut sd_reader = DerReader::new(signed_data.content);
    let version = parse_integer_u64(
        sd_reader.read_expected(0x02, "SignedData version")?,
        "SignedData version",
    )?;
    if version != 3 {
        return fail(format!("SignedData version must be 3, got {version}"));
    }

    let digest_set = sd_reader.read_expected(0x31, "SignedData digestAlgorithms")?;
    let mut digest_reader = DerReader::new(digest_set.content);
    let mut digest_algorithms = Vec::new();
    if digest_reader.is_empty() {
        return fail("SignedData digestAlgorithms must not be empty");
    }
    while !digest_reader.is_empty() {
        let (oid, params) = parse_algorithm_identifier_parts(
            digest_reader.read_expected(0x30, "SignedData digestAlgorithm")?,
            "SignedData digestAlgorithm",
        )?;
        validate_null_or_absent(params.as_ref(), "SignedData digestAlgorithm")?;
        if digest_algorithms.contains(&oid) {
            return fail(format!("SignedData digestAlgorithms repeats {oid}"));
        }
        digest_algorithms.push(oid);
    }

    let encap_info = sd_reader.read_expected(0x30, "SignedData encapContentInfo")?;
    let mut encap_reader = DerReader::new(encap_info.content);
    let econtent_type = decode_oid(
        encap_reader
            .read_expected(0x06, "encapContentInfo eContentType")?
            .content,
    )?;
    if econtent_type != OID_TST_INFO {
        return fail(format!(
            "encapContentInfo eContentType is {econtent_type}, expected id-ct-TSTInfo {OID_TST_INFO}"
        ));
    }
    let econtent_wrapper = encap_reader.read_expected(0xa0, "encapContentInfo eContent")?;
    encap_reader.finish("encapContentInfo")?;
    let econtent_tlv = parse_single(&econtent_wrapper.content, 0x04, "TSTInfo OCTET STRING")?;
    let econtent = econtent_tlv.content;
    let parsed_tst = parse_tst_info_der(econtent)?;

    let mut certs_raw: Vec<&'a [u8]> = Vec::new();
    let mut saw_certificates = false;
    let mut saw_crls = false;
    let signer_set = loop {
        match sd_reader.peek_tag() {
            Some(0xa0) => {
                if saw_certificates || saw_crls {
                    return fail("SignedData certificate set is duplicated or out of order");
                }
                saw_certificates = true;
                let set = sd_reader.read_expected(0xa0, "SignedData certificates")?;
                let mut set_reader = DerReader::new(set.content);
                if set_reader.is_empty() {
                    return fail("SignedData certificates set is empty");
                }
                while !set_reader.is_empty() {
                    let choice = set_reader.read()?;
                    if choice.tag != 0x30 {
                        return fail(
                            "SignedData certificates contains an unsupported CertificateChoices variant",
                        );
                    }
                    certs_raw.push(choice.full);
                }
            }
            Some(0xa1) => {
                if saw_crls {
                    return fail("SignedData CRL set is duplicated");
                }
                saw_crls = true;
                let _crls = sd_reader.read_expected(0xa1, "SignedData crls")?;
            }
            Some(0x31) => {
                break sd_reader.read_expected(0x31, "SignedData signerInfos")?;
            }
            Some(other) => {
                return fail(format!(
                    "SignedData: unexpected tag 0x{other:02x} before signerInfos"
                ));
            }
            None => return fail("SignedData: missing signerInfos"),
        }
    };
    sd_reader.finish("SignedData")?;
    if certs_raw.is_empty() {
        return fail("SignedData certificates are required by this profile");
    }
    let mut certs = Vec::with_capacity(certs_raw.len());
    for der in certs_raw {
        certs.push(ParsedCert::parse(der)?);
    }

    let mut signer_reader = DerReader::new(signer_set.content);
    if signer_reader.is_empty() {
        return fail("SignedData signerInfos must contain exactly one SignerInfo");
    }
    let signer_info_tlv = signer_reader.read_expected(0x30, "SignerInfo")?;
    if !signer_reader.is_empty() {
        return fail("SignedData signerInfos must contain exactly one SignerInfo in this profile");
    }
    let (sid, digest_algorithm, signed_attrs, signature_algorithm, signature) =
        parse_signer_info(signer_info_tlv, &digest_algorithms)?;

    let mut matches = Vec::new();
    for (index, cert) in certs.iter().enumerate() {
        let matched = match &sid {
            SignerIdentifier::IssuerAndSerial {
                issuer_raw,
                serial_canonical,
            } => cert.issuer_raw == *issuer_raw && cert.serial_canonical == *serial_canonical,
            SignerIdentifier::SubjectKeyIdentifier(key_id) => {
                cert.ski().is_some_and(|ski| ski == *key_id)
            }
        };
        if matched {
            matches.push(index);
        }
    }
    if matches.is_empty() {
        return fail("SignerInfo does not identify any certificate embedded in SignedData");
    }
    if matches.len() != 1 {
        return fail("SignerInfo identifies more than one embedded certificate; ambiguous signer");
    }
    let signer_index = matches[0];

    let message_digest_len = signed_attrs.message_digest.len();
    if message_digest_len != digest_algorithm.length() {
        return fail(format!(
            "SignedAttributes messageDigest length {message_digest_len} does not match {} ({})",
            digest_algorithm.name(),
            digest_algorithm.length()
        ));
    }

    Ok(TokenParts {
        info: parsed_tst.info,
        imprint_bytes: parsed_tst.imprint_bytes,
        nonce_bytes: parsed_tst.nonce_bytes,
        econtent,
        certs,
        signer_index,
        digest_algorithm,
        signature_algorithm,
        signed_attrs,
        signature,
    })
}

/// Parse a DER `TimeStampToken` (CMS `ContentInfo`). This succeeds only if
/// the structure matches the profile; it never verifies signatures.
pub fn parse_timestamp_token(der: &[u8]) -> AnchorResult<ParsedTimestampToken> {
    Ok(parse_token_parts(der)?.summary())
}

fn parse_status_string(tlv: Tlv<'_>) -> AnchorResult<Vec<String>> {
    if tlv.tag != 0x30 {
        return fail("PKIStatusInfo statusString: expected SEQUENCE");
    }
    let mut reader = DerReader::new(tlv.content);
    let mut strings = Vec::new();
    while !reader.is_empty() {
        let text = reader.read_expected(0x0c, "PKIStatusInfo statusString entry")?;
        strings.push(
            std::str::from_utf8(text.content)
                .map_err(|_| AnchorError("PKIStatusInfo statusString is not UTF-8".to_string()))?
                .to_string(),
        );
    }
    Ok(strings)
}

fn parse_fail_info(tlv: Tlv<'_>) -> AnchorResult<String> {
    if tlv.tag != 0x03 || tlv.content.is_empty() {
        return fail("PKIStatusInfo failInfo: malformed BIT STRING");
    }
    let unused = tlv.content[0];
    if unused > 7 {
        return fail("PKIStatusInfo failInfo: invalid unused-bit count");
    }
    if tlv.content.len() == 1 && unused != 0 {
        return fail("PKIStatusInfo failInfo: empty BIT STRING has unused bits");
    }
    if let Some(last) = tlv.content.last() {
        if unused > 0 && (last & ((1u8 << unused) - 1)) != 0 {
            return fail("PKIStatusInfo failInfo: non-zero padding bits in BIT STRING");
        }
    }
    Ok(format!(
        "unused_bits={unused};hex={}",
        hex::encode(&tlv.content[1..])
    ))
}

fn status_label(status: u64) -> String {
    match status {
        0 => "granted",
        1 => "grantedWithMods",
        2 => "rejection",
        3 => "waiting",
        4 => "revocationWarning",
        5 => "revocationNotification",
        _ => "unknown",
    }
    .to_string()
}

/// Structurally parse a DER `TimeStampResp`.
pub fn parse_timestamp_response(der: &[u8]) -> AnchorResult<TimestampResponse> {
    let outer = parse_single(der, 0x30, "TimeStampResp")?;
    let mut reader = DerReader::new(outer.content);
    let status_info = reader.read_expected(0x30, "TimeStampResp status")?;
    let mut status_reader = DerReader::new(status_info.content);
    let status = parse_integer_u64(
        status_reader.read_expected(0x02, "PKIStatusInfo status")?,
        "PKIStatusInfo status",
    )?;
    if status > 5 {
        return fail(format!("PKIStatusInfo status {status} is outside 0..=5"));
    }
    let status_string = if status_reader.peek_tag() == Some(0x30) {
        parse_status_string(status_reader.read_expected(0x30, "PKIStatusInfo statusString")?)?
    } else {
        Vec::new()
    };
    let fail_info = if status_reader.peek_tag() == Some(0x03) {
        Some(parse_fail_info(
            status_reader.read_expected(0x03, "PKIStatusInfo failInfo")?,
        )?)
    } else {
        None
    };
    status_reader.finish("PKIStatusInfo")?;
    let rest = reader.remaining();
    let token = if rest.is_empty() {
        None
    } else {
        Some(parse_timestamp_token(rest)?)
    };
    Ok(TimestampResponse {
        status,
        status_label: status_label(status),
        status_string,
        fail_info,
        has_token: token.is_some(),
        token,
    })
}

/// Auto-detect a DER `TimeStampResp` versus a bare `TimeStampToken`.
pub fn parse_timestamp_artifact(der: &[u8]) -> AnchorResult<TimestampArtifact> {
    let outer = parse_single(der, 0x30, "timestamp artifact")?;
    let reader = DerReader::new(outer.content);
    match reader.peek_tag() {
        Some(0x30) => Ok(TimestampArtifact::Response(parse_timestamp_response(der)?)),
        Some(0x06) => Ok(TimestampArtifact::Token(parse_timestamp_token(der)?)),
        Some(other) => fail(format!(
            "timestamp artifact: expected TimeStampResp status SEQUENCE or ContentInfo OID, got tag 0x{other:02x}"
        )),
        None => fail("timestamp artifact: empty outer SEQUENCE"),
    }
}

// --- cryptographic verification --------------------------------------------

fn cert_valid_at(cert: &X509Certificate<'_>, at_unix: i64) -> bool {
    cert.validity().not_before.timestamp() <= at_unix
        && at_unix <= cert.validity().not_after.timestamp()
}

fn check_tsa_leaf_authorization(cert: &ParsedCert<'_>, at_unix: i64) -> AnchorResult<()> {
    if !cert_valid_at(&cert.cert, at_unix) {
        return fail(format!(
            "TSA signer certificate is not valid at genTime {} (validity {}..={})",
            at_unix,
            cert.cert.validity().not_before.timestamp(),
            cert.cert.validity().not_after.timestamp()
        ));
    }
    let eku = cert
        .cert
        .extended_key_usage()
        .map_err(|error| AnchorError(format!("cannot parse signer certificate EKU: {error}")))?;
    match eku {
        Some(extension) if extension.critical && extension.value.time_stamping => {}
        Some(extension) if !extension.critical => {
            return fail(
                "TSA signer certificate EKU extension must be critical (RFC 3161 section 2.3)",
            );
        }
        Some(_) => {
            return fail("TSA signer certificate EKU does not contain id-kp-timeStamping");
        }
        None => {
            return fail("TSA signer certificate has no extendedKeyUsage (EKU) extension");
        }
    }
    let key_usage = cert.cert.key_usage().map_err(|error| {
        AnchorError(format!("cannot parse signer certificate keyUsage: {error}"))
    })?;
    if let Some(key_usage) = key_usage {
        if !key_usage.value.digital_signature() {
            return fail("TSA signer certificate keyUsage lacks digitalSignature");
        }
    }
    Ok(())
}

fn ca_can_sign(cert: &X509Certificate<'_>, at_unix: i64) -> AnchorResult<bool> {
    if !cert_valid_at(cert, at_unix) {
        return Ok(false);
    }
    if !cert.is_ca() {
        return Ok(false);
    }
    match cert
        .key_usage()
        .map_err(|error| AnchorError(format!("cannot parse CA keyUsage: {error}")))?
    {
        Some(key_usage) => Ok(key_usage.value.key_cert_sign()),
        None => Ok(true),
    }
}

fn validate_chain_to_anchors(
    leaf_index: usize,
    certs: &[ParsedCert<'_>],
    anchors: &[ParsedCert<'_>],
    at_unix: i64,
) -> AnchorResult<[u8; 32]> {
    let leaf = &certs[leaf_index];
    if let Some(anchor) = anchors.iter().find(|anchor| anchor.der == leaf.der) {
        return Ok(anchor.fingerprint);
    }
    let mut current_index = leaf_index;
    let mut visited = BTreeSet::new();
    visited.insert(current_index);
    for _depth in 0..MAX_CHAIN_LINKS {
        let current = &certs[current_index];
        let mut next: Option<(usize, bool)> = None;
        for (anchor_index, anchor) in anchors.iter().enumerate() {
            if anchor.subject_raw != current.issuer_raw {
                continue;
            }
            if current
                .cert
                .verify_signature(Some(anchor.cert.public_key()))
                .is_err()
            {
                continue;
            }
            if ca_can_sign(&anchor.cert, at_unix)? {
                next = Some((anchor_index, true));
                break;
            }
        }
        if next.is_none() {
            for (candidate_index, candidate) in certs.iter().enumerate() {
                if visited.contains(&candidate_index) {
                    continue;
                }
                if candidate.subject_raw != current.issuer_raw {
                    continue;
                }
                if !ca_can_sign(&candidate.cert, at_unix)? {
                    continue;
                }
                if current
                    .cert
                    .verify_signature(Some(candidate.cert.public_key()))
                    .is_ok()
                {
                    next = Some((candidate_index, false));
                    break;
                }
            }
        }
        match next {
            Some((index, true)) => return Ok(anchors[index].fingerprint),
            Some((index, false)) => {
                visited.insert(index);
                current_index = index;
            }
            None => {
                return fail(
                    "signer certificate does not chain to any pinned TSA trust certificate",
                );
            }
        }
    }
    fail("signer certificate chain exceeds the 8-link profile limit")
}

fn verify_cms_signature(
    signer: &ParsedCert<'_>,
    signature_algorithm: CmsSignatureAlgorithm,
    digest_algorithm: TimestampHash,
    message: &[u8],
    signature_bytes: &[u8],
) -> AnchorResult<()> {
    let spki = signer.cert.public_key();
    let key_oid = spki.algorithm.algorithm.to_id_string();
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.as_oid().ok())
        .map(|oid| oid.to_id_string());
    let verification: &'static dyn signature::VerificationAlgorithm = match signature_algorithm {
        CmsSignatureAlgorithm::RsaPkcs1 => {
            if key_oid != OID_RSA_ENCRYPTION {
                return fail(format!(
                    "CMS RSA signature requires an RSA signer key, signer key OID is {key_oid}"
                ));
            }
            match digest_algorithm {
                TimestampHash::Sha256 => &signature::RSA_PKCS1_2048_8192_SHA256,
                TimestampHash::Sha384 => &signature::RSA_PKCS1_2048_8192_SHA384,
                TimestampHash::Sha512 => &signature::RSA_PKCS1_2048_8192_SHA512,
            }
        }
        CmsSignatureAlgorithm::EcdsaSha256
        | CmsSignatureAlgorithm::EcdsaSha384
        | CmsSignatureAlgorithm::EcdsaSha512 => {
            if key_oid != OID_EC_PUBLIC_KEY {
                return fail(format!(
                    "CMS ECDSA signature requires an EC signer key, signer key OID is {key_oid}"
                ));
            }
            match (signature_algorithm, curve_oid.as_deref()) {
                (CmsSignatureAlgorithm::EcdsaSha256, Some(OID_CURVE_P256)) => {
                    &signature::ECDSA_P256_SHA256_ASN1
                }
                (CmsSignatureAlgorithm::EcdsaSha256, Some(OID_CURVE_P384)) => {
                    &signature::ECDSA_P384_SHA256_ASN1
                }
                (CmsSignatureAlgorithm::EcdsaSha384, Some(OID_CURVE_P256)) => {
                    &signature::ECDSA_P256_SHA384_ASN1
                }
                (CmsSignatureAlgorithm::EcdsaSha384, Some(OID_CURVE_P384)) => {
                    &signature::ECDSA_P384_SHA384_ASN1
                }
                (CmsSignatureAlgorithm::EcdsaSha512, _) => {
                    return fail("ECDSA with SHA-512 is not supported by this profile");
                }
                _ => {
                    return fail(
                        "unsupported ECDSA curve/hash combination for CMS signer certificate",
                    );
                }
            }
        }
    };
    signature::UnparsedPublicKey::new(verification, spki.subject_public_key.data.as_ref())
        .verify(message, signature_bytes)
        .map_err(|_| {
            AnchorError("CMS signature verification failed over SignedAttributes".to_string())
        })
}

fn verify_token_parts(
    parts: &TokenParts<'_>,
    anchors_der: &[Vec<u8>],
    options: &TimestampVerifyOptions<'_>,
) -> AnchorResult<VerifiedTimestamp> {
    if anchors_der.is_empty() {
        return fail("at least one pinned TSA trust certificate is required");
    }
    let anchors = anchors_der
        .iter()
        .map(|der| ParsedCert::parse(der.as_slice()))
        .collect::<AnchorResult<Vec<_>>>()?;
    let signer = &parts.certs[parts.signer_index];

    check_tsa_leaf_authorization(signer, parts.info.gen_time_unix)?;

    let expected_message_digest = parts.digest_algorithm.digest(parts.econtent);
    if parts.signed_attrs.message_digest != expected_message_digest {
        return fail("SignedAttributes messageDigest does not match the digest of TSTInfo content");
    }

    verify_cms_signature(
        signer,
        parts.signature_algorithm,
        parts.digest_algorithm,
        &parts.signed_attrs.der,
        &parts.signature,
    )?;

    let root_fingerprint = validate_chain_to_anchors(
        parts.signer_index,
        &parts.certs,
        &anchors,
        parts.info.gen_time_unix,
    )?;

    if let Some(now_unix) = options.now_unix {
        let latest = now_unix.saturating_add(options.max_future_skew_secs);
        if parts.info.gen_time_unix > latest {
            return fail(format!(
                "TSTInfo genTime {} is in the future relative to verification time {} (skew allowance {}s)",
                parts.info.gen_time_unix, now_unix, options.max_future_skew_secs
            ));
        }
    }
    if let Some(expected_imprint) = options.expected_imprint {
        if parts.imprint_bytes.as_slice() != expected_imprint {
            return fail(format!(
                "TSTInfo messageImprint {} does not match the expected imprint {}",
                hex::encode(&parts.imprint_bytes),
                hex::encode(expected_imprint)
            ));
        }
    }
    if let Some(expected_nonce) = options.expected_nonce {
        match parts.nonce_bytes.as_deref() {
            Some(actual) if actual == expected_nonce => {}
            Some(actual) => {
                return fail(format!(
                    "TSTInfo nonce {} does not match expected nonce {}",
                    hex::encode(actual),
                    hex::encode(expected_nonce)
                ));
            }
            None => return fail("TSTInfo has no nonce but an expected nonce was supplied"),
        }
    }
    if let Some(expected_policy) = options.expected_policy_oid {
        if parts.info.policy_oid != expected_policy {
            return fail(format!(
                "TSTInfo policy {} does not match expected policy {expected_policy}",
                parts.info.policy_oid
            ));
        }
    }

    let mut checks = vec![
        "strict DER framing and no trailing bytes".to_string(),
        "CMS ContentInfo/SignedData/TSTInfo structure and single signer".to_string(),
        "SignerInfo digest algorithm listed in SignedData.digestAlgorithms".to_string(),
        "SignedAttributes DER ordering, contentType=id-ct-TSTInfo, messageDigest".to_string(),
        "SignedAttributes messageDigest equals digest of TSTInfo content".to_string(),
        "CMS signature verified over DER SET OF SignedAttributes".to_string(),
        "TSA signer certificate validity checked at TSTInfo genTime".to_string(),
        "TSA signer certificate has critical id-kp-timeStamping EKU".to_string(),
        "TSA signer certificate keyUsage allows digitalSignature when present".to_string(),
        "signer certificate chains to a caller-pinned TSA trust certificate".to_string(),
    ];
    if options.expected_imprint.is_some() {
        checks.push("TSTInfo message imprint equals expected checkpoint/imprint".to_string());
    }
    if options.expected_nonce.is_some() {
        checks.push("TSTInfo nonce equals expected nonce".to_string());
    }
    if options.expected_policy_oid.is_some() {
        checks.push("TSTInfo policy equals expected policy".to_string());
    }
    if options.now_unix.is_some() {
        checks.push(format!(
            "TSTInfo genTime is not more than {}s after verification time",
            options.max_future_skew_secs
        ));
    }

    Ok(VerifiedTimestamp {
        verified: true,
        profile: RFC3161_PROFILE.to_string(),
        tst_info: parts.info.clone(),
        signer_cert_sha256: hex::encode(signer.fingerprint),
        signer_subject: signer.subject_text.clone(),
        signer_issuer: signer.issuer_text.clone(),
        root_cert_sha256: hex::encode(root_fingerprint),
        digest_algorithm: parts.digest_algorithm.oid().to_string(),
        signature_algorithm: parts.signature_algorithm.name().to_string(),
        signed_attrs_sha256: hex::encode(sha256(&parts.signed_attrs.der)),
        checks,
    })
}

/// Verify a bare DER `TimeStampToken` offline against caller-pinned TSA
/// certificates and optional expected imprint/nonce/policy.
pub fn verify_timestamp_token(
    token_der: &[u8],
    trust_anchors_der: &[Vec<u8>],
    options: &TimestampVerifyOptions<'_>,
) -> AnchorResult<VerifiedTimestamp> {
    let parts = parse_token_parts(token_der)?;
    verify_token_parts(&parts, trust_anchors_der, options)
}

/// Verify either a DER `TimeStampResp` (status must be granted or
/// grantedWithMods and carry a token) or a bare DER `TimeStampToken`.
pub fn verify_timestamp_artifact(
    artifact_der: &[u8],
    trust_anchors_der: &[Vec<u8>],
    options: &TimestampVerifyOptions<'_>,
) -> AnchorResult<VerifiedTimestamp> {
    let outer = parse_single(artifact_der, 0x30, "timestamp artifact")?;
    let reader = DerReader::new(outer.content);
    match reader.peek_tag() {
        Some(0x06) => verify_timestamp_token(artifact_der, trust_anchors_der, options),
        Some(0x30) => {
            let response = parse_timestamp_response(artifact_der)?;
            if response.status != 0 && response.status != 1 {
                return fail(format!(
                    "TimeStampResp status is {} ({}), not granted",
                    response.status, response.status_label
                ));
            }
            if !response.has_token {
                return fail("TimeStampResp is granted but carries no TimeStampToken");
            }
            let mut token_reader = DerReader::new(outer.content);
            let _status = token_reader.read_expected(0x30, "TimeStampResp status")?;
            verify_timestamp_token(token_reader.remaining(), trust_anchors_der, options)
        }
        Some(other) => fail(format!(
            "timestamp artifact: expected TimeStampResp or ContentInfo, got tag 0x{other:02x}"
        )),
        None => fail("timestamp artifact: empty outer SEQUENCE"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        date_time_ymd, BasicConstraints, CertificateParams, CustomExtension, DnType, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, SigningKey as _, PKCS_ECDSA_P256_SHA256,
    };

    const GEN_TIME: i64 = 1_780_315_200; // 2026-06-01T12:00:00Z
    const NOW_TIME: i64 = 1_798_416_000; // 2026-12-28T00:00:00Z

    fn make_digests(count: usize) -> Vec<[u8; 32]> {
        (0..count)
            .map(|index| sha256(format!("receipt-{index}").as_bytes()))
            .collect()
    }

    fn assert_rejected<T: fmt::Debug>(result: AnchorResult<T>, needle: &str) {
        let error = result.expect_err("expected rejection");
        assert!(
            error.to_string().contains(needle),
            "expected error containing {needle:?}, got {error}"
        );
    }

    #[test]
    fn merkle_roots_match_an_independent_vector() {
        // Computed independently with Python hashlib: RFC 6962 leaf/node
        // domain separation over SHA-256("receipt-i").
        let digests = make_digests(5);
        let expected = [
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "a453a03021b082d37525c6b17558a445c662485581334dcd9e14e16a7a6101d3",
            "36c933ef15dc0852c9b5c1b43a1e433df6048cb213e0bc5e324a3c2a08576bcd",
            "65226fd81efc5ae739565c286a478d929882f4614185f182ce3dae19726c5ac6",
            "1614edb40b15f33f90778340bd9eb5e3e65b95fab8a15b972a16b3490008295a",
            "7aac09c44f99e15534caea5506ca78b8edbe150c60303dd758be6f7b77a0cad8",
        ];
        for size in 0..=digests.len() {
            assert_eq!(
                hex::encode(merkle_root(&digests[..size])),
                expected[size],
                "root mismatch at size {size}"
            );
        }
        assert_eq!(
            hex::encode(leaf_hash(&digests[0])),
            "a453a03021b082d37525c6b17558a445c662485581334dcd9e14e16a7a6101d3"
        );
    }

    #[test]
    fn merkle_roots_and_consistency_proofs_interoperate_with_qat_witness() {
        use qat_witness::merkle as witness;

        let digests = make_digests(11);
        let witness_leaves: Vec<[u8; 32]> = digests.iter().map(leaf_hash).collect();
        for size in 1..=digests.len() {
            assert_eq!(
                witness::root(&witness_leaves[..size]),
                merkle_root(&digests[..size]),
                "root divergence with qat-witness at size {size}"
            );
        }
        for new_size in 2..=digests.len() {
            for old_size in 1..=new_size {
                let old_root = merkle_root(&digests[..old_size]);
                let new_root = merkle_root(&digests[..new_size]);
                let ours = consistency_proof(&digests[..new_size], old_size as u64).unwrap();
                witness::verify_consistency(
                    old_size as u64,
                    new_size as u64,
                    &witness::root(&witness_leaves[..old_size]),
                    &witness::root(&witness_leaves[..new_size]),
                    &ours,
                )
                .unwrap_or_else(|error| {
                    panic!("qat-witness rejected our proof {old_size}->{new_size}: {error}")
                });

                let theirs = witness::consistency_proof(&witness_leaves[..new_size], old_size);
                verify_consistency_proof(
                    old_size as u64,
                    new_size as u64,
                    &old_root,
                    &new_root,
                    &theirs,
                )
                .unwrap_or_else(|error| {
                    panic!("we rejected qat-witness proof {old_size}->{new_size}: {error}")
                });
            }
        }
    }

    #[test]
    fn inclusion_proofs_roundtrip_for_every_leaf_and_detect_tampering() {
        let all = make_digests(17);
        for size in 1..=all.len() {
            let digests = &all[..size];
            let root = merkle_root(digests);
            for index in 0..size {
                let path = inclusion_audit_path(digests, index as u64).unwrap();
                verify_inclusion_proof(size as u64, index as u64, &digests[index], &path, &root)
                    .unwrap_or_else(|error| panic!("size {size} index {index}: {error}"));
            }
        }

        let digests = make_digests(7);
        let root = merkle_root(&digests);
        let index = 3usize;
        let path = inclusion_audit_path(&digests, index as u64).unwrap();
        verify_inclusion_proof(7, index as u64, &digests[index], &path, &root).unwrap();

        let mut wrong_root = root;
        wrong_root[0] ^= 0x01;
        assert_rejected(
            verify_inclusion_proof(7, index as u64, &digests[index], &path, &wrong_root),
            "does not match expected root",
        );
        let root8 = merkle_root(&all[..8]);
        let root6 = merkle_root(&all[..6]);
        assert_rejected(
            verify_inclusion_proof(8, index as u64, &digests[index], &path, &root8),
            "inclusion proof rejected",
        );
        assert_rejected(
            verify_inclusion_proof(6, index as u64, &digests[index], &path, &root6),
            "inclusion proof rejected",
        );
        assert_rejected(
            verify_inclusion_proof(7, 7, &digests[index], &path, &root),
            "outside tree size",
        );
        assert_rejected(
            verify_inclusion_proof(0, 0, &digests[index], &path, &root),
            "tree size is zero",
        );

        let mut wrong_leaf = digests[index];
        wrong_leaf[31] ^= 0x01;
        assert_rejected(
            verify_inclusion_proof(7, index as u64, &wrong_leaf, &path, &root),
            "does not match expected root",
        );
        let other_path = inclusion_audit_path(&digests, 4).unwrap();
        assert_rejected(
            verify_inclusion_proof(7, index as u64, &digests[index], &other_path, &root),
            "inclusion proof rejected",
        );
        let mut short = path.clone();
        short.pop();
        assert_rejected(
            verify_inclusion_proof(7, index as u64, &digests[index], &short, &root),
            "shorter than the tree",
        );
        let mut long = path.clone();
        long.push([0x42; 32]);
        assert_rejected(
            verify_inclusion_proof(7, index as u64, &digests[index], &long, &root),
            "longer than the tree",
        );
        let mut swapped = path.clone();
        swapped[0][0] ^= 0xff;
        assert_rejected(
            verify_inclusion_proof(7, index as u64, &digests[index], &swapped, &root),
            "does not match expected root",
        );
        assert_rejected(inclusion_audit_path(&digests, 7), "outside tree size");
        assert_rejected(inclusion_audit_path(&[], 0), "empty tree");
    }

    #[test]
    fn consistency_proofs_roundtrip_for_all_size_pairs_and_reject_forked_history() {
        let all = make_digests(17);
        for new_size in 0..=all.len() {
            let new_leaves = &all[..new_size];
            let new_root = merkle_root(new_leaves);
            for old_size in 0..=new_size {
                let old_root = merkle_root(&all[..old_size]);
                let proof = consistency_proof(new_leaves, old_size as u64).unwrap();
                verify_consistency_proof(
                    old_size as u64,
                    new_size as u64,
                    &old_root,
                    &new_root,
                    &proof,
                )
                .unwrap_or_else(|error| panic!("old {old_size} new {new_size}: {error}"));
            }
        }

        let digests = &all[..8];
        let old_size = 4usize;
        let old_root = merkle_root(&digests[..old_size]);
        let new_root = merkle_root(digests);
        let proof = consistency_proof(digests, old_size as u64).unwrap();
        verify_consistency_proof(4, 8, &old_root, &new_root, &proof).unwrap();

        let mut wrong_old_root = old_root;
        wrong_old_root[0] ^= 1;
        assert_rejected(
            verify_consistency_proof(4, 8, &wrong_old_root, &new_root, &proof),
            "inconsistent history or wrong root",
        );
        let mut wrong_new_root = new_root;
        wrong_new_root[0] ^= 1;
        assert_rejected(
            verify_consistency_proof(4, 8, &old_root, &wrong_new_root, &proof),
            "inconsistent history or wrong root",
        );
        assert_rejected(
            verify_consistency_proof(9, 8, &old_root, &new_root, &proof),
            "larger than new size",
        );
        assert_rejected(
            verify_consistency_proof(4, 8, &old_root, &new_root, &[]),
            "proof is too short",
        );
        let mut short = proof.clone();
        short.pop();
        assert_rejected(
            verify_consistency_proof(4, 8, &old_root, &new_root, &short),
            "proof is too short",
        );
        let mut long = proof.clone();
        long.push([0x99; 32]);
        assert_rejected(
            verify_consistency_proof(4, 8, &old_root, &new_root, &long),
            "proof is too long",
        );
        let mut mutated = proof.clone();
        mutated[0][7] ^= 0x40;
        assert_rejected(
            verify_consistency_proof(4, 8, &old_root, &new_root, &mutated),
            "inconsistent history or wrong root",
        );
        assert_rejected(
            verify_consistency_proof(8, 8, &old_root, &new_root, &[]),
            "equal-size roots differ",
        );
        assert_rejected(
            verify_consistency_proof(8, 8, &new_root, &new_root, &proof),
            "equal sizes require an empty proof",
        );
        assert_rejected(
            verify_consistency_proof(
                0,
                8,
                &hex::decode("00".repeat(32)).unwrap().try_into().unwrap(),
                &new_root,
                &[],
            ),
            "size-zero old root",
        );
        let empty = empty_root();
        assert_rejected(
            verify_consistency_proof(0, 8, &empty, &new_root, &[[0u8; 32]]),
            "proof must be empty",
        );
        let mut forked = all[..8].to_vec();
        forked[1][0] ^= 0x01;
        let forked_old_root = merkle_root(&forked[..old_size]);
        assert_ne!(forked_old_root, old_root);
        assert_rejected(
            verify_consistency_proof(4, 8, &forked_old_root, &new_root, &proof),
            "inconsistent history or wrong root",
        );
    }

    #[test]
    fn checkpoints_and_proof_documents_are_deterministic_and_pin_bound() {
        let digests = make_digests(5);
        let first = build_checkpoint(&digests, "digest-list/1", None);
        let second = build_checkpoint(&digests, "digest-list/1", None);
        assert_eq!(first, second);
        assert_eq!(
            serde_json::to_string_pretty(&first).unwrap(),
            serde_json::to_string_pretty(&second).unwrap()
        );
        check_checkpoint_against_digests(&first, &digests).unwrap();
        validate_checkpoint_shape(&first).unwrap();

        let reordered = [digests[1], digests[0], digests[2], digests[3], digests[4]];
        let reordered_cp = build_checkpoint(&reordered, "digest-list/1", None);
        assert_ne!(first.root, reordered_cp.root);
        assert_ne!(first.digests_sha256, reordered_cp.digests_sha256);

        let mut wrong_digest = digests.clone();
        wrong_digest[2][0] ^= 0x01;
        assert_rejected(
            check_checkpoint_against_digests(&first, &wrong_digest),
            "does not match digests root",
        );
        let mut wrong_size = first.clone();
        wrong_size.tree_size = 6;
        assert_rejected(
            check_checkpoint_against_digests(&wrong_size, &digests),
            "tree_size",
        );
        let mut wrong_commitment = first.clone();
        wrong_commitment.digests_sha256 = "00".repeat(32);
        assert_rejected(
            check_checkpoint_against_digests(&wrong_commitment, &digests),
            "digests_sha256",
        );

        let inclusion = make_inclusion_document(&digests, 2, &first).unwrap();
        verify_inclusion_document(&inclusion, Some(&first), None, Some(5)).unwrap();
        let mut tampered_index = inclusion.clone();
        tampered_index.leaf_index = 3;
        assert_rejected(
            verify_inclusion_document(&tampered_index, Some(&first), None, None),
            "inclusion proof rejected",
        );
        let mut tampered_hash = inclusion.clone();
        tampered_hash.leaf_hash = "11".repeat(32);
        assert_rejected(
            verify_inclusion_document(&tampered_hash, None, None, None),
            "leaf_hash does not match leaf_digest",
        );
        let mut wrong_cp = first.clone();
        wrong_cp.source = "different-source/1".to_string();
        assert_rejected(
            verify_inclusion_document(&inclusion, Some(&wrong_cp), None, None),
            "checkpoint_sha256 does not match",
        );
        let wrong_root = [0x55u8; 32];
        assert_rejected(
            verify_inclusion_document(&inclusion, None, Some(&wrong_root), None),
            "does not match pinned root",
        );
        assert_rejected(
            verify_inclusion_document(&inclusion, Some(&first), None, Some(4)),
            "does not match pinned tree size",
        );

        let old_cp = build_checkpoint(&digests[..2], "derived-prefix/1", None);
        let consistency = make_consistency_document(&digests, 2, &old_cp, &first).unwrap();
        verify_consistency_document(&consistency, Some(&old_cp), Some(&first)).unwrap();
        let mut tampered_consistency = consistency.clone();
        tampered_consistency.old_root = "22".repeat(32);
        assert_rejected(
            verify_consistency_document(&tampered_consistency, None, None),
            "consistency proof rejected",
        );
        let other_old_cp = build_checkpoint(&digests[..3], "derived-prefix/1", None);
        assert_rejected(
            verify_consistency_document(&consistency, Some(&other_old_cp), None),
            "old tree size",
        );
    }

    #[test]
    fn digest_sources_include_verified_sijill_proofs_and_reject_tampered_ones() {
        let proof_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/aegis-demo/allowed.qat-proof");
        let source = load_digest_source(&proof_path).unwrap();
        assert_eq!(source.source, "qat-sijill/1");
        assert_eq!(source.digests.len(), 4);
        assert!(source.source_head.is_some());
        let checkpoint = build_checkpoint(
            &source.digests,
            &source.source,
            source.source_head.as_deref(),
        );
        check_checkpoint_against_digests(&checkpoint, &source.digests).unwrap();
        assert_eq!(
            checkpoint.digests_sha256,
            hex::encode(digests_commitment(&source.digests))
        );

        let raw = fs::read_to_string(&proof_path).unwrap();
        let mut tampered = raw.clone();
        let marker = "533117f079c85acc";
        tampered = tampered.replacen(marker, "433117f079c85acc", 1);
        assert_ne!(tampered, raw);
        assert_rejected(
            load_digest_source_bytes(tampered.as_bytes()),
            "Sijill proof failed verification",
        );

        let array = serde_json::to_vec(&json!({
            "digests": source.digests.iter().map(hex::encode).collect::<Vec<_>>()
        }))
        .unwrap();
        let from_array = load_digest_source_bytes(&array).unwrap();
        assert_eq!(from_array.digests, source.digests);
        assert_eq!(from_array.source, "digest-list/1");

        let mut text = String::new();
        for digest in &source.digests {
            text.push_str(&hex::encode(digest));
            text.push('\n');
        }
        let from_text = load_digest_source_bytes(text.as_bytes()).unwrap();
        assert_eq!(from_text.digests, source.digests);
        assert_rejected(load_digest_source_bytes(b"not-a-digest\n"), "64-character");
    }

    #[test]
    fn timestamp_requests_roundtrip_and_fail_closed_on_bad_der() {
        let imprint = sha256(b"checkpoint bytes");
        let request =
            build_timestamp_request_sha256(&imprint, Some(42), Some("1.2.3.4.5"), true).unwrap();
        let parsed = parse_timestamp_request(&request).unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.message_imprint.hash_algorithm, TimestampHash::Sha256);
        assert_eq!(parsed.message_imprint.hashed_message, hex::encode(imprint));
        assert_eq!(parsed.req_policy_oid.as_deref(), Some("1.2.3.4.5"));
        assert_eq!(parsed.nonce.as_deref(), Some("2a"));
        assert!(parsed.cert_req);

        let minimal = build_timestamp_request_sha256(&imprint, None, None, false).unwrap();
        let parsed_minimal = parse_timestamp_request(&minimal).unwrap();
        assert!(parsed_minimal.req_policy_oid.is_none());
        assert!(parsed_minimal.nonce.is_none());
        assert!(!parsed_minimal.cert_req);

        let mut trailing = request.clone();
        trailing.push(0);
        assert_rejected(parse_timestamp_request(&trailing), "trailing byte");
        assert_rejected(
            parse_timestamp_request(&request[..request.len() - 1]),
            "truncated",
        );
        assert_rejected(
            build_timestamp_request_sha256(&imprint[..31], None, None, false),
            "must be 32 bytes",
        );
        assert_rejected(
            build_timestamp_request_sha256(&imprint, None, Some("not-an-oid"), false),
            "OID",
        );
    }

    // --- generated-key RFC 3161 fixtures ----------------------------------

    #[derive(Clone, Copy)]
    enum EkuMode {
        Critical,
        NonCritical,
        Missing,
        WrongPurpose,
    }

    struct TestPki {
        key: KeyPair,
        leaf_cert_der: Vec<u8>,
        chain_der: Vec<Vec<u8>>,
        anchors_der: Vec<Vec<u8>>,
        issuer_raw: Vec<u8>,
        serial_raw: Vec<u8>,
    }

    fn eku_extension(mode: EkuMode) -> Vec<CustomExtension> {
        let oid = &[2, 5, 29, 37];
        // id-kp-timeStamping 1.3.6.1.5.5.7.3.8, wrapped in SEQUENCE OF OID.
        let timestamping = vec![
            0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08,
        ];
        // id-kp-serverAuth 1.3.6.1.5.5.7.3.1.
        let server_auth = vec![
            0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
        ];
        match mode {
            EkuMode::Missing => Vec::new(),
            EkuMode::Critical | EkuMode::NonCritical => {
                let mut extension = CustomExtension::from_oid_content(oid, timestamping);
                extension.set_criticality(matches!(mode, EkuMode::Critical));
                vec![extension]
            }
            EkuMode::WrongPurpose => {
                let mut extension = CustomExtension::from_oid_content(oid, server_auth);
                extension.set_criticality(true);
                vec![extension]
            }
        }
    }

    fn test_pki(ca_signed: bool, eku: EkuMode, not_after: (i32, u8, u8)) -> TestPki {
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "QAT Test TSA");
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = Vec::new();
        leaf_params.custom_extensions = eku_extension(eku);
        leaf_params.not_before = date_time_ymd(2025, 1, 1);
        leaf_params.not_after = date_time_ymd(not_after.0, not_after.1, not_after.2);

        let (leaf_cert_der, chain_der, anchors_der) = if ca_signed {
            let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
            ca_params
                .distinguished_name
                .push(DnType::CommonName, "QAT Test TSA Root CA");
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            ca_params.not_before = date_time_ymd(2025, 1, 1);
            ca_params.not_after = date_time_ymd(2027, 1, 1);
            let ca_cert = ca_params.clone().self_signed(&ca_key).unwrap();
            let issuer = Issuer::new(ca_params, ca_key);
            let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
            let leaf_der = leaf_cert.der().to_vec();
            let ca_der = ca_cert.der().to_vec();
            (
                leaf_der.clone(),
                vec![leaf_der, ca_der.clone()],
                vec![ca_der],
            )
        } else {
            let leaf_cert = leaf_params.self_signed(&leaf_key).unwrap();
            let leaf_der = leaf_cert.der().to_vec();
            (leaf_der.clone(), vec![leaf_der.clone()], vec![leaf_der])
        };

        let (_, parsed_leaf) = X509Certificate::from_der(&leaf_cert_der).unwrap();
        let issuer_raw = parsed_leaf.issuer().as_raw().to_vec();
        let serial_raw = parsed_leaf.raw_serial().to_vec();
        TestPki {
            key: leaf_key,
            leaf_cert_der,
            chain_der,
            anchors_der,
            issuer_raw,
            serial_raw,
        }
    }

    struct TokenSpec<'a> {
        policy: &'a str,
        gen_time_unix: i64,
        nonce: Option<u64>,
        imprint: &'a [u8],
        tamper_signature: bool,
        tamper_leaf_certificate: bool,
    }

    fn build_test_token(pki: &TestPki, spec: &TokenSpec<'_>) -> Vec<u8> {
        let mut tst_fields = vec![
            der_integer_nonnegative(&[1]),
            der_oid(spec.policy).unwrap(),
            build_message_imprint_der(TimestampHash::Sha256, spec.imprint).unwrap(),
            der_integer_nonnegative(&[0x2a]),
            der_generalized_time(spec.gen_time_unix),
        ];
        if let Some(nonce) = spec.nonce {
            tst_fields.push(der_integer_nonnegative(&integer_from_u64(nonce)));
        }
        let tst_info = der_sequence(&tst_fields);

        let content_type_attr = der_sequence(&[
            der_oid(OID_CONTENT_TYPE).unwrap(),
            der_set(&[der_oid(OID_TST_INFO).unwrap()]),
        ]);
        let message_digest_attr = der_sequence(&[
            der_oid(OID_MESSAGE_DIGEST).unwrap(),
            der_set(&[der_octet_string(&sha256(&tst_info))]),
        ]);
        let signed_attrs_set = der_set(&[content_type_attr, message_digest_attr]);
        let mut signed_attrs_implicit = signed_attrs_set.clone();
        signed_attrs_implicit[0] = 0xa0;

        let mut signature = pki.key.sign(&signed_attrs_set).unwrap();
        if spec.tamper_signature {
            let last = signature.len() - 1;
            signature[last] ^= 0x01;
        }

        let mut sid_body = pki.issuer_raw.clone();
        sid_body.extend_from_slice(&der_integer_nonnegative(&pki.serial_raw));
        let sid = der_tlv(0x30, &sid_body);
        let digest_alg = der_sequence(&[der_oid(OID_SHA256).unwrap(), der_tlv(0x05, &[])]);
        let signature_alg = der_sequence(&[der_oid(OID_ECDSA_WITH_SHA256).unwrap()]);
        let signer_info = der_sequence(&[
            der_integer_nonnegative(&[1]),
            sid,
            digest_alg.clone(),
            signed_attrs_implicit,
            signature_alg,
            der_octet_string(&signature),
        ]);

        let digest_algorithms = der_set(&[digest_alg]);
        let encap_info = der_sequence(&[
            der_oid(OID_TST_INFO).unwrap(),
            der_tlv(0xa0, &der_octet_string(&tst_info)),
        ]);
        let mut certs_body = Vec::new();
        let mut chain = pki.chain_der.clone();
        if spec.tamper_leaf_certificate {
            // Flip the final signature byte of the embedded leaf certificate.
            // Issuer/serial (and therefore SignerInfo matching) stay intact,
            // but the CA signature over the leaf must fail.
            let last = chain[0].len() - 1;
            chain[0][last] ^= 0x01;
        }
        for cert in &chain {
            certs_body.extend_from_slice(cert);
        }
        let certificates = der_tlv(0xa0, &certs_body);
        let signer_infos = der_tlv(0x31, &signer_info);
        let signed_data = der_sequence(&[
            der_integer_nonnegative(&[3]),
            digest_algorithms,
            encap_info,
            certificates,
            signer_infos,
        ]);
        der_sequence(&[
            der_oid(OID_SIGNED_DATA).unwrap(),
            der_tlv(0xa0, &signed_data),
        ])
    }

    fn wrap_timestamp_response(status: u64, token: Option<&[u8]>) -> Vec<u8> {
        let mut fields = vec![der_sequence(&[der_integer_nonnegative(
            &status.to_be_bytes(),
        )])];
        if let Some(token) = token {
            fields.push(token.to_vec());
        }
        der_sequence(&fields)
    }

    fn default_token_spec(imprint: &[u8]) -> TokenSpec<'_> {
        TokenSpec {
            policy: "1.2.3.4.5",
            gen_time_unix: GEN_TIME,
            nonce: Some(42),
            imprint,
            tamper_signature: false,
            tamper_leaf_certificate: false,
        }
    }

    fn default_options(imprint: &[u8]) -> TimestampVerifyOptions<'_> {
        TimestampVerifyOptions {
            expected_imprint: Some(imprint),
            expected_nonce: Some(&[42]),
            expected_policy_oid: Some("1.2.3.4.5"),
            now_unix: Some(NOW_TIME),
            max_future_skew_secs: 300,
        }
    }

    #[test]
    fn rfc3161_generated_tokens_verify_with_ca_chain_and_self_signed_pin() {
        let imprint = sha256(b"checkpoint bytes");
        let options = default_options(&imprint);
        let spec = default_token_spec(&imprint);

        for ca_signed in [true, false] {
            let pki = test_pki(ca_signed, EkuMode::Critical, (2027, 1, 1));
            let token = build_test_token(&pki, &spec);
            let response = wrap_timestamp_response(0, Some(&token));

            let verified =
                verify_timestamp_artifact(&response, &pki.anchors_der, &options).unwrap();
            assert!(verified.verified);
            assert_eq!(verified.tst_info.version, 1);
            assert_eq!(verified.tst_info.policy_oid, "1.2.3.4.5");
            assert_eq!(verified.tst_info.gen_time_unix, GEN_TIME);
            assert_eq!(verified.tst_info.gen_time, "2026-06-01T12:00:00Z");
            assert_eq!(
                verified.tst_info.message_imprint.hashed_message,
                hex::encode(imprint)
            );
            assert_eq!(verified.tst_info.nonce.as_deref(), Some("2a"));
            assert_eq!(
                verified.signer_cert_sha256,
                hex::encode(sha256(&pki.leaf_cert_der))
            );
            assert_eq!(
                verified.root_cert_sha256,
                hex::encode(sha256(&pki.anchors_der[0]))
            );
            assert_eq!(verified.signature_algorithm, "ecdsa-with-SHA256");

            // Bare ContentInfo tokens are accepted as well as TimeStampResp.
            verify_timestamp_token(&token, &pki.anchors_der, &options).unwrap();

            let inspected = parse_timestamp_artifact(&response).unwrap();
            let text = serde_json::to_string(&inspected).unwrap();
            assert!(text.contains("\"structure_only\":true"));
            match inspected {
                TimestampArtifact::Response(response) => {
                    assert_eq!(response.status, 0);
                    assert_eq!(response.status_label, "granted");
                    assert!(response.token.unwrap().structure_only);
                }
                other => panic!("expected response, got {other:?}"),
            }
            let bare_inspected = parse_timestamp_artifact(&token).unwrap();
            assert!(matches!(
                bare_inspected,
                TimestampArtifact::Token(ParsedTimestampToken {
                    structure_only: true,
                    ..
                })
            ));
        }
    }

    #[test]
    fn rfc3161_rejects_tampered_token_signature_content_and_trailing_bytes() {
        let imprint = sha256(b"checkpoint bytes");
        let options = default_options(&imprint);
        let pki = test_pki(true, EkuMode::Critical, (2027, 1, 1));
        let spec = default_token_spec(&imprint);
        let token = build_test_token(&pki, &spec);

        let bad_sig_spec = TokenSpec {
            tamper_signature: true,
            ..default_token_spec(&imprint)
        };
        let bad_sig_token = build_test_token(&pki, &bad_sig_spec);
        assert_rejected(
            verify_timestamp_token(&bad_sig_token, &pki.anchors_der, &options),
            "CMS signature verification failed",
        );

        // Change one digit of genTime inside the signed TSTInfo. The DER and
        // TSTInfo still parse, but SignedAttributes.messageDigest no longer
        // matches the encapsulated content.
        let needle = b"20260601120000Z";
        let position = token
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("test TSTInfo must contain genTime");
        let mut tampered_content = token.clone();
        tampered_content[position + 13] = b'1';
        assert_rejected(
            verify_timestamp_token(&tampered_content, &pki.anchors_der, &options),
            "messageDigest does not match",
        );

        let mut trailing = token.clone();
        trailing.push(0x00);
        assert_rejected(
            verify_timestamp_token(&trailing, &pki.anchors_der, &options),
            "trailing byte",
        );
        let mut truncated = token.clone();
        truncated.pop();
        assert_rejected(
            verify_timestamp_token(&truncated, &pki.anchors_der, &options),
            "truncated",
        );
        // Structural inspection succeeds for a genuine token but never claims
        // verification; a tampered signature still parses structurally.
        let inspected = parse_timestamp_token(&bad_sig_token).unwrap();
        assert!(inspected.structure_only);
        let json = serde_json::to_value(&inspected).unwrap();
        assert!(json.get("verified").is_none());
        assert!(json.get("structure_only").unwrap().as_bool().unwrap());
    }

    #[test]
    fn rfc3161_rejects_wrong_imprint_nonce_policy_future_time_and_non_granted_response() {
        let imprint = sha256(b"checkpoint bytes");
        let pki = test_pki(false, EkuMode::Critical, (2027, 1, 1));
        let token = build_test_token(&pki, &default_token_spec(&imprint));
        let response = wrap_timestamp_response(0, Some(&token));
        let anchors = &pki.anchors_der;

        let mut wrong_imprint = imprint;
        wrong_imprint[0] ^= 0x01;
        let options = default_options(&wrong_imprint);
        assert_rejected(
            verify_timestamp_artifact(&response, anchors, &options),
            "does not match the expected imprint",
        );

        let options = TimestampVerifyOptions {
            expected_nonce: Some(&[43]),
            ..default_options(&imprint)
        };
        assert_rejected(
            verify_timestamp_artifact(&response, anchors, &options),
            "does not match expected nonce",
        );
        let no_nonce_spec = TokenSpec {
            nonce: None,
            ..default_token_spec(&imprint)
        };
        let no_nonce_token = build_test_token(&pki, &no_nonce_spec);
        assert_rejected(
            verify_timestamp_token(&no_nonce_token, anchors, &default_options(&imprint)),
            "has no nonce",
        );

        let options = TimestampVerifyOptions {
            expected_policy_oid: Some("1.2.3.4.99"),
            ..default_options(&imprint)
        };
        assert_rejected(
            verify_timestamp_artifact(&response, anchors, &options),
            "does not match expected policy",
        );

        let options = TimestampVerifyOptions {
            now_unix: Some(GEN_TIME - 1000),
            ..default_options(&imprint)
        };
        assert_rejected(
            verify_timestamp_artifact(&response, anchors, &options),
            "is in the future",
        );

        let rejected = wrap_timestamp_response(2, Some(&token));
        assert_rejected(
            verify_timestamp_artifact(&rejected, anchors, &default_options(&imprint)),
            "not granted",
        );
        let granted_without_token = wrap_timestamp_response(0, None);
        assert_rejected(
            verify_timestamp_artifact(&granted_without_token, anchors, &default_options(&imprint)),
            "carries no TimeStampToken",
        );
        let granted_without_token_inspect =
            parse_timestamp_response(&granted_without_token).unwrap();
        assert_eq!(granted_without_token_inspect.status, 0);
        assert!(!granted_without_token_inspect.has_token);
    }

    #[test]
    fn rfc3161_rejects_wrong_root_bad_eku_expired_and_tampered_ca_signed_certificate() {
        let imprint = sha256(b"checkpoint bytes");
        let spec = default_token_spec(&imprint);
        let options = default_options(&imprint);

        let good_pki = test_pki(true, EkuMode::Critical, (2027, 1, 1));
        let good_token = build_test_token(&good_pki, &spec);
        let other_pki = test_pki(true, EkuMode::Critical, (2027, 1, 1));
        assert_rejected(
            verify_timestamp_token(&good_token, &other_pki.anchors_der, &options),
            "does not chain to any pinned TSA trust certificate",
        );
        assert_rejected(
            verify_timestamp_token(&good_token, &[], &options),
            "at least one pinned TSA trust certificate",
        );

        for mode in [
            EkuMode::NonCritical,
            EkuMode::Missing,
            EkuMode::WrongPurpose,
        ] {
            let pki = test_pki(false, mode, (2027, 1, 1));
            let token = build_test_token(&pki, &spec);
            assert_rejected(
                verify_timestamp_token(&token, &pki.anchors_der, &options),
                "EKU",
            );
        }

        let expired = test_pki(false, EkuMode::Critical, (2025, 6, 1));
        let expired_token = build_test_token(&expired, &spec);
        assert_rejected(
            verify_timestamp_token(&expired_token, &expired.anchors_der, &options),
            "not valid at genTime",
        );

        let tampered_cert_spec = TokenSpec {
            tamper_leaf_certificate: true,
            ..default_token_spec(&imprint)
        };
        let tampered_cert_token = build_test_token(&good_pki, &tampered_cert_spec);
        assert_rejected(
            verify_timestamp_token(&tampered_cert_token, &good_pki.anchors_der, &options),
            "does not chain to any pinned TSA trust certificate",
        );
    }

    #[test]
    fn pem_trust_anchor_loads_and_rejects_text_outside_the_block() {
        let imprint = sha256(b"checkpoint bytes");
        let pki = test_pki(false, EkuMode::Critical, (2027, 1, 1));
        let token = build_test_token(&pki, &default_token_spec(&imprint));
        let encoded = base64::engine::general_purpose::STANDARD.encode(&pki.anchors_der[0]);
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in encoded.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");

        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("tsa.pem");
        fs::write(&good, &pem).unwrap();
        let anchors = load_cert_file(&good).unwrap();
        assert_eq!(anchors, pki.anchors_der);
        verify_timestamp_token(&token, &anchors, &default_options(&imprint)).unwrap();

        let bad = dir.path().join("bad.pem");
        fs::write(&bad, format!("unexpected\n{pem}")).unwrap();
        assert_rejected(load_cert_file(&bad), "unexpected text outside PEM");
        let unmatched = dir.path().join("unmatched.pem");
        fs::write(&unmatched, "-----BEGIN CERTIFICATE-----\nAAAA\n").unwrap();
        assert_rejected(load_cert_file(&unmatched), "unterminated PEM");
    }

    #[test]
    fn run_anchor_timestamp_handler_binds_checkpoint_and_rejects_tampered_file() {
        let imprint = sha256(b"checkpoint bytes");
        let pki = test_pki(true, EkuMode::Critical, (2027, 1, 1));
        let token = build_test_token(&pki, &default_token_spec(&imprint));
        let response = wrap_timestamp_response(0, Some(&token));
        let bad_spec = TokenSpec {
            tamper_signature: true,
            ..default_token_spec(&imprint)
        };
        let bad_token = build_test_token(&pki, &bad_spec);

        let dir = tempfile::tempdir().unwrap();
        let checkpoint = dir.path().join("checkpoint.bin");
        fs::write(&checkpoint, b"checkpoint bytes").unwrap();
        let anchor_path = dir.path().join("tsa-root.der");
        fs::write(&anchor_path, &pki.anchors_der[0]).unwrap();
        let token_path = dir.path().join("response.tsr");
        fs::write(&token_path, &response).unwrap();
        let bad_token_path = dir.path().join("response-bad.tsr");
        fs::write(&bad_token_path, &bad_token).unwrap();

        let args = AnchorArgs {
            command: AnchorCommands::VerifyTimestamp(AnchorVerifyTimestampArgs {
                token: token_path.clone(),
                tsa_roots: vec![anchor_path.clone()],
                checkpoint: Some(checkpoint.clone()),
                imprint_hex: None,
                nonce: Some(42),
                policy: Some("1.2.3.4.5".to_string()),
                now: Some(NOW_TIME),
            }),
        };
        run_anchor(&args).unwrap();

        let mut hex_args = args.clone();
        if let AnchorCommands::VerifyTimestamp(options) = &mut hex_args.command {
            options.imprint_hex = Some(hex::encode(imprint));
        }
        run_anchor(&hex_args).unwrap();

        let mut bad_imprint_args = args.clone();
        if let AnchorCommands::VerifyTimestamp(options) = &mut bad_imprint_args.command {
            options.checkpoint = None;
            options.imprint_hex = Some(hex::encode([0u8; 32]));
        }
        assert!(run_anchor(&bad_imprint_args).is_err());

        let bad_args = AnchorArgs {
            command: AnchorCommands::VerifyTimestamp(AnchorVerifyTimestampArgs {
                token: bad_token_path,
                tsa_roots: vec![anchor_path.clone()],
                checkpoint: Some(checkpoint),
                imprint_hex: None,
                nonce: Some(42),
                policy: Some("1.2.3.4.5".to_string()),
                now: Some(NOW_TIME),
            }),
        };
        assert!(run_anchor(&bad_args).is_err());

        let inspect_args = AnchorArgs {
            command: AnchorCommands::Inspect(AnchorInspectArgs { token: token_path }),
        };
        run_anchor(&inspect_args).unwrap();

        let missing_binding_args = AnchorArgs {
            command: AnchorCommands::VerifyTimestamp(AnchorVerifyTimestampArgs {
                token: dir.path().join("response.tsr"),
                tsa_roots: vec![anchor_path],
                checkpoint: None,
                imprint_hex: None,
                nonce: None,
                policy: None,
                now: Some(NOW_TIME),
            }),
        };
        assert!(run_anchor(&missing_binding_args).is_err());
    }
}
