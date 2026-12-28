//! Bulletproofs range predicates.
//!
//! A predicate `min <= v <= max` is proven with **two** single Bulletproofs
//! range proofs:
//!
//! * lower: `C_lo = C - min*B` commits to `v - min`, proven in `[0, 2^n)`.
//! * upper: `C_hi = max*B - C` commits to `max - v`, proven in `[0, 2^n)`.
//!
//! `bulletproofs` 5.0 only accepts range widths `n` in {8, 16, 32, 64}. A
//! single shifted proof with `n = bits` would leave slack when
//! `max - min < 2^n - 1` (for example a 3..10 range proven with n=8 would
//! only prove v < 259). Proving both sides in ZK closes that gap: `v >= min`
//! from the lower proof and `v <= max` from the upper proof. Requiring
//! `2^bits > max - min` keeps each shifted witness in `[0, 2^bits)`.

use bulletproofs::{BulletproofGens, PedersenGens, ProofError, RangeProof};
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use merlin::Transcript;

use crate::merkle::leaf_hash;
use crate::model::RangeItem;
use crate::util::{parse_hex, parse_hex_exact, validate_bits, validate_path};
use crate::{PassportError, Result};

pub const RANGE_TRANSCRIPT_LABEL: &[u8] = b"qat-passport/v2/range";
pub const RANGE_CONTEXT_KEY: &[u8] = b"qat-passport/v2/range-context";
pub const RANGE_PROOF_MAX_BYTES: usize = 4096;

/// The exact context string appended to the Bulletproofs Fiat-Shamir
/// transcript after the fixed label `qat-passport/v2/range`.
pub fn transcript_context(
    issuer_root_hex: &str,
    path: &str,
    min: u64,
    max: u64,
    bits: u8,
    commitment_hex: &str,
    side: &str,
) -> String {
    format!(
        "qat-passport/v2/range|issuer_root|{issuer_root_hex}|path|{path}|min|{min}|max|{max}|bits|{bits}|commitment|{commitment_hex}|side|{side}"
    )
}

pub fn make_transcript(context: &str) -> Transcript {
    let mut transcript = Transcript::new(RANGE_TRANSCRIPT_LABEL);
    transcript.append_message(RANGE_CONTEXT_KEY, context.as_bytes());
    transcript
}

#[derive(Clone, Debug)]
pub struct RangeStatement {
    pub leaf: [u8; 32],
    pub commitment_bytes: [u8; 32],
    pub commitment: CompressedRistretto,
    pub point: RistrettoPoint,
    pub commitment_hex: String,
    pub root_hex: String,
    pub bits: usize,
}

/// Validate the public statement and decode its commitment. Does not verify
/// the Bulletproofs themselves.
pub fn prepare_range_statement(root_hex: &str, item: &RangeItem) -> Result<RangeStatement> {
    validate_path(&item.path)?;
    validate_bits(item.bits)?;
    if item.min > item.max {
        return Err(PassportError::new(format!(
            "range predicate min {} exceeds max {}",
            item.min, item.max
        )));
    }
    let width = u128::from(item.max - item.min);
    let capacity = 1u128 << item.bits;
    if width >= capacity {
        return Err(PassportError::new(format!(
            "range width {width} must be smaller than 2^{}",
            item.bits
        )));
    }

    let root_bytes = parse_hex_exact::<32>(root_hex, "issuer_root")?;
    let commitment_bytes = parse_hex_exact::<32>(&item.commitment, "commitment")?;
    let commitment = CompressedRistretto(commitment_bytes);
    let point = commitment.decompress().ok_or_else(|| {
        PassportError::new("commitment is not a canonical compressed Ristretto point")
    })?;
    let commitment_hex = hex::encode(commitment_bytes);
    let leaf = leaf_hash(&item.path, "numeric_private", &commitment_bytes);
    Ok(RangeStatement {
        leaf,
        commitment_bytes,
        commitment,
        point,
        commitment_hex,
        root_hex: hex::encode(root_bytes),
        bits: item.bits as usize,
    })
}

fn decode_proof(text: &str, label: &str) -> std::result::Result<RangeProof, String> {
    let bytes = parse_hex(text).map_err(|error| format!("{label}: {error}"))?;
    if bytes.len() > RANGE_PROOF_MAX_BYTES {
        return Err(format!(
            "{label}: proof is too large ({} bytes, limit {RANGE_PROOF_MAX_BYTES})",
            bytes.len()
        ));
    }
    if bytes.len() % 32 != 0 || bytes.len() < 7 * 32 {
        return Err(format!(
            "{label}: proof length {} is not a valid Bulletproof encoding",
            bytes.len()
        ));
    }
    RangeProof::from_bytes(&bytes).map_err(|error| format!("{label}: {error:?}"))
}

#[cfg(feature = "native")]
#[allow(clippy::too_many_arguments)]
fn verify_single_proof(
    proof: &RangeProof,
    bp_gens: &BulletproofGens,
    pc_gens: &PedersenGens,
    transcript: &mut Transcript,
    commitment: &CompressedRistretto,
    bits: usize,
    _context: &str,
    _proof_bytes: &[u8],
    _verifier_seed: Option<&[u8; 32]>,
) -> std::result::Result<(), ProofError> {
    proof.verify_single(bp_gens, pc_gens, transcript, commitment, bits)
}

/// wasm32-unknown-unknown has no thread RNG and `bulletproofs/std`'s
/// `verify_single()` pulls in `rand::thread_rng()`. The verifier still runs
/// the exact same Bulletproofs verification routine via
/// `verify_single_with_rng`; batching randomness is derived with SHA-256 from
/// the fresh 32-byte verifier seed (supplied by the JS host) plus the public
/// transcript context and proof bytes. If no seed is supplied (tests only), a
/// deterministic fallback is used.
#[cfg(not(feature = "native"))]
#[allow(clippy::too_many_arguments)]
fn verify_single_proof(
    proof: &RangeProof,
    bp_gens: &BulletproofGens,
    pc_gens: &PedersenGens,
    transcript: &mut Transcript,
    commitment: &CompressedRistretto,
    bits: usize,
    context: &str,
    proof_bytes: &[u8],
    verifier_seed: Option<&[u8; 32]>,
) -> std::result::Result<(), ProofError> {
    use rand_core::{CryptoRng, RngCore};

    /// SHA-256 counter-mode PRNG, used only to derive the batching scalar
    /// inside `RangeProof::verify_single_with_rng` on wasm. The seed is a
    /// domain-separated hash of the full transcript context and proof bytes.
    struct Sha256CounterRng {
        seed: [u8; 32],
        counter: u64,
        block: [u8; 32],
        position: usize,
    }

    impl Sha256CounterRng {
        fn new(seed: [u8; 32]) -> Self {
            Self {
                seed,
                counter: 0,
                block: [0u8; 32],
                position: 32,
            }
        }
    }

    impl CryptoRng for Sha256CounterRng {}

    impl RngCore for Sha256CounterRng {
        fn next_u32(&mut self) -> u32 {
            let mut bytes = [0u8; 4];
            self.fill_bytes(&mut bytes);
            u32::from_le_bytes(bytes)
        }

        fn next_u64(&mut self) -> u64 {
            let mut bytes = [0u8; 8];
            self.fill_bytes(&mut bytes);
            u64::from_le_bytes(bytes)
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for byte in dest.iter_mut() {
                if self.position >= 32 {
                    let counter_bytes = self.counter.to_le_bytes();
                    self.block = crate::util::sha256_parts(&[
                        b"qat-passport/v2/verify-rng-block",
                        &[0u8],
                        &self.seed,
                        &counter_bytes,
                    ]);
                    self.counter = self.counter.wrapping_add(1);
                    self.position = 0;
                }
                *byte = self.block[self.position];
                self.position += 1;
            }
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    let seed = match verifier_seed {
        Some(seed) => crate::util::sha256_parts(&[
            b"qat-passport/v2/verify-rng-secret",
            &[0u8],
            seed,
            &[0u8],
            context.as_bytes(),
            &[0u8],
            proof_bytes,
        ]),
        None => crate::util::sha256_parts(&[
            b"qat-passport/v2/verify-rng-fallback",
            &[0u8],
            context.as_bytes(),
            &[0u8],
            proof_bytes,
        ]),
    };
    let mut rng = Sha256CounterRng::new(seed);
    proof.verify_single_with_rng(bp_gens, pc_gens, transcript, commitment, bits, &mut rng)
}

/// Verify both single Bulletproofs. Returns independent lower/upper verdicts
/// and an optional diagnostic. Malformed input never panics.
pub fn verify_range_proofs(root_hex: &str, item: &RangeItem) -> (bool, bool, Option<String>) {
    verify_range_proofs_with_seed(root_hex, item, None)
}

/// Same as `verify_range_proofs`, with optional fresh verifier randomness for
/// the portable WASM verifier's batching scalar. Native builds ignore the seed
/// because `RangeProof::verify_single` draws randomness from thread RNG.
pub fn verify_range_proofs_with_seed(
    root_hex: &str,
    item: &RangeItem,
    verifier_seed: Option<[u8; 32]>,
) -> (bool, bool, Option<String>) {
    let statement = match prepare_range_statement(root_hex, item) {
        Ok(statement) => statement,
        Err(error) => return (false, false, Some(error.to_string())),
    };
    let lower_bytes = match parse_hex(&item.proof_lower) {
        Ok(bytes) => bytes,
        Err(error) => return (false, false, Some(format!("proof_lower: {error}"))),
    };
    let upper_bytes = match parse_hex(&item.proof_upper) {
        Ok(bytes) => bytes,
        Err(error) => return (false, false, Some(format!("proof_upper: {error}"))),
    };
    let lower_proof = match decode_proof(&item.proof_lower, "proof_lower") {
        Ok(proof) => proof,
        Err(error) => return (false, false, Some(error)),
    };
    let upper_proof = match decode_proof(&item.proof_upper, "proof_upper") {
        Ok(proof) => proof,
        Err(error) => return (false, false, Some(error)),
    };

    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(statement.bits, 1);
    let min_scalar = Scalar::from(item.min);
    let max_scalar = Scalar::from(item.max);
    let c_lower = statement.point - pc_gens.B * min_scalar;
    let c_upper = pc_gens.B * max_scalar - statement.point;
    let c_lower_compressed = c_lower.compress();
    let c_upper_compressed = c_upper.compress();

    let lower_context = transcript_context(
        &statement.root_hex,
        &item.path,
        item.min,
        item.max,
        item.bits,
        &statement.commitment_hex,
        "lower",
    );
    let upper_context = transcript_context(
        &statement.root_hex,
        &item.path,
        item.min,
        item.max,
        item.bits,
        &statement.commitment_hex,
        "upper",
    );

    let mut lower_transcript = make_transcript(&lower_context);
    let lower_ok = verify_single_proof(
        &lower_proof,
        &bp_gens,
        &pc_gens,
        &mut lower_transcript,
        &c_lower_compressed,
        statement.bits,
        &lower_context,
        &lower_bytes,
        verifier_seed.as_ref(),
    )
    .is_ok();

    let mut upper_transcript = make_transcript(&upper_context);
    let upper_ok = verify_single_proof(
        &upper_proof,
        &bp_gens,
        &pc_gens,
        &mut upper_transcript,
        &c_upper_compressed,
        statement.bits,
        &upper_context,
        &upper_bytes,
        verifier_seed.as_ref(),
    )
    .is_ok();

    let mut errors = Vec::new();
    if !lower_ok {
        errors.push("lower range proof failed verification".to_string());
    }
    if !upper_ok {
        errors.push("upper range proof failed verification".to_string());
    }
    let error = if errors.is_empty() {
        None
    } else {
        Some(errors.join("; "))
    };
    (lower_ok, upper_ok, error)
}

/// Prove both sides of `min <= value <= max` with two single Bulletproofs.
/// The caller must have checked that `value` opens `commitment_hex` and that
/// the requested bounds are allowed for this attribute.
#[cfg(feature = "native")]
pub fn prove_range_values(
    root_hex: &str,
    path: &str,
    min: u64,
    max: u64,
    bits: u8,
    value: u64,
    blinding_bytes: &[u8; 32],
) -> Result<([u8; 32], String, String)> {
    validate_path(path)?;
    validate_bits(bits)?;
    crate::util::validate_range_bounds(&crate::model::RangeBounds { min, max }, bits)?;
    if value < min || value > max {
        return Err(PassportError::new(format!(
            "value does not satisfy predicate {min} <= value <= {max}; refusing to create a proof"
        )));
    }
    let root_norm = crate::util::normalize_hex::<32>(root_hex, "issuer_root")?;
    let n = bits as usize;
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(n, 1);
    let blinding = Scalar::from_bytes_mod_order(*blinding_bytes);
    let value_scalar = Scalar::from(value);
    let commitment = pc_gens.B * value_scalar + pc_gens.B_blinding * blinding;
    let commitment_bytes = commitment.compress().to_bytes();
    let commitment_hex = hex::encode(commitment_bytes);

    let c_lower = commitment - pc_gens.B * Scalar::from(min);
    let c_upper = pc_gens.B * Scalar::from(max) - commitment;

    let lower_context =
        transcript_context(&root_norm, path, min, max, bits, &commitment_hex, "lower");
    let upper_context =
        transcript_context(&root_norm, path, min, max, bits, &commitment_hex, "upper");

    let mut lower_transcript = make_transcript(&lower_context);
    let (lower_proof, lower_commitment) = RangeProof::prove_single(
        &bp_gens,
        &pc_gens,
        &mut lower_transcript,
        value - min,
        &blinding,
        n,
    )
    .map_err(|error| PassportError::new(format!("lower range proof failed: {error:?}")))?;
    if lower_commitment != c_lower.compress() {
        return Err(PassportError::new(
            "lower range proof commitment does not match shifted commitment",
        ));
    }

    let mut upper_transcript = make_transcript(&upper_context);
    let (upper_proof, upper_commitment) = RangeProof::prove_single(
        &bp_gens,
        &pc_gens,
        &mut upper_transcript,
        max - value,
        &-blinding,
        n,
    )
    .map_err(|error| PassportError::new(format!("upper range proof failed: {error:?}")))?;
    if upper_commitment != c_upper.compress() {
        return Err(PassportError::new(
            "upper range proof commitment does not match shifted commitment",
        ));
    }

    Ok((
        commitment_bytes,
        hex::encode(lower_proof.to_bytes()),
        hex::encode(upper_proof.to_bytes()),
    ))
}

/// Unit test hook: verify a lower/upper proof pair for an already-built item.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RangeBounds;

    fn sample_item(value: u64, min: u64, max: u64, bits: u8, blinding: &[u8; 32]) -> RangeItem {
        let root = "11".repeat(32);
        let (commitment, proof_lower, proof_upper) =
            prove_range_values(&root, "score", min, max, bits, value, blinding).unwrap();
        RangeItem {
            path: "score".to_string(),
            commitment: hex::encode(commitment),
            min,
            max,
            bits,
            proof_lower,
            proof_upper,
            siblings: vec![],
        }
    }

    #[test]
    fn single_proof_would_leave_slack_but_two_sided_proof_is_sound() {
        // A value outside 3..10 must not be provable for that predicate.
        let blinding = [9u8; 32];
        assert!(prove_range_values(&"11".repeat(32), "score", 3, 10, 8, 50, &blinding).is_err());
        assert!(prove_range_values(&"11".repeat(32), "score", 3, 10, 8, 2, &blinding).is_err());

        // A valid proof for 5..9 cannot be replayed as a proof for 3..10 or
        // for a different attribute/passport, even though the witness is in
        // both ranges.
        let item = sample_item(7, 5, 9, 8, &blinding);
        let root = "11".repeat(32);
        assert!(verify_range_proofs(&root, &item).0);
        assert!(verify_range_proofs(&root, &item).1);

        let mut wider = item.clone();
        wider.min = 3;
        wider.max = 10;
        assert!(!verify_range_proofs(&root, &wider).0);
        assert!(!verify_range_proofs(&root, &wider).1);

        let mut other_path = item.clone();
        other_path.path = "other".to_string();
        let (lower, upper, error) = verify_range_proofs(&root, &other_path);
        assert!(!lower && !upper && error.is_some());

        let mut other_root = item.clone();
        let (lower, upper, _) = verify_range_proofs(&"22".repeat(32), &other_root);
        assert!(!lower && !upper);

        other_root = item.clone();
        other_root.proof_upper = other_root.proof_lower.clone();
        let (_, upper, _) = verify_range_proofs(&root, &other_root);
        assert!(!upper);
        let _ = RangeBounds { min: 0, max: 0 };
    }

    #[test]
    fn bits_and_bound_geometry_are_enforced() {
        let blinding = [3u8; 32];
        assert!(prove_range_values(&"11".repeat(32), "score", 0, 300, 8, 5, &blinding).is_err());
        let item = sample_item(5, 0, 255, 8, &blinding);
        let root = "11".repeat(32);
        assert!(verify_range_proofs(&root, &item).0);
        let mut bad_bits = item.clone();
        bad_bits.bits = 7;
        assert!(!verify_range_proofs(&root, &bad_bits).0);
        let mut bad_order = item;
        bad_order.min = 10;
        bad_order.max = 5;
        assert!(!verify_range_proofs(&root, &bad_order).0);
    }
}
