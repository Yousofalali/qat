//! Issuance, passport tree reconstruction, and opening validation.

use std::collections::BTreeMap;

use bulletproofs::PedersenGens;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
#[cfg(feature = "native")]
use ed25519_dalek::Signer;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde_json::Value;

use crate::merkle::{leaf_hash, MerkleLeaf, MerkleTree};
use crate::model::{
    AttributeDescriptor, Metadata, Opening, OpeningsFile, Passport, ProofHeader, RangeBounds,
    METADATA_KIND, METADATA_PATH, OPENINGS_SCHEMA, PASSPORT_SCHEMA, PASSPORT_VERSION,
};
#[cfg(feature = "native")]
use crate::model::{IssueSpec, PassportIssuer, SpecAttribute};
use crate::util::{
    attributes_digest, canonical_json, metadata_digest, metadata_for_passport, normalize_hex,
    parse_hex_exact, root_signature_payload, subject_digest_hex, validate_attribute_descriptor,
    validate_metadata, validate_path, validate_range_bounds, validate_subject, value_fits_bits,
};
#[cfg(feature = "native")]
use crate::util::{full_range_for_bits, validate_bits};
use crate::{PassportError, Result};

#[derive(Clone, Debug)]
pub struct IssueOutput {
    pub passport: Passport,
    pub openings: OpeningsFile,
    pub public_key: String,
}

pub fn public_key_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

pub fn commitment_point(value: u64, blinding_bytes: &[u8; 32]) -> RistrettoPoint {
    let pc_gens = PedersenGens::default();
    let blinding = Scalar::from_bytes_mod_order(*blinding_bytes);
    pc_gens.B * Scalar::from(value) + pc_gens.B_blinding * blinding
}

pub fn commitment_hex(value: u64, blinding_bytes: &[u8; 32]) -> String {
    hex::encode(
        commitment_point(value, blinding_bytes)
            .compress()
            .to_bytes(),
    )
}

#[cfg(feature = "native")]
pub fn generate_issuer_seed() -> [u8; 32] {
    use rand::rngs::OsRng;
    use rand::RngCore;
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    seed
}

#[cfg(feature = "native")]
fn random_blinding() -> [u8; 32] {
    use rand::rngs::OsRng;
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

#[cfg(feature = "native")]
fn resolve_expiry(spec: &IssueSpec, issued_at: u64) -> Result<u64> {
    let expires_at = if let Some(expires_at) = spec.expires_at {
        expires_at
    } else if let Some(days) = spec.expires_in_days {
        if days == 0 {
            return Err(PassportError::new("expires_in_days must be at least 1"));
        }
        let seconds = days
            .checked_mul(86_400)
            .ok_or_else(|| PassportError::new("expires_in_days overflows Unix time"))?;
        issued_at
            .checked_add(seconds)
            .ok_or_else(|| PassportError::new("expires_at overflows Unix time"))?
    } else {
        return Err(PassportError::new(
            "spec requires expires_in_days or expires_at",
        ));
    };
    if expires_at <= issued_at {
        return Err(PassportError::new(
            "expires_at must be greater than issued_at",
        ));
    }
    Ok(expires_at)
}

#[cfg(feature = "native")]
fn resolve_kind(attribute: &SpecAttribute) -> Result<&'static str> {
    match attribute.kind.as_deref() {
        Some("numeric_private") => Ok("numeric_private"),
        Some("public") => Ok("public"),
        Some(other) => Err(PassportError::new(format!(
            "attribute `{}`: unsupported kind `{other}` (expected `public` or `numeric_private`)",
            attribute.path
        ))),
        None if attribute.bits.is_some() || attribute.range.is_some() => Ok("numeric_private"),
        None => Ok("public"),
    }
}

/// Issue a signed `qat-passport/2` passport and its private openings.
///
/// `range` in a `numeric_private` attribute is the issuer-allowed predicate
/// window, not a claim that the committed value lies inside it. The value
/// must fit in `bits`, and the range must fit the same bit domain. A value
/// outside `range` can be issued, but `prove-range` will refuse to prove that
/// value is inside the allowed window.
#[cfg(feature = "native")]
pub fn issue_passport(spec: &IssueSpec, seed: &[u8; 32], issued_at: u64) -> Result<IssueOutput> {
    if let Some(subject) = &spec.subject {
        validate_subject(subject)?;
    }
    if let Some(label) = &spec.issuer {
        if label.is_empty() || label.len() > 128 {
            return Err(PassportError::new(
                "issuer label must contain 1..=128 bytes when present",
            ));
        }
    }
    let expires_at = resolve_expiry(spec, issued_at)?;
    let public_key = public_key_from_seed(seed);
    let public_key_hex = hex::encode(public_key);

    let mut built: Vec<(AttributeDescriptor, Option<Opening>)> = Vec::new();
    for attribute in &spec.attributes {
        validate_path(&attribute.path)?;
        let kind = resolve_kind(attribute)?;
        match kind {
            "public" => {
                if attribute.bits.is_some() || attribute.range.is_some() {
                    return Err(PassportError::new(format!(
                        "attribute `{}`: public attributes do not accept bits/range",
                        attribute.path
                    )));
                }
                let _ = canonical_json(&attribute.value)?;
                built.push((
                    AttributeDescriptor::Public {
                        path: attribute.path.clone(),
                        value: attribute.value.clone(),
                    },
                    None,
                ));
            }
            "numeric_private" => {
                let value = attribute.value.as_u64().ok_or_else(|| {
                    PassportError::new(format!(
                        "attribute `{}`: numeric_private value must be an unsigned 64-bit integer",
                        attribute.path
                    ))
                })?;
                let bits = attribute.bits.ok_or_else(|| {
                    PassportError::new(format!(
                        "attribute `{}`: numeric_private requires `bits`",
                        attribute.path
                    ))
                })?;
                validate_bits(bits)?;
                if !value_fits_bits(value, bits) {
                    return Err(PassportError::new(format!(
                        "attribute `{}`: value does not fit declared bit width {bits}",
                        attribute.path
                    )));
                }
                let range = attribute.range.unwrap_or(full_range_for_bits(bits)?);
                validate_range_bounds(&range, bits)?;
                let blinding = random_blinding();
                let commitment = commitment_hex(value, &blinding);
                let opening = Opening {
                    path: attribute.path.clone(),
                    kind: "numeric_private".to_string(),
                    value,
                    blinding: hex::encode(blinding),
                    commitment: commitment.clone(),
                };
                built.push((
                    AttributeDescriptor::NumericPrivate {
                        path: attribute.path.clone(),
                        bits,
                        range,
                        commitment,
                    },
                    Some(opening),
                ));
            }
            _ => unreachable!(),
        }
    }

    built.sort_by(|left, right| left.0.path().as_bytes().cmp(right.0.path().as_bytes()));
    for pair in built.windows(2) {
        if pair[0].0.path() == pair[1].0.path() {
            return Err(PassportError::new(format!(
                "duplicate attribute path `{}`",
                pair[0].0.path()
            )));
        }
    }

    let attributes: Vec<AttributeDescriptor> = built.iter().map(|(attr, _)| attr.clone()).collect();
    let openings: Vec<Opening> = built
        .into_iter()
        .filter_map(|(_, opening)| opening)
        .collect();

    let metadata = Metadata {
        schema: PASSPORT_SCHEMA.to_string(),
        version: PASSPORT_VERSION,
        issuer: public_key_hex.clone(),
        issued_at,
        expires_at,
    };
    validate_metadata(&metadata)?;

    let subject_digest = spec.subject.as_deref().map(subject_digest_hex);
    let leaves =
        leaves_for_metadata_and_attributes(&metadata, subject_digest.as_deref(), &attributes)?;
    let tree = MerkleTree::new(leaves)?;
    let root = tree.root();
    let signing_key = SigningKey::from_bytes(seed);
    let signature: Signature = signing_key.sign(&root_signature_payload(&root));
    let issuer_root = tree.root_hex();

    let passport = Passport {
        schema: PASSPORT_SCHEMA.to_string(),
        version: PASSPORT_VERSION,
        issuer: PassportIssuer {
            id: spec.issuer.clone(),
            public_key: public_key_hex.clone(),
        },
        subject: spec.subject.clone(),
        issued_at,
        expires_at,
        attributes,
        issuer_root: issuer_root.clone(),
        signature: hex::encode(signature.to_bytes()),
    };
    let openings_file = OpeningsFile {
        schema: OPENINGS_SCHEMA.to_string(),
        issuer_root,
        openings,
    };
    verify_passport_self(&passport).map_err(|error| {
        PassportError::new(format!(
            "internal error: issued passport failed self-check: {error}"
        ))
    })?;
    let _ = validate_openings(&passport, &openings_file)?;

    Ok(IssueOutput {
        passport,
        openings: openings_file,
        public_key: public_key_hex,
    })
}

fn leaves_for_metadata_and_attributes(
    metadata: &Metadata,
    subject_digest: Option<&str>,
    attributes: &[AttributeDescriptor],
) -> Result<Vec<MerkleLeaf>> {
    let metadata_digest = metadata_digest(metadata)?;
    let mut leaves = vec![MerkleLeaf {
        path: METADATA_PATH.to_string(),
        kind: METADATA_KIND.to_string(),
        value: metadata_digest.to_vec(),
    }];
    let attributes_hash =
        parse_hex_exact::<32>(&attributes_digest(attributes)?, "attributes_digest")?;
    leaves.push(MerkleLeaf {
        path: "$attributes".to_string(),
        kind: "attributes".to_string(),
        value: attributes_hash.to_vec(),
    });
    if let Some(subject_digest) = subject_digest {
        let subject_hash = parse_hex_exact::<32>(subject_digest, "subject_digest")?;
        leaves.push(MerkleLeaf {
            path: "$subject".to_string(),
            kind: "subject".to_string(),
            value: subject_hash.to_vec(),
        });
    }
    for attribute in attributes {
        validate_attribute_descriptor(attribute)?;
        match attribute {
            AttributeDescriptor::Public { path, value } => {
                leaves.push(MerkleLeaf {
                    path: path.clone(),
                    kind: "public".to_string(),
                    value: canonical_json(value)?.into_bytes(),
                });
            }
            AttributeDescriptor::NumericPrivate {
                path, commitment, ..
            } => {
                let commitment_bytes = parse_hex_exact::<32>(commitment, "commitment")?;
                leaves.push(MerkleLeaf {
                    path: path.clone(),
                    kind: "numeric_private".to_string(),
                    value: commitment_bytes.to_vec(),
                });
            }
        }
    }
    Ok(leaves)
}

/// Recompute metadata, verify the passport's own root/signature and return the
/// tree for building proofs. Rejects unsorted, duplicate, or reserved paths.
pub fn verify_passport_self(passport: &Passport) -> Result<(Metadata, MerkleTree)> {
    if passport.schema != PASSPORT_SCHEMA || passport.version != PASSPORT_VERSION {
        return Err(PassportError::new(format!(
            "unsupported passport schema/version `{}`/{}",
            passport.schema, passport.version
        )));
    }
    if passport.expires_at <= passport.issued_at {
        return Err(PassportError::new(
            "passport expires_at must be greater than issued_at",
        ));
    }
    let _ = normalize_hex::<32>(&passport.issuer.public_key, "issuer public_key")?;
    if let Some(subject) = &passport.subject {
        validate_subject(subject)?;
    }
    for pair in passport.attributes.windows(2) {
        if pair[0].path().as_bytes() >= pair[1].path().as_bytes() {
            return Err(PassportError::new(
                "passport attributes must be strictly sorted by path with no duplicates",
            ));
        }
    }
    for attribute in &passport.attributes {
        validate_attribute_descriptor(attribute)?;
        if crate::util::is_reserved_metadata_path(attribute.path()) {
            return Err(PassportError::new(
                "reserved metadata path cannot be used as an attribute",
            ));
        }
    }
    let metadata = metadata_for_passport(passport)?;
    validate_metadata(&metadata)?;
    let subject_digest = passport.subject.as_deref().map(subject_digest_hex);
    let leaves = leaves_for_metadata_and_attributes(
        &metadata,
        subject_digest.as_deref(),
        &passport.attributes,
    )?;
    let tree = MerkleTree::new(leaves)?;
    let root = tree.root();
    let expected_root = normalize_hex::<32>(&passport.issuer_root, "issuer_root")?;
    if hex::encode(root) != expected_root {
        return Err(PassportError::new(
            "passport issuer_root does not match recomputed Merkle root",
        ));
    }
    let public_key = parse_hex_exact::<32>(&passport.issuer.public_key, "issuer public_key")?;
    let verifying_key = VerifyingKey::from_bytes(&public_key).map_err(|error| {
        PassportError::new(format!("invalid issuer Ed25519 public key: {error}"))
    })?;
    let signature =
        Signature::from_bytes(&parse_hex_exact::<64>(&passport.signature, "signature")?);
    verifying_key
        .verify_strict(&root_signature_payload(&root), &signature)
        .map_err(|_| PassportError::new("passport issuer signature is invalid"))?;
    Ok((metadata, tree))
}

/// Validate supplied openings against a passport. Not every numeric_private
/// attribute needs an opening in the file; any supplied opening must be
/// correct and must match the passport's commitment and root.
pub fn validate_openings(
    passport: &Passport,
    openings: &OpeningsFile,
) -> Result<BTreeMap<String, Opening>> {
    if openings.schema != OPENINGS_SCHEMA {
        return Err(PassportError::new(format!(
            "unsupported openings schema `{}`",
            openings.schema
        )));
    }
    let passport_root = normalize_hex::<32>(&passport.issuer_root, "passport issuer_root")?;
    let openings_root = normalize_hex::<32>(&openings.issuer_root, "openings issuer_root")?;
    if passport_root != openings_root {
        return Err(PassportError::new(
            "openings issuer_root does not match passport issuer_root",
        ));
    }
    let mut by_path = BTreeMap::new();
    for opening in &openings.openings {
        validate_path(&opening.path)?;
        if by_path.contains_key(&opening.path) {
            return Err(PassportError::new(format!(
                "duplicate opening for path `{}`",
                opening.path
            )));
        }
        if opening.kind != "numeric_private" {
            return Err(PassportError::new(format!(
                "opening `{}`: kind must be `numeric_private`",
                opening.path
            )));
        }
        let descriptor = passport
            .attributes
            .iter()
            .find(|attribute| attribute.path() == opening.path)
            .ok_or_else(|| {
                PassportError::new(format!(
                    "opening `{}` is not an attribute in the passport",
                    opening.path
                ))
            })?;
        let AttributeDescriptor::NumericPrivate {
            bits, commitment, ..
        } = descriptor
        else {
            return Err(PassportError::new(format!(
                "opening `{}` refers to a non-numeric_private attribute",
                opening.path
            )));
        };
        if !value_fits_bits(opening.value, *bits) {
            return Err(PassportError::new(format!(
                "opening `{}`: value does not fit declared bit width {bits}",
                opening.path
            )));
        }
        let blinding = parse_hex_exact::<32>(&opening.blinding, "opening blinding")
            .map_err(|error| PassportError::new(format!("opening `{}`: {error}", opening.path)))?;
        let expected = commitment_hex(opening.value, &blinding);
        if normalize_hex::<32>(commitment, "passport commitment")? != expected {
            return Err(PassportError::new(format!(
                "opening `{}` does not open the passport commitment",
                opening.path
            )));
        }
        if normalize_hex::<32>(&opening.commitment, "opening commitment")? != expected {
            return Err(PassportError::new(format!(
                "opening `{}`: stored commitment field is inconsistent with value/blinding",
                opening.path
            )));
        }
        by_path.insert(opening.path.clone(), opening.clone());
    }
    Ok(by_path)
}

/// Build the shared header (`issuer`, `issuer_root`, `signature`,
/// `expires_at`, metadata, and the metadata Merkle path) for a proof object.
pub fn build_proof_header(
    passport: &Passport,
    metadata: &Metadata,
    tree: &MerkleTree,
) -> Result<ProofHeader> {
    let metadata_proof = tree
        .proof(METADATA_PATH)
        .ok_or_else(|| PassportError::new("passport tree is missing metadata leaf"))?;
    Ok(ProofHeader {
        issuer: normalize_hex::<32>(&passport.issuer.public_key, "issuer public_key")?,
        issuer_root: tree.root_hex(),
        signature: normalize_hex::<64>(&passport.signature, "signature")?,
        expires_at: passport.expires_at,
        metadata: metadata.clone(),
        metadata_proof,
    })
}

/// Convert a public claim value to the bytes committed in its leaf. Exposed
/// for verifier/UI parity tests.
pub fn public_value_bytes(value: &Value) -> Result<Vec<u8>> {
    Ok(canonical_json(value)?.into_bytes())
}

/// Compute the leaf hash of a public claim directly (for tests).
pub fn public_leaf_hash(path: &str, value: &Value) -> Result<[u8; 32]> {
    Ok(leaf_hash(path, "public", &public_value_bytes(value)?))
}

/// Convenience helper used by tests and the CLI: normalize a range with
/// bounds validation against a numeric attribute's bits.
pub fn checked_allowed_range(range: &RangeBounds, bits: u8) -> Result<RangeBounds> {
    validate_range_bounds(range, bits)?;
    Ok(*range)
}
