//! Prover-side operations: selective disclosure, Bulletproofs range
//! predicates, and combined presentations.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

use crate::issue::{build_proof_header, commitment_hex, validate_openings, verify_passport_self};
use crate::merkle::{leaf_hash, MerkleTree};
use crate::model::{
    AttributeDescriptor, DisclosureObject, DisclosureReveal, Opening, OpeningsFile, Passport,
    Presentation, PresentationRequest, ProofHeader, RangeItem, RangeProofObject, VerifyOptions,
    DISCLOSURE_SCHEMA, PRESENTATION_SCHEMA, RANGE_SCHEMA,
};
use crate::range::prove_range_values;
use crate::util::{canonical_json, parse_hex_exact, validate_path, validate_range_bounds};
use crate::{PassportError, Result};

fn generate_nonce() -> String {
    use rand::rngs::OsRng;
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn resolve_nonce(nonce: Option<String>) -> Result<String> {
    let nonce = nonce.unwrap_or_else(generate_nonce);
    if nonce.is_empty() || nonce.len() > 128 || !nonce.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(PassportError::new(
            "nonce must contain 1..=128 printable ASCII characters",
        ));
    }
    Ok(nonce)
}

fn openings_map(
    passport: &Passport,
    openings: Option<&OpeningsFile>,
) -> Result<BTreeMap<String, Opening>> {
    match openings {
        Some(openings) => validate_openings(passport, openings),
        None => Ok(BTreeMap::new()),
    }
}

fn find_attribute<'a>(passport: &'a Passport, path: &str) -> Result<&'a AttributeDescriptor> {
    validate_path(path)?;
    passport
        .attributes
        .iter()
        .find(|attribute| attribute.path() == path)
        .ok_or_else(|| PassportError::new(format!("passport has no attribute `{path}`")))
}

fn prove_disclosure_reveal(
    passport: &Passport,
    tree: &MerkleTree,
    openings: &BTreeMap<String, Opening>,
    path: &str,
) -> Result<DisclosureReveal> {
    let attribute = find_attribute(passport, path)?;
    let proof = tree
        .proof(path)
        .ok_or_else(|| PassportError::new(format!("no Merkle leaf for attribute `{path}`")))?;
    match attribute {
        AttributeDescriptor::Public { value, .. } => {
            let bytes = canonical_json(value)?.into_bytes();
            let leaf = leaf_hash(path, "public", &bytes);
            Ok(DisclosureReveal {
                path: path.to_string(),
                kind: "public".to_string(),
                value: value.clone(),
                blinding: None,
                commitment: None,
                leaf_hash: Some(hex::encode(leaf)),
                siblings: proof.siblings,
            })
        }
        AttributeDescriptor::NumericPrivate { commitment, .. } => {
            let opening = openings.get(path).ok_or_else(|| {
                PassportError::new(format!(
                    "disclosing numeric_private attribute `{path}` requires its opening (value + blinding)"
                ))
            })?;
            let commitment_norm = crate::util::normalize_hex::<32>(commitment, "commitment")?;
            let blinding_norm =
                crate::util::normalize_hex::<32>(&opening.blinding, "opening blinding")?;
            let blinding_bytes = parse_hex_exact::<32>(&blinding_norm, "opening blinding")?;
            let computed = commitment_hex(opening.value, &blinding_bytes);
            if computed != commitment_norm {
                return Err(PassportError::new(format!(
                    "opening `{path}` does not open the passport commitment"
                )));
            }
            let commitment_bytes = parse_hex_exact::<32>(&computed, "commitment")?;
            let leaf = leaf_hash(path, "numeric_private", &commitment_bytes);
            Ok(DisclosureReveal {
                path: path.to_string(),
                kind: "numeric_private".to_string(),
                value: Value::from(opening.value),
                blinding: Some(blinding_norm),
                commitment: Some(computed),
                leaf_hash: Some(hex::encode(leaf)),
                siblings: proof.siblings,
            })
        }
    }
}

fn prove_range_item(
    passport: &Passport,
    tree: &MerkleTree,
    openings: &BTreeMap<String, Opening>,
    path: &str,
    min: u64,
    max: u64,
) -> Result<RangeItem> {
    let attribute = find_attribute(passport, path)?;
    let AttributeDescriptor::NumericPrivate {
        bits,
        range,
        commitment,
        ..
    } = attribute
    else {
        return Err(PassportError::new(format!(
            "attribute `{path}` is public; range predicates require a numeric_private attribute"
        )));
    };
    if min > max {
        return Err(PassportError::new(format!(
            "requested range min {min} exceeds max {max}"
        )));
    }
    validate_range_bounds(&crate::model::RangeBounds { min, max }, *bits)?;
    if min < range.min || max > range.max {
        return Err(PassportError::new(format!(
            "requested range [{min}, {max}] is outside issuer-allowed range [{}, {}] for `{path}`",
            range.min, range.max
        )));
    }
    let opening = openings.get(path).ok_or_else(|| {
        PassportError::new(format!(
            "opening for numeric_private attribute `{path}` is required"
        ))
    })?;
    if opening.value < min || opening.value > max {
        return Err(PassportError::new(format!(
            "value does not satisfy predicate {min} <= value <= {max}; refusing to create a proof"
        )));
    }
    let blinding_bytes = parse_hex_exact::<32>(&opening.blinding, "opening blinding")?;
    let commitment_norm = crate::util::normalize_hex::<32>(commitment, "commitment")?;
    let computed = commitment_hex(opening.value, &blinding_bytes);
    if computed != commitment_norm {
        return Err(PassportError::new(format!(
            "opening `{path}` does not open the passport commitment"
        )));
    }
    let (commitment_bytes, proof_lower, proof_upper) = prove_range_values(
        &tree.root_hex(),
        path,
        min,
        max,
        *bits,
        opening.value,
        &blinding_bytes,
    )?;
    if hex::encode(commitment_bytes) != commitment_norm {
        return Err(PassportError::new(format!(
            "proved commitment for `{path}` does not match passport commitment"
        )));
    }
    let proof = tree
        .proof(path)
        .ok_or_else(|| PassportError::new(format!("no Merkle leaf for attribute `{path}`")))?;
    Ok(RangeItem {
        path: path.to_string(),
        commitment: commitment_norm,
        min,
        max,
        bits: *bits,
        proof_lower,
        proof_upper,
        siblings: proof.siblings,
    })
}

fn ensure_self_consistent<T: Serialize>(document: &T, issued_at: u64) -> Result<()> {
    let value = serde_json::to_value(document)
        .map_err(|error| PassportError::new(format!("cannot serialize proof: {error}")))?;
    let report = crate::verify::verify_document(&value, &VerifyOptions::at(issued_at));
    if !report.is_valid() {
        return Err(PassportError::new(format!(
            "internal error: generated proof failed self-verification: {}",
            report.errors.join("; ")
        )));
    }
    Ok(())
}

/// Produce a `qat-passport.disclosure/1` selective disclosure. This is NOT a
/// zero-knowledge proof: public values and numeric openings (value + blinding)
/// are revealed in plaintext. The verifier needs only this object.
pub fn prove_disclosure(
    passport: &Passport,
    openings: Option<&OpeningsFile>,
    paths: &[String],
    nonce: Option<String>,
) -> Result<DisclosureObject> {
    if paths.is_empty() {
        return Err(PassportError::new(
            "prove-disclosure requires at least one --path",
        ));
    }
    let (metadata, tree) = verify_passport_self(passport)?;
    let opening_map = openings_map(passport, openings)?;
    let header: ProofHeader = build_proof_header(passport, &metadata, &tree)?;
    let nonce = resolve_nonce(nonce)?;

    let mut seen = BTreeSet::new();
    let mut reveals = Vec::with_capacity(paths.len());
    for path in paths {
        if !seen.insert(path.clone()) {
            return Err(PassportError::new(format!(
                "duplicate disclosure path `{path}`"
            )));
        }
        reveals.push(prove_disclosure_reveal(
            passport,
            &tree,
            &opening_map,
            path,
        )?);
    }
    let proof_path = if reveals.len() == 1 {
        reveals[0].path.clone()
    } else {
        "*".to_string()
    };
    let object = DisclosureObject {
        schema: DISCLOSURE_SCHEMA.to_string(),
        proof_path,
        nonce,
        header,
        reveals,
    };
    ensure_self_consistent(&object, passport.issued_at)?;
    Ok(object)
}

/// Produce a standalone `qat-passport.range/1` zero-knowledge predicate proof.
/// The output contains only the commitment, bounds, proof bytes, issuer
/// root/signature metadata and Merkle path; never the value or blinding.
pub fn prove_range(
    passport: &Passport,
    openings: &OpeningsFile,
    path: &str,
    min: u64,
    max: u64,
) -> Result<RangeProofObject> {
    let (metadata, tree) = verify_passport_self(passport)?;
    let opening_map = openings_map(passport, Some(openings))?;
    let header = build_proof_header(passport, &metadata, &tree)?;
    let item = prove_range_item(passport, &tree, &opening_map, path, min, max)?;
    let object = RangeProofObject {
        schema: RANGE_SCHEMA.to_string(),
        header,
        item,
    };
    ensure_self_consistent(&object, passport.issued_at)?;
    Ok(object)
}

/// Produce a combined `qat-passport.presentation/1`: any number of Bulletproofs
/// range predicates and plaintext disclosures under one signed passport
/// header. A presentation with only range proofs is zero-knowledge; adding
/// any disclosure makes it a mixed presentation (`zero_knowledge: false`).
pub fn prove_presentation(
    passport: &Passport,
    openings: Option<&OpeningsFile>,
    request: &PresentationRequest,
    nonce_override: Option<String>,
) -> Result<Presentation> {
    if request.disclose.is_empty() && request.ranges.is_empty() {
        return Err(PassportError::new(
            "presentation request must include at least one disclosure or range predicate",
        ));
    }
    let (metadata, tree) = verify_passport_self(passport)?;
    let opening_map = openings_map(passport, openings)?;
    let header = build_proof_header(passport, &metadata, &tree)?;
    let nonce = resolve_nonce(nonce_override.or_else(|| request.nonce.clone()))?;

    let mut seen_paths = BTreeSet::new();
    let mut disclosures = Vec::with_capacity(request.disclose.len());
    for path in &request.disclose {
        if !seen_paths.insert(path.clone()) {
            return Err(PassportError::new(format!(
                "duplicate path `{path}` in presentation request"
            )));
        }
    }
    for range in &request.ranges {
        if !seen_paths.insert(range.path.clone()) {
            return Err(PassportError::new(format!(
                "duplicate path `{}` in presentation request",
                range.path
            )));
        }
    }

    let mut disclose_paths = request.disclose.clone();
    disclose_paths.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    for path in &disclose_paths {
        disclosures.push(prove_disclosure_reveal(
            passport,
            &tree,
            &opening_map,
            path,
        )?);
    }

    let mut ranges = request.ranges.clone();
    ranges.sort_by(|left, right| left.path.as_bytes().cmp(right.path.as_bytes()));
    let mut range_proofs = Vec::with_capacity(ranges.len());
    for range in &ranges {
        range_proofs.push(prove_range_item(
            passport,
            &tree,
            &opening_map,
            &range.path,
            range.min,
            range.max,
        )?);
    }

    let presentation = Presentation {
        schema: PRESENTATION_SCHEMA.to_string(),
        nonce,
        header,
        disclosures,
        range_proofs,
    };
    ensure_self_consistent(&presentation, passport.issued_at)?;
    Ok(presentation)
}
