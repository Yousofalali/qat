//! Offline verifier for standalone disclosures, standalone Bulletproofs range
//! proofs, and combined presentations.
//!
//! The verifier never reads the full passport and never learns private values
//! or blindings for range-only proofs. Every boolean in the report is derived
//! from real signature, Merkle, Bulletproofs, freshness and pin checks.

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;

use crate::issue::{commitment_hex, public_value_bytes};
use crate::merkle::{leaf_hash, verify_inclusion};
use crate::model::{
    DisclosureObject, DisclosureReveal, MerkleProof, Presentation, ProofHeader, RangeCheckReport,
    RangeItem, RangeProofObject, ReportChecks, VerifyOptions, VerifyReport, DISCLOSURE_SCHEMA,
    METADATA_KIND, METADATA_PATH, PRESENTATION_SCHEMA, RANGE_SCHEMA, VERIFY_REPORT_SCHEMA,
};
use crate::range::{prepare_range_statement, verify_range_proofs_with_seed};
use crate::util::{
    metadata_digest, normalize_hex, parse_hex_exact, root_signature_payload, validate_metadata,
    validate_path,
};

const MAX_CLAIMS: usize = 256;

pub fn invalid_report(mode: &str, now_unix: u64, error: impl Into<String>) -> VerifyReport {
    VerifyReport {
        schema: VERIFY_REPORT_SCHEMA.to_string(),
        mode: mode.to_string(),
        issuer_signature_valid: false,
        merkle_inclusion_valid: false,
        zk_range_proof_valid: false,
        zero_knowledge: false,
        disclosures_are_plaintext: false,
        expired: false,
        verdict: "invalid".to_string(),
        disclosure_count: 0,
        range_count: 0,
        range_proofs: Vec::new(),
        checks: ReportChecks::default(),
        errors: vec![error.into()],
        warnings: Vec::new(),
        checked_at: now_unix,
    }
}

/// Verify a parsed JSON document. `opts.now_unix` is required so results are
/// deterministic and reproducible in tests.
pub fn verify_document(document: &Value, opts: &VerifyOptions) -> VerifyReport {
    let schema = document
        .get("schema")
        .and_then(Value::as_str)
        .unwrap_or_default();
    match schema {
        RANGE_SCHEMA => match serde_json::from_value::<RangeProofObject>(document.clone()) {
            Ok(object) => verify_header_and_claims(
                "zk_range",
                &object.header,
                &[],
                std::slice::from_ref(&object.item),
                None,
                opts,
            ),
            Err(error) => invalid_report(
                "zk_range",
                opts.now_unix,
                format!("cannot parse {RANGE_SCHEMA}: {error}"),
            ),
        },
        DISCLOSURE_SCHEMA => match serde_json::from_value::<DisclosureObject>(document.clone()) {
            Ok(object) => {
                let mut report = verify_header_and_claims(
                    "disclosure",
                    &object.header,
                    &object.reveals,
                    &[],
                    Some(&object.nonce),
                    opts,
                );
                validate_disclosure_proof_path(&object, &mut report);
                report
            }
            Err(error) => invalid_report(
                "disclosure",
                opts.now_unix,
                format!("cannot parse {DISCLOSURE_SCHEMA}: {error}"),
            ),
        },
        PRESENTATION_SCHEMA => match serde_json::from_value::<Presentation>(document.clone()) {
            Ok(object) => verify_header_and_claims(
                "presentation",
                &object.header,
                &object.disclosures,
                &object.range_proofs,
                Some(&object.nonce),
                opts,
            ),
            Err(error) => invalid_report(
                "presentation",
                opts.now_unix,
                format!("cannot parse {PRESENTATION_SCHEMA}: {error}"),
            ),
        },
        other => invalid_report(
            "unknown",
            opts.now_unix,
            format!("unsupported schema `{other}`"),
        ),
    }
}

pub fn verify_json_str(input: &str, opts: &VerifyOptions) -> VerifyReport {
    match serde_json::from_str::<Value>(input) {
        Ok(document) => verify_document(&document, opts),
        Err(error) => invalid_report("unknown", opts.now_unix, format!("invalid JSON: {error}")),
    }
}

fn validate_disclosure_proof_path(object: &DisclosureObject, report: &mut VerifyReport) {
    let expected = if object.reveals.len() == 1 {
        object.reveals[0].path.as_str()
    } else {
        "*"
    };
    if object.proof_path != expected {
        report.errors.push(format!(
            "proof_path `{}` does not match reveals",
            object.proof_path
        ));
        report.verdict = "invalid".to_string();
        report.zero_knowledge = false;
    }
}

fn verify_metadata_header(
    header: &ProofHeader,
    opts: &VerifyOptions,
    report: &mut VerifyReport,
    root_bytes: &mut Option<[u8; 32]>,
    root_norm: &mut Option<String>,
) -> bool {
    // --- metadata binding (issuer, expiry, counts) ---
    let mut binding_ok = true;
    let metadata_ok = match validate_metadata(&header.metadata) {
        Ok(()) => true,
        Err(error) => {
            report.errors.push(format!("metadata: {error}"));
            binding_ok = false;
            false
        }
    };
    let header_issuer = normalize_hex::<32>(&header.issuer, "issuer");
    let metadata_issuer = normalize_hex::<32>(&header.metadata.issuer, "metadata.issuer");
    match (&header_issuer, &metadata_issuer) {
        (Ok(left), Ok(right)) if left == right => {}
        (Err(error), _) | (_, Err(error)) => {
            report.errors.push(format!("issuer key: {error}"));
            binding_ok = false;
        }
        _ => {
            report
                .errors
                .push("issuer key differs between header.issuer and metadata.issuer".to_string());
            binding_ok = false;
        }
    }
    if header.expires_at != header.metadata.expires_at {
        report
            .errors
            .push("header.expires_at differs from signed metadata.expires_at".to_string());
        binding_ok = false;
    }
    report.checks.metadata_binding_valid = binding_ok;

    // --- issuer root & metadata leaf inclusion ---
    let mut metadata_inclusion_ok = false;
    match parse_hex_exact::<32>(&header.issuer_root, "issuer_root") {
        Ok(bytes) => {
            *root_bytes = Some(bytes);
            let normalized = hex::encode(bytes);
            *root_norm = Some(normalized.clone());
            if metadata_ok {
                match metadata_digest(&header.metadata) {
                    Ok(metadata_hash) => {
                        let leaf = leaf_hash(METADATA_PATH, METADATA_KIND, &metadata_hash);
                        metadata_inclusion_ok =
                            verify_inclusion(&bytes, leaf, &header.metadata_proof);
                        if !metadata_inclusion_ok {
                            report.errors.push(
                                "metadata leaf/path does not reconstruct issuer_root".to_string(),
                            );
                        }
                    }
                    Err(error) => report.errors.push(format!("metadata digest: {error}")),
                }
            }

            // --- Ed25519 signature over domain || root ---
            let signature_ok = match (
                parse_hex_exact::<32>(&header.issuer, "issuer"),
                parse_hex_exact::<64>(&header.signature, "signature"),
            ) {
                (Ok(public_key), Ok(signature_bytes)) => {
                    match VerifyingKey::from_bytes(&public_key) {
                        Ok(verifying_key) => {
                            let signature = Signature::from_bytes(&signature_bytes);
                            verifying_key
                                .verify_strict(&root_signature_payload(&bytes), &signature)
                                .is_ok()
                        }
                        Err(error) => {
                            report
                                .errors
                                .push(format!("invalid issuer Ed25519 key: {error}"));
                            false
                        }
                    }
                }
                (Err(error), _) | (_, Err(error)) => {
                    report.errors.push(format!("signature material: {error}"));
                    false
                }
            };
            report.issuer_signature_valid = signature_ok;
            report.checks.issuer_signature_valid = signature_ok;
            if !signature_ok {
                report
                    .errors
                    .push("issuer Ed25519 signature over issuer_root is invalid".to_string());
            }
        }
        Err(error) => {
            report.errors.push(format!("issuer_root: {error}"));
            report.issuer_signature_valid = false;
            report.checks.issuer_signature_valid = false;
        }
    }
    report.checks.metadata_inclusion_valid = metadata_inclusion_ok;

    // --- freshness ---
    let expired = opts.now_unix >= header.metadata.expires_at;
    let issued_ok = opts.now_unix >= header.metadata.issued_at;
    report.expired = expired;
    report.checks.not_expired = !expired;
    report.checks.issued_at_not_in_future = issued_ok;
    if expired {
        report.errors.push(format!(
            "passport expired at {} (checked_at {})",
            header.metadata.expires_at, opts.now_unix
        ));
    }
    if !issued_ok {
        report.errors.push(format!(
            "passport is not yet valid: issued_at {} is after checked_at {}",
            header.metadata.issued_at, opts.now_unix
        ));
    }

    metadata_inclusion_ok
}

fn verify_reveal(
    reveal: &DisclosureReveal,
    root_bytes: Option<[u8; 32]>,
    seen_paths: &mut BTreeSet<String>,
    report: &mut VerifyReport,
) -> bool {
    let mut ok = true;
    if let Err(error) = validate_path(&reveal.path) {
        report
            .errors
            .push(format!("disclosure path `{}`: {error}", reveal.path));
        return false;
    }
    if !seen_paths.insert(reveal.path.clone()) {
        report
            .errors
            .push(format!("duplicate presented path `{}`", reveal.path));
        return false;
    }
    let proof = MerkleProof {
        siblings: reveal.siblings.clone(),
    };
    let leaf_result: std::result::Result<[u8; 32], String> = match reveal.kind.as_str() {
        "public" => {
            if reveal.blinding.is_some() || reveal.commitment.is_some() {
                Err("public disclosure must not carry blinding/commitment".to_string())
            } else {
                public_value_bytes(&reveal.value)
                    .map(|bytes| leaf_hash(&reveal.path, "public", &bytes))
                    .map_err(|error| error.to_string())
            }
        }
        "numeric_private" => {
            let value = match reveal.value.as_u64() {
                Some(value) => value,
                None => {
                    report.errors.push(format!(
                        "disclosure `{}`: numeric_private value must be an unsigned integer",
                        reveal.path
                    ));
                    return false;
                }
            };
            let blinding_text = match reveal.blinding.as_deref() {
                Some(text) => text,
                None => {
                    report.errors.push(format!(
                        "disclosure `{}`: numeric_private disclosure is missing its blinding opening",
                        reveal.path
                    ));
                    return false;
                }
            };
            let blinding_bytes = parse_hex_exact::<32>(blinding_text, "disclosure blinding");
            match blinding_bytes {
                Ok(blinding_bytes) => {
                    let computed = commitment_hex(value, &blinding_bytes);
                    let computed_bytes =
                        parse_hex_exact::<32>(&computed, "computed commitment").expect("32 bytes");
                    if let Some(stated) = reveal.commitment.as_deref() {
                        match normalize_hex::<32>(stated, "disclosure commitment") {
                            Ok(stated_norm) if stated_norm == computed => {}
                            Ok(_) => {
                                report.errors.push(format!(
                                    "disclosure `{}`: stated commitment differs from value/blinding opening",
                                    reveal.path
                                ));
                                ok = false;
                            }
                            Err(error) => {
                                report
                                    .errors
                                    .push(format!("disclosure `{}`: {error}", reveal.path));
                                ok = false;
                            }
                        }
                    }
                    let leaf = leaf_hash(&reveal.path, "numeric_private", &computed_bytes);
                    Ok(leaf)
                }
                Err(error) => Err(error.to_string()),
            }
        }
        other => Err(format!(
            "unsupported disclosure kind `{other}` (expected public or numeric_private)"
        )),
    };

    let leaf = match leaf_result {
        Ok(leaf) => leaf,
        Err(error) => {
            report
                .errors
                .push(format!("disclosure `{}`: {error}", reveal.path));
            return false;
        }
    };
    if let Some(stated_leaf) = &reveal.leaf_hash {
        match normalize_hex::<32>(stated_leaf, "leaf_hash") {
            Ok(stated) if stated == hex::encode(leaf) => {}
            Ok(_) => {
                report.errors.push(format!(
                    "disclosure `{}`: leaf_hash field does not match computed leaf",
                    reveal.path
                ));
                ok = false;
            }
            Err(error) => {
                report
                    .errors
                    .push(format!("disclosure `{}`: {error}", reveal.path));
                ok = false;
            }
        }
    }
    let included = match root_bytes {
        Some(root) => verify_inclusion(&root, leaf, &proof),
        None => false,
    };
    if !included {
        report.errors.push(format!(
            "disclosure `{}`: Merkle inclusion failed",
            reveal.path
        ));
        ok = false;
    }
    ok && included
}

fn verify_range_item(
    item: &RangeItem,
    root_bytes: Option<[u8; 32]>,
    root_norm: Option<&str>,
    verifier_seed: Option<[u8; 32]>,
    seen_paths: &mut BTreeSet<String>,
    report: &mut VerifyReport,
) -> (RangeCheckReport, bool) {
    let mut path_ok = true;
    if let Err(error) = validate_path(&item.path) {
        report
            .errors
            .push(format!("range path `{}`: {error}", item.path));
        path_ok = false;
    } else if !seen_paths.insert(item.path.clone()) {
        report
            .errors
            .push(format!("duplicate presented path `{}`", item.path));
        path_ok = false;
    }

    let statement = match prepare_range_statement(root_norm.unwrap_or_default(), item) {
        Ok(statement) => statement,
        Err(error) => {
            let message = format!("range `{}`: {error}", item.path);
            report.errors.push(message.clone());
            return (
                RangeCheckReport {
                    path: item.path.clone(),
                    valid: false,
                    merkle_inclusion_valid: false,
                    proof_lower_valid: false,
                    proof_upper_valid: false,
                    error: Some(error.to_string()),
                },
                false,
            );
        }
    };

    let inclusion_ok = match root_bytes {
        Some(root) => verify_inclusion(
            &root,
            statement.leaf,
            &MerkleProof {
                siblings: item.siblings.clone(),
            },
        ),
        None => false,
    };
    if !inclusion_ok {
        report.errors.push(format!(
            "range `{}`: Merkle inclusion of commitment leaf failed",
            item.path
        ));
    }

    let (lower_ok, upper_ok, proof_error) = match root_norm {
        Some(root_norm) => verify_range_proofs_with_seed(root_norm, item, verifier_seed),
        None => (false, false, Some("issuer_root is invalid".to_string())),
    };
    if !lower_ok || !upper_ok {
        report.errors.push(format!(
            "range `{}`: Bulletproof verification failed ({})",
            item.path,
            proof_error.unwrap_or_else(|| "unknown".to_string())
        ));
    }
    let valid = path_ok && inclusion_ok && lower_ok && upper_ok;
    let error = if valid {
        None
    } else {
        let mut parts = Vec::new();
        if !path_ok {
            parts.push("invalid or duplicate path".to_string());
        }
        if !inclusion_ok {
            parts.push("Merkle inclusion failed".to_string());
        }
        if !lower_ok {
            parts.push("lower Bulletproof failed".to_string());
        }
        if !upper_ok {
            parts.push("upper Bulletproof failed".to_string());
        }
        Some(parts.join("; "))
    };
    (
        RangeCheckReport {
            path: item.path.clone(),
            valid,
            merkle_inclusion_valid: inclusion_ok,
            proof_lower_valid: lower_ok,
            proof_upper_valid: upper_ok,
            error,
        },
        inclusion_ok,
    )
}

fn verify_header_and_claims(
    mode: &str,
    header: &ProofHeader,
    disclosures: &[DisclosureReveal],
    ranges: &[RangeItem],
    nonce: Option<&str>,
    opts: &VerifyOptions,
) -> VerifyReport {
    let mut report = VerifyReport {
        schema: VERIFY_REPORT_SCHEMA.to_string(),
        mode: mode.to_string(),
        issuer_signature_valid: false,
        merkle_inclusion_valid: false,
        zk_range_proof_valid: false,
        zero_knowledge: false,
        disclosures_are_plaintext: !disclosures.is_empty(),
        expired: opts.now_unix >= header.metadata.expires_at,
        verdict: "invalid".to_string(),
        disclosure_count: disclosures.len(),
        range_count: ranges.len(),
        range_proofs: Vec::new(),
        checks: ReportChecks {
            schema_supported: true,
            ..ReportChecks::default()
        },
        errors: Vec::new(),
        warnings: Vec::new(),
        checked_at: opts.now_unix,
    };

    let claim_count = disclosures.len() + ranges.len();
    let mut shape_ok = claim_count > 0 && claim_count <= MAX_CLAIMS;
    if claim_count == 0 {
        report
            .errors
            .push("proof object contains no disclosures and no range proofs".to_string());
    }
    if claim_count > MAX_CLAIMS {
        report
            .errors
            .push(format!("proof object exceeds the {MAX_CLAIMS}-claim limit"));
    }
    match mode {
        "zk_range" if ranges.len() == 1 && disclosures.is_empty() => {}
        "disclosure" if !disclosures.is_empty() && ranges.is_empty() => {}
        "presentation" => {}
        _ => {
            shape_ok = false;
            report
                .errors
                .push("proof object shape does not match its declared schema".to_string());
        }
    }

    let mut root_bytes: Option<[u8; 32]> = None;
    let mut root_norm: Option<String> = None;
    let metadata_inclusion_ok =
        verify_metadata_header(header, opts, &mut report, &mut root_bytes, &mut root_norm);

    let mut seen_paths = BTreeSet::new();
    let mut leaves_ok = true;
    for reveal in disclosures {
        if !verify_reveal(reveal, root_bytes, &mut seen_paths, &mut report) {
            leaves_ok = false;
        }
    }

    let mut all_ranges_ok = !ranges.is_empty();
    for item in ranges {
        let (range_report, inclusion_ok) = verify_range_item(
            item,
            root_bytes,
            root_norm.as_deref(),
            opts.rng_seed,
            &mut seen_paths,
            &mut report,
        );
        if !inclusion_ok {
            leaves_ok = false;
        }
        if !range_report.valid {
            all_ranges_ok = false;
        }
        report.range_proofs.push(range_report);
    }
    if ranges.is_empty() {
        all_ranges_ok = false;
    }

    report.checks.leaf_inclusions_valid = leaves_ok && metadata_inclusion_ok;
    report.merkle_inclusion_valid = metadata_inclusion_ok && leaves_ok;
    report.zk_range_proof_valid = !ranges.is_empty() && all_ranges_ok;
    report.checks.range_proofs_valid = report.zk_range_proof_valid;

    // --- optional caller pins ---
    let mut pins_ok = true;
    if let Some(expected) = &opts.expected_issuer_public_key {
        let matches = match (
            parse_hex_exact::<32>(expected, "expected issuer key"),
            parse_hex_exact::<32>(&header.issuer, "issuer"),
        ) {
            (Ok(expected), Ok(actual)) => expected == actual,
            _ => false,
        };
        report.checks.expected_issuer_matches = Some(matches);
        if !matches {
            pins_ok = false;
            report
                .errors
                .push("issuer public key does not match the caller-pinned key".to_string());
        }
    }
    if let Some(expected) = &opts.expected_root {
        let matches = match (
            parse_hex_exact::<32>(expected, "expected root"),
            parse_hex_exact::<32>(&header.issuer_root, "issuer_root"),
        ) {
            (Ok(expected), Ok(actual)) => expected == actual,
            _ => false,
        };
        report.checks.expected_root_matches = Some(matches);
        if !matches {
            pins_ok = false;
            report
                .errors
                .push("issuer_root does not match the caller-pinned root".to_string());
        }
    }
    if let Some(expected) = &opts.expected_nonce {
        let matches = nonce == Some(expected.as_str());
        report.checks.expected_nonce_matches = Some(matches);
        if !matches {
            pins_ok = false;
            report
                .errors
                .push("presentation nonce does not match the caller-expected nonce".to_string());
        }
    }

    let core_ok = shape_ok
        && report.checks.metadata_binding_valid
        && report.checks.metadata_inclusion_valid
        && report.issuer_signature_valid
        && report.merkle_inclusion_valid
        && (ranges.is_empty() || report.zk_range_proof_valid)
        && !report.expired
        && report.checks.issued_at_not_in_future
        && pins_ok
        && report.errors.is_empty();
    report.verdict = if core_ok {
        "valid".to_string()
    } else {
        "invalid".to_string()
    };
    report.disclosures_are_plaintext = !disclosures.is_empty();
    report.zero_knowledge =
        core_ok && !ranges.is_empty() && disclosures.is_empty() && report.zk_range_proof_valid;
    report
}
