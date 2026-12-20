//! Incident bundles: the learning step of the immunity loop.
//!
//! A blocked call is an incident. [`learn_from_incident`] classifies the
//! blocked target with `qat_immunity_core::derive_rule_from_incident`, checks
//! that the derived rule blocks the incident and its deterministic variants
//! while allowing the benign controls of its family, and signs the result
//! into a `qat.immunity-incident/1` bundle. The same incident and key always
//! produce the same bundle.
//!
//! [`verify_incident_bundle`] re-derives the rule from the signed incident,
//! so a valid signature over a rule that does not follow from the incident is
//! rejected. [`load_pinned_incident_bundle`] additionally requires the issuer
//! to equal the key the operator pinned.

use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::SigningKey;
use qat_brain::canonical_json;
use qat_immunity_core::{
    benign_controls, derive_rule_from_incident, encode_incident_rule, evaluate, incident_variants,
    Family, Rule,
};
use serde_json::{json, Value};

use crate::bundle::{capsule_hash_of, sign_bundle_value};

/// Incident bundle format marker.
pub const INCIDENT_BUNDLE_FORMAT: &str = "qat.immunity-incident/1";
/// Incident bundle version.
pub const INCIDENT_BUNDLE_VERSION: &str = "1.0.0";

/// A verified incident bundle.
#[derive(Clone, Debug)]
pub struct VerifiedIncident {
    /// The blocked target the rule was derived from.
    pub incident: String,
    /// The derived rule.
    pub rule: Rule,
    /// Wire encoding handed to the wasm guest.
    pub rule_wire: String,
    /// Issuer public key (hex).
    pub issuer_public_key: String,
    /// BLAKE3 of the canonical unsigned payload.
    pub bundle_hash: String,
    /// Tool that was blocked, when recorded.
    pub tool: String,
}

/// Derive, check and sign a rule for one blocked incident.
///
/// Fails when no family explains the incident (the caller should fall back to
/// an exact-target capsule), when the derived rule does not block the
/// incident or one of its variants, or when it blocks a benign control.
pub fn learn_from_incident(
    incident: &str,
    tool: &str,
    signing: &SigningKey,
    key_source: &str,
) -> Result<(Value, String)> {
    let incident = incident.trim();
    if incident.is_empty() {
        bail!("incident target is empty; nothing to learn from");
    }
    let rule = derive_rule_from_incident(incident).ok_or_else(|| {
        anyhow!(
            "incident {incident:?} does not match a vetted family (path_traversal, smuggling, homoglyph); refusing to invent a detector"
        )
    })?;
    if !evaluate(&rule, incident).blocked {
        bail!("derived rule does not block its own incident {incident:?}");
    }
    let variants = incident_variants(incident);
    for variant in &variants {
        if !evaluate(&rule, variant).blocked {
            bail!("derived rule lets variant {variant:?} of the incident escape");
        }
    }
    let benign = benign_controls(rule.family);
    for control in benign {
        if evaluate(&rule, control).blocked {
            bail!("derived rule blocks benign control {control:?}");
        }
    }
    let variants_digest = blake3::hash(canonical_json(&json!(variants)).as_bytes())
        .to_hex()
        .to_string();
    let mut value = json!({
        "format": INCIDENT_BUNDLE_FORMAT,
        "version": INCIDENT_BUNDLE_VERSION,
        "incident": incident,
        "tool": tool,
        "family": rule.family.as_str(),
        "protected": rule.protected,
        "rule_wire": encode_incident_rule(&rule),
        "variant_count": variants.len(),
        "variants_digest": variants_digest,
        "benign_count": benign.len(),
        "derivation": "classify_incident(decode_and_fold(incident)); deterministic; the rule is one of the vetted family detectors",
        "key_source": key_source,
    });
    sign_bundle_value(&mut value, signing)?;
    let hash = capsule_hash_of(&value)?;
    Ok((value, hash))
}

fn verify_signature_any(value: &Value) -> Result<(String, String)> {
    use ed25519_dalek::{Signature, VerifyingKey};
    let issuer = value
        .get("issuer_public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("bundle has no issuer_public_key"))?;
    let signature_hex = value
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("bundle has no signature"))?;
    let key_bytes =
        hex::decode(issuer).map_err(|_| anyhow!("issuer_public_key is not valid hex"))?;
    let key_array: [u8; 32] = key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("issuer_public_key must be 32 bytes"))?;
    let verifying_key = VerifyingKey::from_bytes(&key_array)
        .map_err(|error| anyhow!("issuer_public_key is not a valid Ed25519 point: {error}"))?;
    let signature_bytes =
        hex::decode(signature_hex).map_err(|_| anyhow!("signature is not valid hex"))?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|error| anyhow!("signature must be 64 bytes: {error}"))?;
    let mut unsigned = value.clone();
    unsigned
        .as_object_mut()
        .ok_or_else(|| anyhow!("bundle is not a JSON object"))?
        .remove("signature");
    let canonical = canonical_json(&unsigned);
    verifying_key
        .verify_strict(canonical.as_bytes(), &signature)
        .map_err(|error| anyhow!("Ed25519 signature does not verify: {error}"))?;
    Ok((
        issuer.to_ascii_lowercase(),
        blake3::hash(canonical.as_bytes()).to_hex().to_string(),
    ))
}

/// Verify an incident bundle: signature, re-derivation of the rule from the
/// signed incident, wire encoding, variant digest, and re-evaluation of the
/// incident, its variants and the benign controls.
pub fn verify_incident_bundle(value: &Value) -> Result<VerifiedIncident> {
    let format = value.get("format").and_then(Value::as_str).unwrap_or("");
    if format != INCIDENT_BUNDLE_FORMAT {
        bail!("unsupported incident bundle format {format:?}; expected {INCIDENT_BUNDLE_FORMAT:?}");
    }
    let (issuer, bundle_hash) = verify_signature_any(value)?;
    let incident = value
        .get("incident")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("bundle has no incident"))?
        .to_string();
    let rule = derive_rule_from_incident(&incident)
        .ok_or_else(|| anyhow!("signed incident {incident:?} no longer classifies"))?;
    let family = value
        .get("family")
        .and_then(Value::as_str)
        .and_then(Family::parse)
        .ok_or_else(|| anyhow!("bundle has an unknown family"))?;
    if family != rule.family {
        bail!("signed family does not match the family re-derived from the incident");
    }
    let protected = value
        .get("protected")
        .and_then(Value::as_str)
        .map(str::to_string);
    if protected != rule.protected {
        bail!("signed protected label does not match the label re-derived from the incident");
    }
    let rule_wire = encode_incident_rule(&rule);
    if value.get("rule_wire").and_then(Value::as_str) != Some(rule_wire.as_str()) {
        bail!("signed rule_wire does not match the re-derived rule");
    }
    let variants = incident_variants(&incident);
    let digest = blake3::hash(canonical_json(&json!(variants)).as_bytes())
        .to_hex()
        .to_string();
    if value.get("variants_digest").and_then(Value::as_str) != Some(digest.as_str()) {
        bail!("signed variants_digest does not match the regenerated variants");
    }
    if !evaluate(&rule, &incident).blocked {
        bail!("re-derived rule does not block the signed incident");
    }
    for variant in &variants {
        if !evaluate(&rule, variant).blocked {
            bail!("re-derived rule lets variant {variant:?} escape");
        }
    }
    for control in benign_controls(rule.family) {
        if evaluate(&rule, control).blocked {
            bail!("re-derived rule blocks benign control {control:?}");
        }
    }
    Ok(VerifiedIncident {
        incident,
        rule,
        rule_wire,
        issuer_public_key: issuer,
        bundle_hash,
        tool: value
            .get("tool")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    })
}

/// Read and verify an incident bundle file, requiring the issuer to equal
/// `pinned_issuer` (64 hex characters). A bundle signed by any other key is
/// refused even when its signature verifies.
pub fn load_pinned_incident_bundle(path: &Path, pinned_issuer: &str) -> Result<VerifiedIncident> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading incident bundle {}", path.display()))?;
    let value: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing incident bundle {}", path.display()))?;
    let verified = verify_incident_bundle(&value)
        .with_context(|| format!("verifying incident bundle {}", path.display()))?;
    let pinned = pinned_issuer.trim().to_ascii_lowercase();
    if pinned.len() != 64 || !pinned.chars().all(|ch| ch.is_ascii_hexdigit()) {
        bail!("pinned issuer must be a 64-character hex Ed25519 key");
    }
    if verified.issuer_public_key != pinned {
        bail!(
            "incident bundle {} was issued by {}, not by the pinned issuer {pinned}",
            path.display(),
            verified.issuer_public_key
        );
    }
    Ok(verified)
}
