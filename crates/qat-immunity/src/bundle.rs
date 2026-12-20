//! Signed immunity bundles: deterministic payload, Ed25519 signature and
//! re-executable verification.
//!
//! The bundle is a plain JSON document. `signature` is Ed25519 over the
//! canonical JSON (sorted keys, `qat_brain::canonical_json`) of every other
//! field. `capsule_hash` is BLAKE3 over the same canonical payload.
//!
//! Verification is not just a signature check: it re-derives the rule from
//! `(family, seed)`, compares it to the signed `rule` object, regenerates the
//! mutation corpus, checks `mutation_count` and `mutation_digest`, and
//! re-evaluates every mutation (must block) and every benign control (must be
//! allowed). A signed bundle is therefore a reproducible claim, not a blob.

use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use qat_brain::canonical_json;
use qat_immunity_core::{
    benign_controls, derive_attack, derive_rule, evaluate, generate_mutations, Family, Rule,
    MUTATION_TARGET,
};
use serde_json::{json, Value};

/// Bundle format marker. Distinct from the v1.2 `qat.immunity-capsule/1`
/// exact-target capsule (see docs/IMMUNITY.md).
pub const BUNDLE_FORMAT: &str = "qat.immunity-bundle/2";
/// Bundle format version.
pub const BUNDLE_VERSION: &str = "2.0.0";
/// Minimum number of mutations a signed bundle must verify (task floor 500).
pub const MIN_MUTATION_COUNT: usize = 500;
/// Domain separator for the deterministic demo signing key. NOT secret.
pub const DEMO_KEY_DOMAIN: &[u8] = b"qat.immunity.demo-key.v2\0";
/// `key_source` label used when the signing key is derived from the seed.
pub const DEMO_KEY_SOURCE: &str = "seed-derived-demo-key";
/// `key_source` label used for an explicitly supplied 32-byte hex key file.
pub const KEY_FILE_SOURCE: &str = "key-file";

/// Parse a seed given as decimal or `0x`-prefixed hex.
pub fn parse_seed(raw: &str) -> Result<u64> {
    let text = raw.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        if hex.is_empty() {
            bail!("invalid seed `{raw}`: empty hex");
        }
        u64::from_str_radix(hex, 16).map_err(|_| anyhow!("invalid hex seed `{raw}`"))
    } else {
        text.parse::<u64>()
            .map_err(|_| anyhow!("invalid decimal seed `{raw}`"))
    }
}

/// Canonical seed string (`0x` + 16 lowercase hex digits).
pub fn format_seed(seed: u64) -> String {
    format!("0x{seed:016x}")
}

/// A reproducible demo key derived from the seed. It is **public**: anyone can
/// recompute it, so it proves format/verification plumbing but not authority.
/// Use [`load_signing_key`] with `--key-file` for a real key.
pub fn demo_signing_key(seed: u64) -> SigningKey {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DEMO_KEY_DOMAIN);
    hasher.update(&seed.to_be_bytes());
    let hash = hasher.finalize();
    let bytes: [u8; 32] = *hash.as_bytes();
    SigningKey::from_bytes(&bytes)
}

/// Load a signing key from a file holding 64 hex characters (a 32-byte seed).
pub fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading signing key {}", path.display()))?;
    let text = raw.trim();
    let bytes = hex::decode(text)
        .with_context(|| format!("signing key {} is not valid hex", path.display()))?;
    let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        anyhow!(
            "signing key {} must be 32 bytes (64 hex chars); generate one with `qat-immunity keygen --out <file>`",
            path.display()
        )
    })?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Sign a bundle value in place: remove any existing signature, canonicalize
/// the remainder, sign it and store the hex signature. Used by `build_bundle`
/// and by tamper tests that need a validly signed but semantically wrong doc.
pub fn sign_bundle_value(value: &mut Value, signing: &SigningKey) -> Result<()> {
    let object = value
        .as_object_mut()
        .ok_or_else(|| anyhow!("bundle is not a JSON object"))?;
    object.remove("signature");
    object.insert(
        "issuer_public_key".to_string(),
        json!(hex::encode(signing.verifying_key().to_bytes())),
    );
    let canonical = canonical_json(value);
    let signature = signing.sign(canonical.as_bytes());
    value["signature"] = json!(hex::encode(signature.to_bytes()));
    Ok(())
}

/// JSON description of a derived rule. Both derivation and verification build
/// this from [`Rule`], so the signed `rule` field cannot drift from the code.
pub fn rule_json(rule: &Rule) -> Value {
    let detector = match rule.family {
        Family::PathTraversal => "path_escape_after_normalization",
        Family::Homoglyph => "exact_confusable_label_match",
        Family::Smuggling => "crlf_or_line_break_after_normalization",
    };
    json!({
        "id": rule.id(),
        "family": rule.family.as_str(),
        "protected": rule.protected,
        "detector": detector,
        "normalization": [
            "percent_decode+fold<=256",
            "html_entity_decode_curated",
            "unicode_confusable_fold_curated",
            "strip_zero_width_combining_controls",
            "unicode_newlines_to_lf",
            "lowercase_ascii",
            "backslash_to_slash_for_paths"
        ],
        "derivation": "deterministic function of (family, seed); not fitted to the mutation corpus"
    })
}

/// BLAKE3 digest of the canonical mutation corpus.
pub fn mutation_digest(family: Family, seed: u64, mutations: &[String]) -> String {
    let doc = json!({
        "domain": "qat.immunity.mutations.v2",
        "family": family.as_str(),
        "seed": format_seed(seed),
        "mutations": mutations,
    });
    blake3::hash(canonical_json(&doc).as_bytes())
        .to_hex()
        .to_string()
}

/// BLAKE3 digest of the canonical benign-control corpus.
pub fn benign_digest(family: Family, controls: &[&str]) -> String {
    let doc = json!({
        "domain": "qat.immunity.benign.v2",
        "family": family.as_str(),
        "controls": controls,
    });
    blake3::hash(canonical_json(&doc).as_bytes())
        .to_hex()
        .to_string()
}

/// Summary of the in-process rule verification that gates signing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopReport {
    /// Filter family.
    pub family: Family,
    /// PRNG seed.
    pub seed: u64,
    /// Base attack target.
    pub attack_target: String,
    /// Number of mutations in the corpus (>= 500).
    pub mutation_count: usize,
    /// Number of mutations that were blocked (must equal `mutation_count`).
    pub blocked: usize,
    /// Number of benign controls.
    pub benign_count: usize,
    /// Number of benign controls allowed (must equal `benign_count`).
    pub benign_allowed: usize,
    /// BLAKE3 digest of the canonical mutation corpus.
    pub mutation_digest: String,
    /// BLAKE3 digest of the canonical benign corpus.
    pub benign_digest: String,
}

impl LoopReport {
    /// JSON summary for CLI output.
    pub fn to_json(&self) -> Value {
        json!({
            "family": self.family.as_str(),
            "seed": format_seed(self.seed),
            "attack_target": self.attack_target,
            "mutation_count": self.mutation_count,
            "blocked": self.blocked,
            "benign_count": self.benign_count,
            "benign_allowed": self.benign_allowed,
            "mutation_digest": self.mutation_digest,
            "benign_digest": self.benign_digest,
            "rule_id": derive_rule(self.family, self.seed).id(),
        })
    }
}

/// Result of building (and signing) a bundle.
pub struct BuiltBundle {
    /// The signed JSON bundle.
    pub value: Value,
    /// BLAKE3 over the canonical unsigned payload (used in file names).
    pub capsule_hash: String,
    /// In-process verification evidence.
    pub report: LoopReport,
}

/// Compute the BLAKE3 capsule hash for a signed bundle value.
pub fn capsule_hash_of(value: &Value) -> Result<String> {
    let unsigned = unsigned_payload(value)?;
    Ok(blake3::hash(canonical_json(&unsigned).as_bytes())
        .to_hex()
        .to_string())
}

fn unsigned_payload(value: &Value) -> Result<Value> {
    let mut payload = value.clone();
    payload
        .as_object_mut()
        .ok_or_else(|| anyhow!("bundle is not a JSON object"))?
        .remove("signature");
    Ok(payload)
}

/// Run the closed loop and sign the result.
///
/// Steps: derive attack + rule from `(family, seed)`, generate the mutation
/// corpus, evaluate every mutation and every benign control, refuse to sign on
/// any failure, then sign the canonical payload.
pub fn build_bundle(
    seed: u64,
    family: Family,
    description: Option<&str>,
    signing: &SigningKey,
    key_source: &str,
) -> Result<BuiltBundle> {
    let attack = derive_attack(family, seed);
    let rule = derive_rule(family, seed);
    let mutations = generate_mutations(family, seed);
    if mutations.len() < MIN_MUTATION_COUNT {
        bail!(
            "mutation generator produced only {} mutations for {} seed {} (minimum {})",
            mutations.len(),
            family.as_str(),
            format_seed(seed),
            MIN_MUTATION_COUNT
        );
    }
    let blocked = mutations
        .iter()
        .filter(|candidate| evaluate(&rule, candidate).blocked)
        .count();
    let benign = benign_controls(family);
    let benign_allowed = benign
        .iter()
        .filter(|candidate| !evaluate(&rule, candidate).blocked)
        .count();
    if blocked != mutations.len() {
        let escaped = mutations
            .iter()
            .find(|candidate| !evaluate(&rule, candidate).blocked)
            .map(String::as_str)
            .unwrap_or("");
        bail!(
            "rule '{}' failed verification: {}/{} mutations blocked; first escape: {:?}",
            rule.id(),
            blocked,
            mutations.len(),
            escaped
        );
    }
    if benign_allowed != benign.len() {
        let false_positive = benign
            .iter()
            .find(|candidate| evaluate(&rule, candidate).blocked)
            .copied()
            .unwrap_or("");
        bail!(
            "rule '{}' failed benign controls: {}/{} allowed; first false positive: {:?}",
            rule.id(),
            benign_allowed,
            benign.len(),
            false_positive
        );
    }

    let mutation_digest_value = mutation_digest(family, seed, &mutations);
    let benign_digest_value = benign_digest(family, benign);
    let description_value = description.unwrap_or(&attack.description).to_string();

    let mut value = json!({
        "format": BUNDLE_FORMAT,
        "version": BUNDLE_VERSION,
        "family": family.as_str(),
        "seed": format_seed(seed),
        "attack": {
            "description": description_value,
            "target": attack.target,
        },
        "rule": rule_json(&rule),
        "mutation_count": mutations.len(),
        "mutation_digest": mutation_digest_value,
        "benign_count": benign.len(),
        "benign_digest": benign_digest_value,
        "key_source": key_source,
    });
    sign_bundle_value(&mut value, signing)?;
    let capsule_hash = capsule_hash_of(&value)?;

    let report = LoopReport {
        family,
        seed,
        attack_target: attack.target,
        mutation_count: mutations.len(),
        blocked,
        benign_count: benign.len(),
        benign_allowed,
        mutation_digest: mutation_digest_value,
        benign_digest: benign_digest_value,
    };
    Ok(BuiltBundle {
        value,
        capsule_hash,
        report,
    })
}

/// Result of re-verifying a signed bundle.
#[derive(Clone, Debug)]
pub struct VerifiedBundle {
    /// Family recovered from the bundle and re-checked against the rule.
    pub family: Family,
    /// Seed recovered from the bundle.
    pub seed: u64,
    /// Issuer Ed25519 public key (hex) embedded in the bundle.
    pub issuer_public_key: String,
    /// BLAKE3 over the canonical unsigned payload.
    pub capsule_hash: String,
    /// Verified mutation count.
    pub mutation_count: usize,
    /// Verified mutation digest.
    pub mutation_digest: String,
    /// The rule re-derived from `(family, seed)`.
    pub rule: Rule,
    /// Base attack target re-derived from `(family, seed)`.
    pub attack_target: String,
}

fn verify_signature(value: &Value) -> Result<(String, String)> {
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
    let unsigned = unsigned_payload(value)?;
    let canonical = canonical_json(&unsigned);
    verifying_key
        .verify_strict(canonical.as_bytes(), &signature)
        .map_err(|error| anyhow!("Ed25519 signature does not verify: {error}"))?;
    Ok((
        issuer.to_string(),
        blake3::hash(canonical.as_bytes()).to_hex().to_string(),
    ))
}

/// Verify a signed bundle end to end.
///
/// Checks, in order: format/version; Ed25519 signature over the canonical
/// unsigned payload; `rule` equals the rule re-derived from `(family, seed)`;
/// `attack.target` equals the re-derived base attack; `mutation_count` and
/// `mutation_digest` match a freshly generated corpus; every mutation is
/// blocked; every benign control is allowed.
pub fn verify_bundle(value: &Value) -> Result<VerifiedBundle> {
    let format = value.get("format").and_then(Value::as_str).unwrap_or("");
    if format != BUNDLE_FORMAT {
        bail!("unsupported bundle format `{format}`; expected `{BUNDLE_FORMAT}`");
    }
    let version = value.get("version").and_then(Value::as_str).unwrap_or("");
    if version != BUNDLE_VERSION {
        bail!("unsupported bundle version `{version}`; expected `{BUNDLE_VERSION}`");
    }
    let (issuer, capsule_hash) = verify_signature(value)?;

    let family = value
        .get("family")
        .and_then(Value::as_str)
        .and_then(Family::parse)
        .ok_or_else(|| anyhow!("bundle has an unknown `family`"))?;
    let seed = parse_seed(
        value
            .get("seed")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("bundle has no `seed`"))?,
    )?;

    let rule = derive_rule(family, seed);
    let expected_rule = rule_json(&rule);
    if value.get("rule") != Some(&expected_rule) {
        bail!(
            "signed rule does not match the deterministic derivation for {} seed {}",
            family.as_str(),
            format_seed(seed)
        );
    }
    let attack = derive_attack(family, seed);
    let signed_target = value
        .get("attack")
        .and_then(|attack| attack.get("target"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("bundle has no attack.target"))?;
    if signed_target != attack.target {
        bail!("signed attack.target does not match the deterministic attack for this seed");
    }

    let mutations = generate_mutations(family, seed);
    let signed_count = value
        .get("mutation_count")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("bundle has no numeric `mutation_count`"))?
        as usize;
    if signed_count != mutations.len() {
        bail!(
            "signed mutation_count {} does not match the regenerated corpus ({})",
            signed_count,
            mutations.len()
        );
    }
    if mutations.len() < MIN_MUTATION_COUNT {
        bail!(
            "regenerated corpus has only {} mutations (minimum {})",
            mutations.len(),
            MIN_MUTATION_COUNT
        );
    }
    let digest = mutation_digest(family, seed, &mutations);
    let signed_digest = value
        .get("mutation_digest")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("bundle has no `mutation_digest`"))?;
    if signed_digest != digest {
        bail!("signed mutation_digest does not match the regenerated corpus");
    }
    let blocked = mutations
        .iter()
        .filter(|candidate| evaluate(&rule, candidate).blocked)
        .count();
    if blocked != mutations.len() {
        bail!(
            "derived rule '{}' blocks only {}/{} regenerated mutations",
            rule.id(),
            blocked,
            mutations.len()
        );
    }
    let benign = benign_controls(family);
    let benign_digest_value = benign_digest(family, benign);
    if value.get("benign_digest").and_then(Value::as_str) != Some(benign_digest_value.as_str()) {
        bail!("signed benign_digest does not match the benign control corpus");
    }
    let benign_allowed = benign
        .iter()
        .filter(|candidate| !evaluate(&rule, candidate).blocked)
        .count();
    if benign_allowed != benign.len() {
        bail!(
            "derived rule '{}' allows only {}/{} benign controls",
            rule.id(),
            benign_allowed,
            benign.len()
        );
    }

    Ok(VerifiedBundle {
        family,
        seed,
        issuer_public_key: issuer,
        capsule_hash,
        mutation_count: mutations.len(),
        mutation_digest: digest,
        rule,
        attack_target: attack.target,
    })
}

/// Read and verify a bundle file.
pub fn verify_bundle_file(path: &Path) -> Result<VerifiedBundle> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading bundle {}", path.display()))?;
    let value: Value =
        serde_json::from_str(&raw).with_context(|| format!("parsing bundle {}", path.display()))?;
    verify_bundle(&value).with_context(|| format!("verifying bundle {}", path.display()))
}

/// Build the `capsules/deny-rules.json`-shaped projection for a signed bundle.
///
/// **Honest limit:** the v1.2 `CapsuleRule` matcher is exact-target only
/// (`target` equality or `target_suffix`), so this projection blocks the
/// observed seed target, not its mutated family. The normalized family filter
/// is carried in `rule.filter` as a documented extension for a proxy that
/// understands it; `qat proxy` v1.2 ignores it.
pub fn deny_rules_store(bundle: &Value, capsule_hash: &str) -> Result<Value> {
    let family = bundle
        .get("family")
        .and_then(Value::as_str)
        .and_then(Family::parse)
        .ok_or_else(|| anyhow!("bundle has an unknown `family`"))?;
    let seed = parse_seed(
        bundle
            .get("seed")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("bundle has no `seed`"))?,
    )?;
    let target = bundle
        .get("attack")
        .and_then(|attack| attack.get("target"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("bundle has no attack.target"))?;
    let issuer = bundle
        .get("issuer_public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("bundle has no issuer_public_key"))?;
    let rule = derive_rule(family, seed);
    Ok(json!({
        "format": "qat.capsule-deny-rules/1",
        "rules": [{
            "capsule_hash": capsule_hash,
            "issuer_public_key": issuer,
            "rule": {
                "tool": "",
                "action": "immunity.evaluate",
                "target": target,
                "target_suffix": "",
                "match_any_target": false,
                "filter": {
                    "rule_id": rule.id(),
                    "family": family.as_str(),
                    "normalized": true,
                    "bundle_format": BUNDLE_FORMAT,
                    "note": "v1.2 CapsuleRule matches the exact target only; this normalized filter needs qat-immunity evaluate integration"
                }
            },
            "source_record_id": "",
            "applied_at_us": null
        }]
    }))
}

/// Build the full artifact set for a seed: the signed bundle plus the
/// deny-rule projection. Returns the bundle, its hash, report and the JSON
/// value for `deny-rules.json`.
pub fn build_and_project(
    seed: u64,
    family: Family,
    description: Option<&str>,
    signing: &SigningKey,
    key_source: &str,
) -> Result<(BuiltBundle, Value)> {
    let built = build_bundle(seed, family, description, signing, key_source)?;
    let projection = deny_rules_store(&built.value, &built.capsule_hash)?;
    Ok((built, projection))
}

/// Fixed corpus target reported for documentation/tests.
pub const EXPECTED_MUTATION_TARGET: usize = MUTATION_TARGET;
