//! Selective-disclosure **redacted projections** of signed Sijill proofs.
//!
//! A signed `.qat-proof` cannot be edited without invalidating its BLAKE3
//! record hashes and Ed25519 signatures. `qat proof redact` therefore does not
//! claim to produce a still-signed proof: it builds a separate
//! `qat.redacted-proof/2` **projection** document in which selected field
//! values are replaced by hiding commitments (plus optional openings
//! for fields the holder chooses to reveal). The document carries:
//!
//! * a reference to the original proof (`head`, `ledger_public_key`,
//!   `bundle_hash`, `proof_sha256`, record count) so a verifier can tie the
//!   projection to the exact signed original. `bundle_hash` and
//!   `proof_sha256` are omitted while any field stays hidden, because those
//!   unsalted hashes would confirm a guess of the hidden field;
//! * the `redactions` manifest (JSON Pointer path, commitment, type,
//!   revealed flag, and the salt only when the field is revealed) and
//!   `openings` (salt + value for revealed redactions). Hidden salts stay
//!   with the holder;
//! * the `projection` tree (the original proof JSON with redacted values
//!   replaced by `{"$qat_redacted": "<commitment>"}`);
//! * a fixed verifier `recipe` and an explicit notice that the Ed25519
//!   signature covers the **original** proof only, never the redacted content.
//!
//! Verification is recomputation, not trust:
//!
//! * **Without `--original` or without `--public-key`** the result is
//!   `rejected`. Internal consistency is not a pass, and a verifier who sees
//!   only the projection cannot confirm that a hidden commitment belongs to
//!   the signed original.
//! * **With `--original`, `--public-key`, and the holder salts** the verifier
//!   verifies the original proof end to end, recomputes every commitment, and
//!   requires `projection` to equal the original with only the listed
//!   redactions replaced by their markers. Only then does it report
//!   `verified-against-original`. That auditor learns the hidden values from
//!   the original.
//!
//! Fundamental limits (see `docs/PRIVACY.md`): hiding holds only while the
//! salt stays secret; commitments are not encryption and not a zero-knowledge
//! proof; the original file is not modified or erased.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, bail, Context, Result};
use qat_core_lib::ledger::{SijillBundle, SIJILL_FORMAT};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Format tag of a redacted projection document.
pub const FORMAT: &str = "qat.redacted-proof/2";
/// Document kind; deliberately not a signed proof or a zero-knowledge proof.
pub const KIND: &str = "redacted-projection";
/// Format tag of a verification report.
pub const REPORT_FORMAT: &str = "qat.redacted-proof-verify/1";
/// Commitment scheme identifier. Shared with `qat-zk`.
pub const COMMITMENT_SCHEME: &str = qat_zk::commit::SCHEME;
/// Domain-separation prefix for field commitments.
pub const COMMITMENT_DOMAIN: &str = "qat-hide-commit/1/field";
/// Hash used for commitments.
pub const COMMITMENT_HASH: &str = "BLAKE3-256";
/// Description of the commitment descriptor.
pub const COMMITMENT_DESCRIPTOR: &str =
    "canonical_json({\"path\": JSON Pointer of the redacted value, \"value\": redacted JSON value})";
/// Description of the commitment preimage.
pub const COMMITMENT_PREIMAGE: &str = "domain || 0x00 || salt[32] || 0x00 || descriptor";
/// Key of the marker object that replaces a redacted value in `projection`.
pub const MARKER_KEY: &str = "$qat_redacted";
/// Name of the verifier implementation recorded in the document.
pub const VERIFIER_NAME: &str = "qat-redact/1";

/// Human-readable disclaimer embedded in (and enforced by the verifier for)
/// every redacted projection.
pub const NOTICE: &str = "REDACTED PROJECTION - NOT A SIGNED QAT PROOF. Ed25519 and BLAKE3 signature/chain verification applies to the original unredacted .qat-proof only. This projection has been modified, so the original signature does NOT cover it. Verify with: qat proof verify-redacted <THIS FILE> --original <ORIGINAL.qat-proof> [--public-key <LEDGER_HEX>].";

/// Fixed verifier recipe. `verify_redacted_document` rejects a document whose
/// recipe differs from this list, so a tampered recipe cannot describe checks
/// that are not actually performed.
pub const RECIPE: &[&str] = &[
    "1. Require format=qat.redacted-proof/2, kind=redacted-projection, verifier=qat-redact/1, the fixed notice, and this exact recipe.",
    "2. Require every redaction path to be a unique JSON Pointer with no redaction nested inside another; require the value at that path in projection to be {\"$qat_redacted\": commitment}; require commitment to be 64 lowercase hex. A revealed redaction carries its salt. A hidden redaction omits its salt.",
    "3. For every opening, require a matching revealed redaction with the same salt and value_type; recompute commitment = hex(BLAKE3('qat-hide-commit/1/field' || 0x00 || salt[32] || 0x00 || canonical_json({path, value}))) and require equality with the manifest commitment.",
    "4. Require every revealed redaction to have exactly one opening and every hidden redaction to have none.",
    "5. Compare unredacted projection fields format, issued_at_us, ledger_public_key, bundle_hash and snapshot.head with the original reference; a mismatch is rejected. A match is only a consistency check, not proof of origin. When any field stays hidden, bundle_hash and proof_sha256 are omitted, and snapshot.head is omitted when that head id is hidden.",
    "6. WITHOUT --original, or WITHOUT --public-key, the result is rejected. Internal consistency is not a pass. A pass requires the signed original and a pinned ledger public key.",
    "7. WITH --original and --public-key: verify the original .qat-proof end to end (BLAKE3 chain, record and bundle Ed25519 signatures) and require --public-key to equal the ledger key. When original.proof_sha256 is present, require it to equal sha256(exact original bytes).",
    "8. WITH --original: require original head, ledger_public_key, bundle_hash, format, issued_at_us and record count to equal the original reference when those reference fields are present; recompute every redaction commitment from the original value at its path and the salt (the opening salt, or the holder salt for a hidden redaction); require every opening value to equal the original value. A hidden commitment cannot be checked without its holder salt.",
    "9. WITH --original: replace every redaction path in a copy of the original with its marker, blank bundle_hash and signature when any redaction stays hidden, and require the result to equal projection exactly. Report verified-against-original only when steps 7-9 pass; otherwise rejected.",
    "10. The redacted projection itself is never signed and is never covered by the original signature. The original file is not modified or erased. This document is not a zero-knowledge proof: a verifier who lacks the original cannot confirm that a hidden commitment belongs to the signed proof.",
];

/// Note carried in every verification report.
pub const REPORT_NOTE: &str = "Signature verification applies to the original .qat-proof only. A redacted projection is not signed; verified-against-original means the verifier checked the original's signatures and hash chain and recomputed every commitment and opening against it.";

/// A redacted projection of a signed Sijill proof.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedProjection {
    /// Must be [`FORMAT`].
    pub format: String,
    /// Must be [`KIND`].
    pub kind: String,
    /// Fixed disclaimer ([`NOTICE`]).
    pub notice: String,
    /// Fixed verifier implementation name.
    pub verifier: String,
    /// Creation time in Unix microseconds.
    pub created_at_us: i64,
    /// Reference to the signed original this projection was derived from.
    pub original: OriginalRef,
    /// Commitment scheme description.
    pub commitment: CommitmentSpec,
    /// One entry per redacted JSON value.
    pub redactions: Vec<Redaction>,
    /// Revealed redactions (salt + original value).
    pub openings: Vec<Opening>,
    /// The original proof JSON with redacted values replaced by markers.
    pub projection: Value,
    /// Fixed verifier recipe ([`RECIPE`]).
    pub recipe: Vec<String>,
    /// Salts for every redaction, including hidden ones. Never serialized
    /// into the public document. The holder keeps this map to open hidden
    /// commitments later.
    #[serde(skip)]
    pub holder_salts: BTreeMap<String, String>,
}

/// Reference to the signed original proof: the anchor a verifier ties back to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalRef {
    /// Original proof format marker (`qat-sijill/1`).
    pub format: String,
    /// Original `snapshot.head` (record id; empty for an empty ledger).
    pub head: String,
    /// Original ledger Ed25519 public key (hex).
    pub ledger_public_key: String,
    /// Original `bundle_hash` (BLAKE3 of the canonical signed payload).
    pub bundle_hash: String,
    /// Original `issued_at_us`.
    pub issued_at_us: i64,
    /// Number of records in the original snapshot.
    pub record_count: usize,
    /// SHA-256 (hex) of the exact original proof file bytes.
    pub proof_sha256: String,
}

/// Commitment scheme description carried in the document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitmentSpec {
    pub scheme: String,
    pub hash: String,
    pub domain: String,
    pub descriptor: String,
    pub preimage: String,
    pub salt_bytes: u8,
    pub encoding: String,
}

/// One redacted value: its path, salt, commitment, JSON type and whether it is
/// revealed in `openings`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redaction {
    /// RFC 6901 JSON Pointer into the original proof and the projection.
    pub path: String,
    /// Lowercase hex BLAKE3 commitment.
    pub commitment: String,
    /// Lowercase hex 32-byte salt. Present only when this redaction is
    /// revealed. A hidden redaction omits the salt so the commitment hides
    /// even a low-entropy value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
    /// JSON type of the redacted value (`string`, `number`, ...).
    pub value_type: String,
    /// Whether an opening for this path is included.
    pub revealed: bool,
}

/// A selectively revealed redaction: the same salt plus the original value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opening {
    /// JSON Pointer of the revealed redaction.
    pub path: String,
    /// Lowercase hex 32-byte salt (must equal the redaction's salt).
    pub salt: String,
    /// Original value at `path`.
    pub value: Value,
}

/// A verification check performed (or skipped) by the verifier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifyCheck {
    pub name: String,
    /// `pass` or `fail`.
    pub status: String,
    pub detail: String,
}

/// Result of verifying a redacted projection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifyReport {
    /// Must be [`REPORT_FORMAT`].
    pub format: String,
    /// True when no check failed. Without `--original` this only means the
    /// document is internally consistent (`verdict = self-consistent-only`).
    pub ok: bool,
    /// `verified-against-original`, `self-consistent-only` or `rejected`.
    pub verdict: String,
    /// True only when the original was supplied, verified, and matched.
    pub anchored: bool,
    /// `performed-on-original` or `not-performed`.
    pub signature_verification: String,
    pub redactions: usize,
    pub revealed: usize,
    pub hidden: usize,
    pub ledger_public_key: Option<String>,
    pub head: Option<String>,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub checks: Vec<VerifyCheck>,
    pub note: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn is_lower_hex(text: &str, bytes: usize) -> bool {
    text.len() == bytes * 2
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// JSON type name of a value, as recorded in the redaction manifest.
pub fn value_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn is_known_value_type(name: &str) -> bool {
    matches!(
        name,
        "null" | "boolean" | "number" | "string" | "array" | "object"
    )
}

fn token_decode(raw: &str) -> Result<String> {
    let mut decoded = String::new();
    let mut chars = raw.chars();
    while let Some(character) = chars.next() {
        if character == '~' {
            match chars.next() {
                Some('0') => decoded.push('~'),
                Some('1') => decoded.push('/'),
                _ => bail!("invalid JSON Pointer escape in {raw:?}"),
            }
        } else {
            decoded.push(character);
        }
    }
    Ok(decoded)
}

fn token_encode(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// Encode decoded tokens as an RFC 6901 JSON Pointer.
pub fn encode_json_pointer(tokens: &[String]) -> String {
    if tokens.is_empty() {
        return String::new();
    }
    let mut pointer = String::new();
    for token in tokens {
        pointer.push('/');
        pointer.push_str(&token_encode(token));
    }
    pointer
}

/// Parse an RFC 6901 JSON Pointer into decoded tokens.
pub fn parse_json_pointer(pointer: &str) -> Result<Vec<String>> {
    if pointer.is_empty() {
        return Ok(Vec::new());
    }
    if !pointer.starts_with('/') {
        bail!("JSON Pointer must start with '/' (got {pointer:?})");
    }
    pointer[1..].split('/').map(token_decode).collect()
}

fn lookup_tokens<'a>(root: &'a Value, tokens: &[String]) -> Option<&'a Value> {
    let mut current = root;
    for token in tokens {
        current = match current {
            Value::Object(map) => map.get(token)?,
            Value::Array(items) => items.get(token.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current)
}

fn replace_tokens(root: &mut Value, tokens: &[String], replacement: Value) -> Result<()> {
    let Some((last, parents)) = tokens.split_last() else {
        bail!("cannot replace the document root");
    };
    let mut current = root;
    for token in parents {
        current = match current {
            Value::Object(map) => map
                .get_mut(token)
                .ok_or_else(|| anyhow!("path segment {token:?} not found"))?,
            Value::Array(items) => items
                .get_mut(
                    token
                        .parse::<usize>()
                        .map_err(|_| anyhow!("bad array index {token:?}"))?,
                )
                .ok_or_else(|| anyhow!("array index {token:?} out of range"))?,
            _ => bail!("path segment {token:?} does not address a container"),
        };
    }
    match current {
        Value::Object(map) => {
            if !map.contains_key(last) {
                bail!("path segment {last:?} not found");
            }
            map.insert(last.clone(), replacement);
        }
        Value::Array(items) => {
            let index: usize = last
                .parse()
                .map_err(|_| anyhow!("bad array index {last:?}"))?;
            let slot = items
                .get_mut(index)
                .ok_or_else(|| anyhow!("array index {last:?} out of range"))?;
            *slot = replacement;
        }
        _ => bail!("path segment {last:?} does not address a container"),
    }
    Ok(())
}

fn is_strict_descendant(candidate: &str, ancestor: &str) -> bool {
    let (Ok(candidate_tokens), Ok(ancestor_tokens)) =
        (parse_json_pointer(candidate), parse_json_pointer(ancestor))
    else {
        return false;
    };
    candidate_tokens.len() > ancestor_tokens.len()
        && candidate_tokens[..ancestor_tokens.len()] == ancestor_tokens[..]
}

/// Remove any path that is a strict descendant of another path in the set.
fn normalize_paths(paths: BTreeSet<String>) -> BTreeSet<String> {
    let mut parsed: Vec<(Vec<String>, String)> = paths
        .into_iter()
        .filter_map(|path| parse_json_pointer(&path).ok().map(|tokens| (tokens, path)))
        .collect();
    parsed.sort_by(|left, right| left.0.len().cmp(&right.0.len()).then(left.1.cmp(&right.1)));
    let mut kept: Vec<Vec<String>> = Vec::new();
    let mut output = BTreeSet::new();
    for (tokens, path) in parsed {
        let covered = kept.iter().any(|ancestor| {
            tokens.len() > ancestor.len() && tokens[..ancestor.len()] == ancestor[..]
        });
        if !covered {
            kept.push(tokens);
            output.insert(path);
        }
    }
    output
}

fn find_ancestor(path: &str, paths: &BTreeSet<String>) -> Option<String> {
    let tokens = parse_json_pointer(path).ok()?;
    for length in 1..tokens.len() {
        let prefix = encode_json_pointer(&tokens[..length]);
        if paths.contains(&prefix) {
            return Some(prefix);
        }
    }
    None
}

fn is_covered_by_redaction(path: &str, redactions: &BTreeMap<String, &Redaction>) -> bool {
    let Ok(tokens) = parse_json_pointer(path) else {
        return false;
    };
    if redactions.contains_key(path) {
        return true;
    }
    for length in 1..tokens.len() {
        if redactions.contains_key(&encode_json_pointer(&tokens[..length])) {
            return true;
        }
    }
    false
}

fn collect_leaf_paths(value: &Value, prefix: &mut Vec<String>, out: &mut Vec<String>) {
    match value {
        Value::Object(map) if !map.is_empty() => {
            for (key, item) in map {
                prefix.push(key.clone());
                collect_leaf_paths(item, prefix, out);
                prefix.pop();
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for (index, item) in items.iter().enumerate() {
                prefix.push(index.to_string());
                collect_leaf_paths(item, prefix, out);
                prefix.pop();
            }
        }
        _ => out.push(encode_json_pointer(prefix)),
    }
}

fn collect_named_paths(value: &Value, name: &str, prefix: &mut Vec<String>, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                prefix.push(key.clone());
                if key == name {
                    out.push(encode_json_pointer(prefix));
                } else {
                    collect_named_paths(item, name, prefix, out);
                }
                prefix.pop();
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                prefix.push(index.to_string());
                collect_named_paths(item, name, prefix, out);
                prefix.pop();
            }
        }
        _ => {}
    }
}

/// Resolve one `--fields` / `--reveal` selector to concrete JSON Pointers.
///
/// Accepted forms:
///
/// * an RFC 6901 JSON Pointer (`/snapshot/records/0/node/label`);
/// * a dotted path whose segments are object keys or array indices
///   (`snapshot.records.0.node.label`); keys containing `.` require a pointer;
/// * a bare object key name (`label`, `command`), matching every object member
///   with that name at any depth (the whole matched value is redacted).
///
/// Every returned path must exist in the proof.
pub fn resolve_selector(root: &Value, selector: &str) -> Result<Vec<String>> {
    let selector = selector.trim();
    if selector.is_empty() {
        bail!("empty field selector");
    }
    if selector.starts_with('/') {
        let tokens = parse_json_pointer(selector)?;
        if lookup_tokens(root, &tokens).is_none() {
            bail!("field selector {selector:?} does not match any value in the proof");
        }
        Ok(vec![selector.to_string()])
    } else if selector.contains('.') {
        let tokens: Vec<String> = selector
            .split('.')
            .map(str::trim)
            .map(ToOwned::to_owned)
            .collect();
        if tokens.iter().any(|token| token.is_empty()) {
            bail!("field selector {selector:?} has an empty path segment");
        }
        if lookup_tokens(root, &tokens).is_none() {
            bail!(
                "field selector {selector:?} does not match any value in the proof (use a JSON Pointer such as /snapshot/records/0/node/label)"
            );
        }
        Ok(vec![encode_json_pointer(&tokens)])
    } else {
        let mut paths = Vec::new();
        collect_named_paths(root, selector, &mut Vec::new(), &mut paths);
        if paths.is_empty() {
            bail!("field selector {selector:?} does not match any object key in the proof");
        }
        paths.sort();
        paths.dedup();
        Ok(paths)
    }
}

/// Known mirrors: a node/edge in `snapshot.records[i]` is duplicated in
/// `snapshot.nodes[id]` / `snapshot.edges[id]`. Redacting one copy without the
/// other would leak the value, so both paths are selected and committed.
fn expand_mirrors(root: &Value, paths: BTreeSet<String>) -> BTreeSet<String> {
    let mut output = paths.clone();
    let mut extra: Vec<String> = Vec::new();

    for path in &paths {
        let Ok(tokens) = parse_json_pointer(path) else {
            continue;
        };
        if tokens.first().map(String::as_str) != Some("snapshot") {
            continue;
        }

        if tokens.len() >= 3 && tokens[1] == "records" {
            if tokens.len() == 3 {
                // Whole record: mirror the node/edge index entry.
                if let Some(id) = lookup_tokens(
                    root,
                    &[
                        tokens[0].clone(),
                        tokens[1].clone(),
                        tokens[2].clone(),
                        "node".into(),
                        "id".into(),
                    ],
                )
                .and_then(Value::as_str)
                {
                    let mirror = vec!["snapshot".to_string(), "nodes".to_string(), id.to_string()];
                    if lookup_tokens(root, &mirror).is_some() {
                        extra.push(encode_json_pointer(&mirror));
                    }
                } else if let Some(id) = lookup_tokens(
                    root,
                    &[
                        tokens[0].clone(),
                        tokens[1].clone(),
                        tokens[2].clone(),
                        "edge".into(),
                        "id".into(),
                    ],
                )
                .and_then(Value::as_str)
                {
                    let mirror = vec!["snapshot".to_string(), "edges".to_string(), id.to_string()];
                    if lookup_tokens(root, &mirror).is_some() {
                        extra.push(encode_json_pointer(&mirror));
                    }
                }
                continue;
            }
            let kind = tokens[3].as_str();
            if (kind == "node" || kind == "edge") && tokens.len() >= 4 {
                let mut id_tokens = tokens[..4].to_vec();
                id_tokens.push("id".to_string());
                if let Some(id) = lookup_tokens(root, &id_tokens).and_then(Value::as_str) {
                    let mut mirror = vec![
                        "snapshot".to_string(),
                        if kind == "node" { "nodes" } else { "edges" }.to_string(),
                        id.to_string(),
                    ];
                    mirror.extend(tokens[4..].iter().cloned());
                    if lookup_tokens(root, &mirror).is_some() {
                        extra.push(encode_json_pointer(&mirror));
                    }
                }
            }
            continue;
        }

        if tokens.len() == 2 && tokens[1] == "records" {
            for mirror in [
                vec!["snapshot".to_string(), "nodes".to_string()],
                vec!["snapshot".to_string(), "edges".to_string()],
            ] {
                if lookup_tokens(root, &mirror).is_some() {
                    extra.push(encode_json_pointer(&mirror));
                }
            }
        } else if tokens.len() >= 2 && (tokens[1] == "nodes" || tokens[1] == "edges") {
            let kind = if tokens[1] == "nodes" { "node" } else { "edge" };
            if tokens.len() == 2 {
                // Whole index map: mirror every corresponding record payload.
                if let Some(records) = root
                    .get("snapshot")
                    .and_then(|snapshot| snapshot.get("records"))
                    .and_then(Value::as_array)
                {
                    for (index, record) in records.iter().enumerate() {
                        if record.get(kind).is_some() {
                            let mirror = vec![
                                "snapshot".to_string(),
                                "records".to_string(),
                                index.to_string(),
                                kind.to_string(),
                            ];
                            if lookup_tokens(root, &mirror).is_some() {
                                extra.push(encode_json_pointer(&mirror));
                            }
                        }
                    }
                }
            } else {
                let id = &tokens[2];
                if let Some(records) = root
                    .get("snapshot")
                    .and_then(|snapshot| snapshot.get("records"))
                    .and_then(Value::as_array)
                {
                    for (index, record) in records.iter().enumerate() {
                        let record_id = record
                            .get(kind)
                            .and_then(|payload| payload.get("id"))
                            .and_then(Value::as_str);
                        if record_id == Some(id.as_str()) {
                            let mut mirror = vec![
                                "snapshot".to_string(),
                                "records".to_string(),
                                index.to_string(),
                                kind.to_string(),
                            ];
                            mirror.extend(tokens[3..].iter().cloned());
                            if lookup_tokens(root, &mirror).is_some() {
                                extra.push(encode_json_pointer(&mirror));
                            }
                            break;
                        }
                    }
                }
            }
        }
    }

    output.extend(extra);
    output
}

/// Record digests and signatures are unsalted hashes of the record preimage.
/// If any field of a record stays hidden, those bindings are themselves
/// committed, and any later `prev_hash` or `snapshot.head` that repeats a
/// hidden record id is committed too. Otherwise a low-entropy hidden field
/// could be recovered by recomputing the published record hash.
fn hide_record_bindings(tree: &Value, mut selected: BTreeSet<String>) -> BTreeSet<String> {
    let Some(records) = tree.pointer("/snapshot/records").and_then(Value::as_array) else {
        return selected;
    };
    let mut hidden_ids = BTreeSet::new();
    for (index, record) in records.iter().enumerate() {
        let kind = if record.get("node").is_some() {
            "node"
        } else if record.get("edge").is_some() {
            "edge"
        } else {
            continue;
        };
        let prefix = format!("/snapshot/records/{index}/{kind}/");
        let payload = format!("/snapshot/records/{index}/{kind}");
        let record_path = format!("/snapshot/records/{index}");
        // A container selection names the payload itself, or an ancestor of
        // it. Matching only descendants misses `/snapshot/records/0/node` and
        // leaves the record id published as a map key.
        let touches_hidden_field = selected.iter().any(|path| {
            path == &payload
                || path == &record_path
                || path == "/snapshot/records"
                || path == "/snapshot"
                || path.starts_with(&prefix)
        });
        if !touches_hidden_field {
            continue;
        }
        for field in ["id", "blake3", "sha256", "signature"] {
            let path = format!("/snapshot/records/{index}/{kind}/{field}");
            if tree.pointer(&path).is_some() {
                selected.insert(path);
            }
        }
        if let Some(id) = record
            .pointer(&format!("/{kind}/id"))
            .and_then(Value::as_str)
        {
            hidden_ids.insert(id.to_string());
            let mirror_root = if kind == "node" {
                format!("/snapshot/nodes/{id}")
            } else {
                format!("/snapshot/edges/{id}")
            };
            for field in ["id", "blake3", "sha256", "signature"] {
                let path = format!("{mirror_root}/{field}");
                if tree.pointer(&path).is_some() {
                    selected.insert(path);
                }
            }
        }
    }
    if hidden_ids.is_empty() {
        return expand_mirrors(tree, selected);
    }
    // Mirror the field-level redactions before the index maps are committed.
    // Expanding `/snapshot/nodes` itself would redact every record payload and
    // would swallow a later reveal of one field.
    let mut selected = expand_mirrors(tree, selected);
    // The nodes/edges map keys are the record ids. Leaving those keys in place
    // republishes the unsalted record hash.
    if tree.pointer("/snapshot/nodes").is_some() {
        selected.insert("/snapshot/nodes".to_string());
    }
    if tree.pointer("/snapshot/edges").is_some() {
        selected.insert("/snapshot/edges".to_string());
    }
    for (index, record) in records.iter().enumerate() {
        if let Some(parents) = record.pointer("/node/parents").and_then(Value::as_array) {
            if parents
                .iter()
                .filter_map(Value::as_str)
                .any(|parent| hidden_ids.contains(parent))
            {
                selected.insert(format!("/snapshot/records/{index}/node/parents"));
            }
        }
        for end in ["from", "to"] {
            if let Some(id) = record
                .pointer(&format!("/edge/{end}"))
                .and_then(Value::as_str)
            {
                if hidden_ids.contains(id) {
                    selected.insert(format!("/snapshot/records/{index}/edge/{end}"));
                }
            }
        }
    }
    for (index, _) in records.iter().enumerate() {
        let path = format!("/snapshot/records/{index}/prev_hash");
        if let Some(prev) = tree.pointer(&path).and_then(Value::as_str) {
            if hidden_ids.contains(prev) {
                selected.insert(path);
            }
        }
    }
    if let Some(head) = tree.pointer("/snapshot/head").and_then(Value::as_str) {
        if hidden_ids.contains(head) {
            selected.insert("/snapshot/head".to_string());
        }
    }
    selected
}

/// The fixed commitment description written into every document.
pub fn commitment_spec() -> CommitmentSpec {
    CommitmentSpec {
        scheme: COMMITMENT_SCHEME.to_string(),
        hash: COMMITMENT_HASH.to_string(),
        domain: COMMITMENT_DOMAIN.to_string(),
        descriptor: COMMITMENT_DESCRIPTOR.to_string(),
        preimage: COMMITMENT_PREIMAGE.to_string(),
        salt_bytes: 32,
        encoding: "lowercase hex".to_string(),
    }
}

/// Recompute a field commitment with the shared hiding scheme.
///
/// The salt is required to open the commitment. It is not stored on a hidden
/// redaction in the public document.
pub fn field_commitment(path: &str, salt_hex: &str, value: &Value) -> Result<String> {
    let salt = qat_zk::commit::parse_salt(salt_hex).map_err(|error| anyhow!(error))?;
    Ok(qat_zk::commit::commit_field(&salt, path, value))
}

/// Build a redacted projection from a signed `.qat-proof` JSON string.
///
/// `fields` are the selectors to redact; when empty, every leaf value in the
/// proof is redacted (privacy-maximal default). `reveal` selects redacted
/// fields whose original values are included as `openings`, or an enclosing
/// container whose subtree is kept in the clear instead of being redacted.
/// The original proof is verified before anything is written; an invalid proof
/// is rejected.
pub fn build_redacted_projection(
    raw: &str,
    fields: &[String],
    reveal: &[String],
) -> Result<RedactedProjection> {
    let bundle = SijillBundle::verify_json(raw)
        .map_err(|error| anyhow!("original proof failed offline verification: {error}"))?;
    let tree: Value = serde_json::from_str(raw).context("parsing the original proof JSON")?;
    let signed = serde_json::to_value(&bundle).context("re-encoding the verified proof")?;
    if tree != signed {
        bail!(
            "proof JSON contains members that are not part of the signed qat-sijill/1 payload; unsigned members are not copied into a redacted projection"
        );
    }

    let mut selected: BTreeSet<String> = BTreeSet::new();
    if fields.is_empty() {
        let mut leaves = Vec::new();
        collect_leaf_paths(&tree, &mut Vec::new(), &mut leaves);
        selected.extend(leaves);
    } else {
        for selector in fields {
            for path in resolve_selector(&tree, selector)? {
                selected.insert(path);
            }
        }
    }
    if selected.is_empty() {
        bail!("no field matched; nothing to redact");
    }
    let selected = expand_mirrors(&tree, selected);

    let mut reveal_paths: BTreeSet<String> = BTreeSet::new();
    for selector in reveal {
        for path in resolve_selector(&tree, selector)? {
            reveal_paths.insert(path);
        }
    }
    let reveal_paths = expand_mirrors(&tree, reveal_paths);

    let mut redacted = selected;
    let mut opening_paths: BTreeSet<String> = BTreeSet::new();
    let mut plaintext_revealed: Vec<String> = Vec::new();

    for path in &reveal_paths {
        let already_plaintext = plaintext_revealed
            .iter()
            .any(|revealed| path == revealed || is_strict_descendant(path, revealed));
        if already_plaintext {
            continue;
        }
        if redacted.contains(path) {
            if let Some(ancestor) = find_ancestor(path, &redacted) {
                bail!(
                    "cannot reveal {path:?}: it lies inside redacted container {ancestor:?}; redact finer fields instead of their container"
                );
            }
            opening_paths.insert(path.clone());
        } else if let Some(ancestor) = find_ancestor(path, &redacted) {
            bail!(
                "cannot reveal {path:?}: it lies inside redacted container {ancestor:?}; redact finer fields instead of their container"
            );
        } else {
            // The reveal selector names an enclosing container (for example
            // with the all-leaves default) or a path that was not redacted:
            // keep that subtree in the clear.
            let before = redacted.len();
            redacted.retain(|candidate| !is_strict_descendant(candidate, path));
            if redacted.len() == before {
                bail!(
                    "--reveal {path:?} matches nothing that was redacted; --reveal selects redacted fields, or an enclosing container to keep in the clear"
                );
            }
            plaintext_revealed.push(path.clone());
        }
    }

    let mut redacted = normalize_paths(redacted);
    opening_paths.retain(|path| redacted.contains(path));
    redacted.retain(|path| {
        // A path kept in the clear by a container reveal must not also be
        // redacted (normalize_paths handles ancestors; this guards overlaps).
        !plaintext_revealed
            .iter()
            .any(|revealed| path == revealed || is_strict_descendant(path, revealed))
    });
    if redacted.is_empty() {
        bail!("no fields remain redacted; nothing to commit");
    }
    let hidden_now: BTreeSet<String> = redacted
        .iter()
        .filter(|path| !opening_paths.contains(*path))
        .cloned()
        .collect();
    if !hidden_now.is_empty() {
        let expanded = hide_record_bindings(&tree, hidden_now);
        for path in expanded {
            redacted.insert(path);
        }
        redacted = normalize_paths(redacted);
    }

    let mut redactions = Vec::new();
    let mut openings = Vec::new();
    let mut holder_salts = BTreeMap::new();
    for path in &redacted {
        let tokens = parse_json_pointer(path)?;
        let value = lookup_tokens(&tree, &tokens)
            .ok_or_else(|| anyhow!("selected field {path:?} is not present in the proof"))?;
        let salt = qat_zk::commit::random_salt();
        let salt_hex = hex::encode(salt);
        holder_salts.insert(path.clone(), salt_hex.clone());
        let commitment = field_commitment(path, &salt_hex, value)?;
        let revealed = opening_paths.contains(path);
        redactions.push(Redaction {
            path: path.clone(),
            commitment,
            salt: revealed.then(|| salt_hex.clone()),
            value_type: value_type(value).to_string(),
            revealed,
        });
        if revealed {
            openings.push(Opening {
                path: path.clone(),
                salt: salt_hex,
                value: value.clone(),
            });
        }
    }

    let mut projection = tree;
    for redaction in &redactions {
        let tokens = parse_json_pointer(&redaction.path)?;
        replace_tokens(
            &mut projection,
            &tokens,
            json!({ MARKER_KEY: redaction.commitment }),
        )
        .with_context(|| format!("replacing redacted field {}", redaction.path))?;
    }
    if redactions.iter().any(|redaction| !redaction.revealed) {
        if let Some(object) = projection.as_object_mut() {
            if !object
                .get("bundle_hash")
                .and_then(Value::as_object)
                .is_some_and(|marker| marker.contains_key(MARKER_KEY))
            {
                object.insert("bundle_hash".to_string(), json!(""));
            }
            if !object
                .get("signature")
                .and_then(Value::as_object)
                .is_some_and(|marker| marker.contains_key(MARKER_KEY))
            {
                object.insert("signature".to_string(), json!(""));
            }
        }
    }

    let hidden_any = redactions.iter().any(|redaction| !redaction.revealed);
    let head_hidden = redactions
        .iter()
        .any(|redaction| redaction.path == "/snapshot/head" && !redaction.revealed);
    // bundle_hash and proof_sha256 are unsalted hashes of the proof. If any
    // field stays hidden and the rest of the proof is visible, those hashes
    // let a reader confirm a guess of the hidden field. Omit them from the
    // public document in that case. The head is itself a record id: omit it
    // only when that id is hidden. The holder salt file is not a substitute
    // for a zero-knowledge binding to the signed original.
    let original = OriginalRef {
        format: bundle.format.clone(),
        head: if head_hidden {
            String::new()
        } else {
            bundle.snapshot.head.clone()
        },
        ledger_public_key: bundle.ledger_public_key.clone(),
        bundle_hash: if hidden_any {
            String::new()
        } else {
            bundle.bundle_hash.clone()
        },
        issued_at_us: bundle.issued_at_us,
        record_count: bundle.record_count(),
        proof_sha256: if hidden_any {
            String::new()
        } else {
            sha256_hex(raw.as_bytes())
        },
    };

    Ok(RedactedProjection {
        format: FORMAT.to_string(),
        kind: KIND.to_string(),
        notice: NOTICE.to_string(),
        verifier: VERIFIER_NAME.to_string(),
        created_at_us: chrono::Utc::now().timestamp_micros(),
        original,
        commitment: commitment_spec(),
        redactions,
        openings,
        projection,
        recipe: RECIPE.iter().map(|step| step.to_string()).collect(),
        holder_salts,
    })
}

fn record_check(
    checks: &mut Vec<VerifyCheck>,
    errors: &mut Vec<String>,
    name: &str,
    ok: bool,
    detail: impl Into<String>,
) -> bool {
    let detail = detail.into();
    checks.push(VerifyCheck {
        name: name.to_string(),
        status: if ok { "pass" } else { "fail" }.to_string(),
        detail: detail.clone(),
    });
    if !ok {
        errors.push(format!("{name}: {detail}"));
    }
    ok
}

fn rejected_report(
    checks: Vec<VerifyCheck>,
    errors: Vec<String>,
    warnings: Vec<String>,
) -> VerifyReport {
    VerifyReport {
        format: REPORT_FORMAT.to_string(),
        ok: false,
        verdict: "rejected".to_string(),
        anchored: false,
        signature_verification: "not-performed".to_string(),
        redactions: 0,
        revealed: 0,
        hidden: 0,
        ledger_public_key: None,
        head: None,
        errors,
        warnings,
        checks,
        note: REPORT_NOTE.to_string(),
    }
}

/// Verify a redacted projection document.
///
/// Without `original_raw` the result can only be `self-consistent-only`; it
/// never claims signature validity. With `original_raw` (the exact bytes of the
/// signed original `.qat-proof`) the original is verified end to end and every
/// commitment, opening, and unredacted projection value is recomputed against
/// it; only then is the verdict `verified-against-original`.
pub fn verify_redacted_document(
    document: &Value,
    original_raw: Option<&str>,
    pinned_public_key: Option<&str>,
) -> VerifyReport {
    verify_redacted_document_with_salts(document, original_raw, pinned_public_key, None)
}

/// Verify a redacted projection. `salts` maps a hidden redaction path to its
/// holder salt. The public document does not carry those salts. Checking a
/// hidden commitment against the original requires the salt; without it the
/// hidden value stays unconfirmed, which is what hiding requires.
pub fn verify_redacted_document_with_salts(
    document: &Value,
    original_raw: Option<&str>,
    pinned_public_key: Option<&str>,
    salts: Option<&BTreeMap<String, String>>,
) -> VerifyReport {
    let mut checks: Vec<VerifyCheck> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    let doc: RedactedProjection = match serde_json::from_value(document.clone()) {
        Ok(doc) => doc,
        Err(error) => {
            let mut local_checks = Vec::new();
            let mut local_errors = Vec::new();
            record_check(
                &mut local_checks,
                &mut local_errors,
                "document_schema",
                false,
                format!("document does not match the qat.redacted-proof/2 schema: {error}"),
            );
            return rejected_report(local_checks, local_errors, warnings);
        }
    };

    let header_ok = doc.format == FORMAT
        && doc.kind == KIND
        && doc.verifier == VERIFIER_NAME
        && doc.notice == NOTICE
        && doc.recipe.len() == RECIPE.len()
        && doc
            .recipe
            .iter()
            .zip(RECIPE.iter())
            .all(|(actual, fixed)| actual == fixed);
    record_check(
        &mut checks,
        &mut errors,
        "document_header",
        header_ok,
        if header_ok {
            "format, kind, verifier, notice and verifier recipe match the fixed qat.redacted-proof/2 values".to_string()
        } else {
            "format, kind, verifier, notice or recipe do not match the fixed qat.redacted-proof/2 values (a tampered recipe or disclaimer is rejected)".to_string()
        },
    );

    let spec = &doc.commitment;
    let spec_ok = spec.scheme == COMMITMENT_SCHEME
        && spec.hash == COMMITMENT_HASH
        && spec.domain == COMMITMENT_DOMAIN
        && spec.descriptor == COMMITMENT_DESCRIPTOR
        && spec.preimage == COMMITMENT_PREIMAGE
        && spec.salt_bytes == 32
        && spec.encoding == "lowercase hex";
    record_check(
        &mut checks,
        &mut errors,
        "commitment_spec",
        spec_ok,
        if spec_ok {
            format!("salted BLAKE3 field commitments ({COMMITMENT_SCHEME}); domain {COMMITMENT_DOMAIN:?}")
        } else {
            format!("commitment scheme description does not match the fixed {COMMITMENT_SCHEME} field commitment")
        },
    );

    let mut reference_issues = Vec::new();
    if doc.original.format != SIJILL_FORMAT {
        reference_issues.push(format!(
            "original.format is {:?}, expected {SIJILL_FORMAT:?}",
            doc.original.format
        ));
    }
    if !doc.original.head.is_empty() && !is_lower_hex(&doc.original.head, 32) {
        reference_issues.push("original.head is not 64 lowercase hex (or empty)".to_string());
    }
    if !is_lower_hex(&doc.original.ledger_public_key, 32) {
        reference_issues.push("original.ledger_public_key is not 64 lowercase hex".to_string());
    }
    let hidden_public = doc.redactions.iter().any(|redaction| !redaction.revealed);
    if hidden_public {
        if !doc.original.bundle_hash.is_empty() || !doc.original.proof_sha256.is_empty() {
            reference_issues.push(
                "a document with hidden fields must not publish bundle_hash or proof_sha256"
                    .to_string(),
            );
        }
    } else {
        if !is_lower_hex(&doc.original.bundle_hash, 32) {
            reference_issues.push("original.bundle_hash is not 64 lowercase hex".to_string());
        }
        if !is_lower_hex(&doc.original.proof_sha256, 32) {
            reference_issues.push("original.proof_sha256 is not 64 lowercase hex".to_string());
        }
    }
    record_check(
        &mut checks,
        &mut errors,
        "original_reference",
        reference_issues.is_empty(),
        if reference_issues.is_empty() {
            format!(
                "original reference: head {}, ledger key {}, bundle {}, {} record(s), sha256 {}",
                if doc.original.head.is_empty() {
                    "(empty)"
                } else {
                    &doc.original.head
                },
                doc.original.ledger_public_key,
                doc.original.bundle_hash,
                doc.original.record_count,
                doc.original.proof_sha256
            )
        } else {
            reference_issues.join("; ")
        },
    );

    // -- redaction manifest + markers --------------------------------------
    let mut red_map: BTreeMap<String, &Redaction> = BTreeMap::new();
    let mut redaction_tokens: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut manifest_issues = Vec::new();
    for redaction in &doc.redactions {
        let tokens = match parse_json_pointer(&redaction.path) {
            Ok(tokens) if !tokens.is_empty() => tokens,
            Ok(_) => {
                manifest_issues.push(format!(
                    "redaction path {:?} is the whole document root; that is not allowed",
                    redaction.path
                ));
                continue;
            }
            Err(error) => {
                manifest_issues.push(format!("redaction path {:?}: {error}", redaction.path));
                continue;
            }
        };
        if red_map.contains_key(&redaction.path) {
            manifest_issues.push(format!("duplicate redaction path {:?}", redaction.path));
            continue;
        }
        if !is_lower_hex(&redaction.commitment, 32) {
            manifest_issues.push(format!(
                "redaction {}: commitment is not 64 lowercase hex",
                redaction.path
            ));
        }
        match (&redaction.salt, redaction.revealed) {
            (Some(salt), true) if is_lower_hex(salt, 32) => {}
            (None, false) => {}
            (Some(_), false) => manifest_issues.push(format!(
                "redaction {}: a hidden redaction must not publish its salt",
                redaction.path
            )),
            (None, true) => manifest_issues.push(format!(
                "redaction {}: a revealed redaction must carry its salt",
                redaction.path
            )),
            (Some(_), true) => manifest_issues.push(format!(
                "redaction {}: salt is not 64 lowercase hex",
                redaction.path
            )),
        }
        if !is_known_value_type(&redaction.value_type) {
            manifest_issues.push(format!(
                "redaction {}: unknown value_type {:?}",
                redaction.path, redaction.value_type
            ));
        }
        match lookup_tokens(&doc.projection, &tokens) {
            Some(Value::Object(map))
                if map.len() == 1
                    && map.get(MARKER_KEY).and_then(Value::as_str)
                        == Some(redaction.commitment.as_str()) => {}
            Some(_) => manifest_issues.push(format!(
                "projection at {} is not the {{\"$qat_redacted\": commitment}} marker",
                redaction.path
            )),
            None => manifest_issues.push(format!(
                "projection has no value at redaction path {}",
                redaction.path
            )),
        }
        redaction_tokens.insert(redaction.path.clone(), tokens);
        red_map.insert(redaction.path.clone(), redaction);
    }
    for (path, tokens) in &redaction_tokens {
        for length in 1..tokens.len() {
            let prefix = encode_json_pointer(&tokens[..length]);
            if red_map.contains_key(&prefix) {
                manifest_issues.push(format!(
                    "redaction path {path} is nested inside redaction path {prefix}; paths must not overlap"
                ));
                break;
            }
        }
    }
    if doc.redactions.is_empty() {
        warnings.push(
            "document contains no redactions: it is a copy of the proof without commitments"
                .to_string(),
        );
    }
    record_check(
        &mut checks,
        &mut errors,
        "redaction_manifest",
        manifest_issues.is_empty(),
        if manifest_issues.is_empty() {
            format!(
                "{} redaction(s) with unique non-overlapping paths, valid salts/commitments and matching projection markers",
                doc.redactions.len()
            )
        } else {
            manifest_issues.join("; ")
        },
    );

    // -- openings ----------------------------------------------------------
    let mut opening_map: BTreeMap<String, &Opening> = BTreeMap::new();
    let mut opening_issues = Vec::new();
    for opening in &doc.openings {
        if opening_map.insert(opening.path.clone(), opening).is_some() {
            opening_issues.push(format!("duplicate opening for {}", opening.path));
        }
        let Some(redaction) = red_map.get(&opening.path) else {
            opening_issues.push(format!(
                "opening for {} has no matching redaction",
                opening.path
            ));
            continue;
        };
        if !redaction.revealed {
            opening_issues.push(format!(
                "opening for {} but its redaction is marked revealed=false",
                opening.path
            ));
        }
        if redaction.salt.as_deref() != Some(opening.salt.as_str()) {
            opening_issues.push(format!(
                "opening salt for {} differs from the redaction salt",
                opening.path
            ));
        }
        let actual_type = value_type(&opening.value);
        if actual_type != redaction.value_type {
            opening_issues.push(format!(
                "opening value for {} has type {actual_type}, the manifest says {}",
                opening.path, redaction.value_type
            ));
        }
        match field_commitment(&opening.path, &opening.salt, &opening.value) {
            Ok(computed) if computed == redaction.commitment => {}
            Ok(computed) => opening_issues.push(format!(
                "opening value for {} does not match its commitment (computed {computed}, manifest has {})",
                opening.path, redaction.commitment
            )),
            Err(error) => opening_issues.push(format!("opening for {}: {error}", opening.path)),
        }
    }
    for redaction in &doc.redactions {
        let has_opening = opening_map.contains_key(&redaction.path);
        if redaction.revealed && !has_opening {
            opening_issues.push(format!(
                "redaction {} is marked revealed but has no opening",
                redaction.path
            ));
        }
        if !redaction.revealed && has_opening {
            opening_issues.push(format!(
                "redaction {} is hidden but has an opening",
                redaction.path
            ));
        }
    }
    record_check(
        &mut checks,
        &mut errors,
        "openings",
        opening_issues.is_empty(),
        if opening_issues.is_empty() {
            format!(
                "{} opening(s) recompute to their manifest commitments; every revealed redaction has exactly one opening and every hidden one has none",
                doc.openings.len()
            )
        } else {
            opening_issues.join("; ")
        },
    );

    // -- metadata consistency (not an anchor) ------------------------------
    let mut metadata_issues = Vec::new();
    let expected_metadata: [(&str, Value); 5] = [
        ("/format", json!(doc.original.format)),
        ("/issued_at_us", json!(doc.original.issued_at_us)),
        ("/ledger_public_key", json!(doc.original.ledger_public_key)),
        ("/bundle_hash", json!(doc.original.bundle_hash)),
        ("/snapshot/head", json!(doc.original.head)),
    ];
    for (path, expected) in &expected_metadata {
        if is_covered_by_redaction(path, &red_map) {
            continue;
        }
        let tokens = parse_json_pointer(path).expect("literal JSON Pointer");
        match lookup_tokens(&doc.projection, &tokens) {
            Some(actual) if actual == expected => {}
            Some(actual) => metadata_issues.push(format!(
                "projection{path} is {actual} but the original reference says {expected}"
            )),
            None => metadata_issues.push(format!("projection is missing {path}")),
        }
    }
    let pinned_trimmed = pinned_public_key
        .map(str::trim)
        .filter(|key| !key.is_empty())
        .map(str::to_ascii_lowercase);
    if let Some(pinned) = &pinned_trimmed {
        if pinned != &doc.original.ledger_public_key {
            metadata_issues.push(format!(
                "--public-key {pinned} does not equal the ledger_public_key named by the document ({})",
                doc.original.ledger_public_key
            ));
        }
    }
    record_check(
        &mut checks,
        &mut errors,
        "metadata_consistency",
        metadata_issues.is_empty(),
        if metadata_issues.is_empty() {
            "unredacted projection metadata agrees with the original reference (consistency only; not proof of origin without --original)".to_string()
        } else {
            metadata_issues.join("; ")
        },
    );

    // -- original proof: signature, chain, commitment anchor ---------------
    let mut original_verified = false;
    if let Some(original_raw) = original_raw {
        let mut proof_issues = Vec::new();
        match SijillBundle::verify_json(original_raw) {
            Ok(bundle) => {
                if let Some(pinned) = &pinned_trimmed {
                    if let Err(error) = bundle.verify_with_public_key(pinned) {
                        proof_issues.push(format!("pinned public key check failed: {error}"));
                    }
                }
            }
            Err(error) => proof_issues.push(format!(
                "original proof failed offline verification (BLAKE3 chain + Ed25519 signatures): {error}"
            )),
        }
        let computed_sha = sha256_hex(original_raw.as_bytes());
        if !doc.original.proof_sha256.is_empty() && computed_sha != doc.original.proof_sha256 {
            proof_issues.push(format!(
                "sha256 of the exact --original bytes is {computed_sha}, but original.proof_sha256 is {}",
                doc.original.proof_sha256
            ));
        }
        original_verified = proof_issues.is_empty();
        record_check(
            &mut checks,
            &mut errors,
            "original_proof",
            original_verified,
            if original_verified {
                format!(
                    "original proof verified end to end offline (BLAKE3 chain, record + bundle Ed25519 signatures); sha256 of the exact original bytes matches{}",
                    if pinned_trimmed.is_some() { "; pinned ledger public key matches" } else { "" }
                )
            } else {
                proof_issues.join("; ")
            },
        );

        let original_value: Option<Value> = serde_json::from_str(original_raw).ok();

        let mut ref_issues = Vec::new();
        match &original_value {
            Some(value) => {
                match value.get("format").and_then(Value::as_str) {
                    Some(format) if format == doc.original.format => {}
                    other => ref_issues.push(format!(
                        "original.format is {other:?}, the document says {:?}",
                        doc.original.format
                    )),
                }
                match value.get("issued_at_us").and_then(Value::as_i64) {
                    Some(issued) if issued == doc.original.issued_at_us => {}
                    other => ref_issues.push(format!(
                        "original.issued_at_us is {other:?}, the document says {}",
                        doc.original.issued_at_us
                    )),
                }
                match value.get("ledger_public_key").and_then(Value::as_str) {
                    Some(key) if key == doc.original.ledger_public_key => {}
                    other => ref_issues.push(format!(
                        "original.ledger_public_key is {other:?}, the document says {:?}",
                        doc.original.ledger_public_key
                    )),
                }
                if !doc.original.bundle_hash.is_empty() {
                    match value.get("bundle_hash").and_then(Value::as_str) {
                        Some(hash) if hash == doc.original.bundle_hash => {}
                        other => ref_issues.push(format!(
                            "original.bundle_hash is {other:?}, the document says {:?}",
                            doc.original.bundle_hash
                        )),
                    }
                }
                if !doc.original.head.is_empty() {
                    match value.pointer("/snapshot/head").and_then(Value::as_str) {
                        Some(head) if head == doc.original.head => {}
                        other => ref_issues.push(format!(
                            "original snapshot.head is {other:?}, the document says {:?}",
                            doc.original.head
                        )),
                    }
                }
                match value
                    .pointer("/snapshot/records")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                {
                    Some(count) if count == doc.original.record_count => {}
                    other => ref_issues.push(format!(
                        "original has {other:?} record(s), the document says {}",
                        doc.original.record_count
                    )),
                }
            }
            None => ref_issues.push(
                "the supplied original could not be parsed as JSON (though signature verification may have passed)"
                    .to_string(),
            ),
        }
        record_check(
            &mut checks,
            &mut errors,
            "original_reference_match",
            ref_issues.is_empty(),
            if ref_issues.is_empty() {
                "original head, ledger key, bundle hash, format, issued_at_us, record count and proof sha256 all match the original reference".to_string()
            } else {
                ref_issues.join("; ")
            },
        );

        let mut commitment_issues = Vec::new();
        if let Some(value) = &original_value {
            for redaction in &doc.redactions {
                let Some(tokens) = redaction_tokens.get(&redaction.path) else {
                    continue;
                };
                let Some(original_field) = lookup_tokens(value, tokens) else {
                    commitment_issues.push(format!(
                        "redaction path {} does not exist in the original proof",
                        redaction.path
                    ));
                    continue;
                };
                if value_type(original_field) != redaction.value_type {
                    commitment_issues.push(format!(
                        "original value at {} has type {}, the manifest says {}",
                        redaction.path,
                        value_type(original_field),
                        redaction.value_type
                    ));
                }
                let salt_hex = redaction
                    .salt
                    .clone()
                    .or_else(|| salts.and_then(|map| map.get(&redaction.path).cloned()));
                match salt_hex {
                    Some(salt_hex) => match field_commitment(&redaction.path, &salt_hex, original_field)
                    {
                        Ok(computed) if computed == redaction.commitment => {}
                        Ok(computed) => commitment_issues.push(format!(
                            "commitment for {} does not match the original value (recomputed {computed}, manifest has {})",
                            redaction.path, redaction.commitment
                        )),
                        Err(error) => commitment_issues.push(format!(
                            "commitment for {} could not be recomputed: {error}",
                            redaction.path
                        )),
                    },
                    None => commitment_issues.push(format!(
                        "hidden commitment for {} cannot be checked without its holder salt",
                        redaction.path
                    )),
                }
                if redaction.revealed {
                    match opening_map.get(&redaction.path) {
                        Some(opening) if &opening.value == original_field => {}
                        Some(_) => commitment_issues.push(format!(
                            "revealed value for {} differs from the original value",
                            redaction.path
                        )),
                        None => {}
                    }
                }
            }
        } else {
            commitment_issues.push("original JSON could not be parsed".to_string());
        }
        record_check(
            &mut checks,
            &mut errors,
            "commitments_against_original",
            commitment_issues.is_empty(),
            if commitment_issues.is_empty() {
                format!(
                    "every one of the {} commitments and {} opening(s) was recomputed from the original proof value at its path and matched",
                    doc.redactions.len(),
                    doc.openings.len()
                )
            } else {
                commitment_issues.join("; ")
            },
        );

        let mut projection_issues = Vec::new();
        if let Some(value) = &original_value {
            let mut expected = value.clone();
            for redaction in &doc.redactions {
                if let Some(tokens) = redaction_tokens.get(&redaction.path) {
                    if let Err(error) = replace_tokens(
                        &mut expected,
                        tokens,
                        json!({ MARKER_KEY: redaction.commitment }),
                    ) {
                        projection_issues.push(format!(
                            "cannot rebuild projection at {}: {error}",
                            redaction.path
                        ));
                    }
                }
            }
            if doc.redactions.iter().any(|redaction| !redaction.revealed) {
                if let Some(object) = expected.as_object_mut() {
                    if !object
                        .get("bundle_hash")
                        .and_then(Value::as_object)
                        .is_some_and(|marker| marker.contains_key(MARKER_KEY))
                    {
                        object.insert("bundle_hash".to_string(), json!(""));
                    }
                    if !object
                        .get("signature")
                        .and_then(Value::as_object)
                        .is_some_and(|marker| marker.contains_key(MARKER_KEY))
                    {
                        object.insert("signature".to_string(), json!(""));
                    }
                }
            }
            if expected != doc.projection {
                projection_issues.push(
                    "projection is not exactly the original proof with the listed redactions replaced by their commitment markers (unredacted content was modified, extra content was added, or a redaction path is wrong)"
                        .to_string(),
                );
            }
        } else {
            projection_issues.push("original JSON could not be parsed".to_string());
        }
        record_check(
            &mut checks,
            &mut errors,
            "projection_matches_original",
            projection_issues.is_empty(),
            if projection_issues.is_empty() {
                "projection equals the original proof with exactly the listed redactions replaced by their commitment markers; every unredacted value is bound to the signed original".to_string()
            } else {
                projection_issues.join("; ")
            },
        );
    } else {
        warnings.push(
            "No --original proof supplied: only internal consistency was checked. No Ed25519 signature or BLAKE3 chain was verified, and nothing proves the commitments or unredacted values came from the signed original. Run again with --original <proof> for a verified-against-original result."
                .to_string(),
        );
    }

    let redactions = doc.redactions.len();
    let revealed = doc.openings.len();
    let hidden = redactions.saturating_sub(revealed);
    if hidden > 0 {
        warnings.push(
            "Hidden values are commitments whose salts are not in this document. Hiding holds only while those salts stay secret. This is not encryption and not a zero-knowledge proof: without the original, a verifier cannot confirm that a hidden commitment belongs to the signed proof."
                .to_string(),
        );
    }

    let structurally_ok = errors.is_empty();
    let pinned = pinned_trimmed.is_some();
    // `anchored` means the report is a pass against the signed original.
    // A verified original with no pinned ledger key is not anchored.
    let anchored = structurally_ok && original_raw.is_some() && original_verified && pinned;
    // A result reads as a pass only when the signed original was verified and
    // the ledger key was pinned. Internal consistency alone is not a pass.
    if structurally_ok && original_raw.is_none() {
        errors
            .push("no original proof was supplied: internal consistency is not a pass".to_string());
    } else if structurally_ok && !pinned {
        errors.push(
            "ledger public key was not pinned: an unpinned verification is not a pass".to_string(),
        );
    }
    let ok = errors.is_empty() && anchored && pinned;
    let verdict = if !ok {
        "rejected"
    } else if anchored {
        "verified-against-original"
    } else {
        "self-consistent-only"
    };

    VerifyReport {
        format: REPORT_FORMAT.to_string(),
        ok,
        verdict: verdict.to_string(),
        anchored,
        signature_verification: if original_raw.is_some() {
            "performed-on-original".to_string()
        } else {
            "not-performed".to_string()
        },
        redactions,
        revealed,
        hidden,
        ledger_public_key: Some(doc.original.ledger_public_key.clone()),
        head: Some(doc.original.head.clone()),
        errors,
        warnings,
        checks,
        note: REPORT_NOTE.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../qat-verify-wasm/tests/fixtures")
            .join(name);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("reading fixture {}: {error}", path.display()))
    }

    fn smoke_proof() -> String {
        fixture("smoke-05-proof.qat-proof")
    }

    fn clean_proof() -> String {
        fixture("clean-vector.qat-proof")
    }

    fn doc_value(raw: &str, fields: &[&str], reveal: &[&str]) -> Value {
        doc_and_salts(raw, fields, reveal).0
    }

    fn doc_and_salts(
        raw: &str,
        fields: &[&str],
        reveal: &[&str],
    ) -> (Value, BTreeMap<String, String>) {
        let fields: Vec<String> = fields.iter().map(|value| value.to_string()).collect();
        let reveal: Vec<String> = reveal.iter().map(|value| value.to_string()).collect();
        let doc = build_redacted_projection(raw, &fields, &reveal).expect("redaction succeeds");
        let salts = doc.holder_salts.clone();
        (
            serde_json::to_value(&doc).expect("document serializes"),
            salts,
        )
    }

    fn verify_anchored(value: &Value, raw: &str, salts: &BTreeMap<String, String>) -> VerifyReport {
        let key = value["original"]["ledger_public_key"]
            .as_str()
            .expect("ledger key");
        verify_redacted_document_with_salts(value, Some(raw), Some(key), Some(salts))
    }

    #[test]
    fn redaction_hides_value_in_record_and_index_and_verifies_against_original() {
        let raw = clean_proof();
        let original: Value = serde_json::from_str(&raw).expect("parse fixture");
        let label = original
            .pointer("/snapshot/records/0/node/label")
            .and_then(Value::as_str)
            .expect("fixture label")
            .to_string();
        let node_id = original
            .pointer("/snapshot/records/0/node/id")
            .and_then(Value::as_str)
            .expect("fixture node id")
            .to_string();

        let (value, salts) = doc_and_salts(&raw, &["snapshot.records.0.node.label"], &[]);
        let text = serde_json::to_string(&value).expect("serialize");
        assert!(!text.contains(&label), "redacted label leaked: {label}");
        let redactions = value["redactions"].as_array().expect("redactions");
        assert!(
            redactions.len() >= 2,
            "record + snapshot.nodes mirror, plus record bindings"
        );
        assert!(redactions
            .iter()
            .all(|item| item.get("salt").is_none() || item["revealed"] == true));
        let published = serde_json::to_string(&value).unwrap();
        assert!(
            !published.contains(&node_id)
                || value["projection"]["snapshot"]["nodes"]
                    .get(&node_id)
                    .is_some()
        );
        let mirrored = value
            .pointer("/projection/snapshot/nodes")
            .expect("nodes map");
        assert!(
            mirrored.get(MARKER_KEY).is_some(),
            "nodes map key is the record hash, so the whole map must be committed"
        );
        assert_eq!(value["openings"].as_array().map(Vec::len), Some(0));

        let unanchored = verify_redacted_document(&value, None, None);
        assert!(!unanchored.ok, "unanchored verification must not pass");
        assert_eq!(unanchored.verdict, "rejected");
        assert!(!unanchored.anchored);
        assert_eq!(unanchored.signature_verification, "not-performed");

        let unpinned = verify_redacted_document(&value, Some(&raw), None);
        assert!(!unpinned.ok, "unpinned verification must not pass");
        assert!(
            !unpinned.anchored,
            "an unpinned result must not report anchored"
        );
        let anchored = verify_anchored(&value, &raw, &salts);
        assert!(anchored.ok, "{:?}", anchored.errors);
        assert_eq!(anchored.verdict, "verified-against-original");
        assert!(anchored.anchored);
        assert_eq!(anchored.signature_verification, "performed-on-original");
        assert!(anchored.errors.is_empty());
    }

    #[test]
    fn revealed_field_validates_from_openings_only() {
        let raw = smoke_proof();
        let (value, salts) = doc_and_salts(&raw, &[], &["snapshot.records.0.node.label"]);
        let redactions = value["redactions"].as_array().expect("redactions");
        let revealed: Vec<_> = redactions
            .iter()
            .filter(|redaction| redaction["revealed"] == true)
            .collect();
        assert_eq!(
            revealed.len(),
            1,
            "the record label is opened; its mirror sits inside the committed nodes map"
        );
        let openings = value["openings"].as_array().expect("openings");
        assert_eq!(openings.len(), 1);
        assert_eq!(openings[0]["path"], "/snapshot/records/0/node/label");
        assert_eq!(openings[0]["value"], "final-smoke host");
        // The label is only present as an opening; it is never plaintext in the
        // projection skeleton.
        let projected_label = value
            .pointer("/projection/snapshot/records/0/node/label")
            .expect("projected label");
        assert!(projected_label.get(MARKER_KEY).is_some());
        let text = serde_json::to_string(&value).expect("serialize");
        assert!(
            text.contains("final-smoke host"),
            "revealed label should appear in openings"
        );
        assert!(
            !text.contains("\"windows\""),
            "hidden attribute value leaked"
        );
        assert!(
            value["redactions"]
                .as_array()
                .expect("redactions")
                .iter()
                .filter(|redaction| redaction["revealed"] == false)
                .count()
                > 5
        );

        let report = verify_anchored(&value, &raw, &salts);
        assert!(report.ok, "{:?}", report.errors);
        assert!(report.anchored);
        assert_eq!(report.verdict, "verified-against-original");
        assert!(report.revealed >= 1);
        assert!(report.hidden > 5);

        let unanchored = verify_redacted_document(&value, None, None);
        assert!(!unanchored.ok);
        assert_eq!(unanchored.verdict, "rejected");
    }

    #[test]
    fn tampered_opening_is_rejected_even_without_original() {
        let raw = smoke_proof();
        let mut value = doc_value(&raw, &[], &["snapshot.records.0.node.label"]);
        value["openings"][0]["value"] = json!("forged host");

        let without_original = verify_redacted_document(&value, None, None);
        assert!(!without_original.ok);
        assert_eq!(without_original.verdict, "rejected");
        assert!(without_original
            .errors
            .iter()
            .any(|error| error.contains("does not match its commitment")));

        let with_original = verify_redacted_document(&value, Some(&raw), None);
        assert!(!with_original.ok);
        assert!(!with_original.anchored);
        assert_eq!(with_original.verdict, "rejected");
    }

    #[test]
    fn tampered_commitment_is_rejected() {
        let raw = smoke_proof();
        let mut value = doc_value(&raw, &["snapshot.records.0.node.label"], &[]);
        value["redactions"][0]["commitment"] = json!("0".repeat(64));

        let report = verify_redacted_document(&value, None, None);
        assert!(!report.ok);
        assert!(report
            .errors
            .iter()
            .any(|error| error.contains("marker") || error.contains("commitment")));

        let anchored = verify_redacted_document(&value, Some(&raw), None);
        assert!(!anchored.ok);
        assert!(!anchored.anchored);
    }

    #[test]
    fn tampered_unredacted_projection_is_only_caught_with_original() {
        let raw = smoke_proof();
        let (mut value, salts) = doc_and_salts(&raw, &["snapshot.records.0.node.label"], &[]);
        value["projection"]["snapshot"]["records"][0]["node"]["attributes"]["os"] = json!("linux");

        // Honest limit: without the original, an unredacted field is not
        // anchored to any signature, so the document is merely self-consistent.
        let loose = verify_redacted_document(&value, None, None);
        assert!(!loose.ok);
        assert_eq!(loose.verdict, "rejected");
        assert!(!loose.anchored);

        let anchored = verify_anchored(&value, &raw, &salts);
        assert!(!anchored.ok);
        assert!(!anchored.anchored);
        assert_eq!(anchored.verdict, "rejected");
        assert!(anchored
            .errors
            .iter()
            .any(|error| error.contains("projection is not exactly the original")));
    }

    #[test]
    fn tampered_original_proof_is_rejected() {
        let raw = smoke_proof();
        let value = doc_value(&raw, &["snapshot.records.0.node.label"], &[]);

        let mut original: Value = serde_json::from_str(&raw).expect("parse fixture");
        original["snapshot"]["records"][0]["node"]["attributes"]["os"] = json!("linux");
        let tampered_raw = serde_json::to_string(&original).expect("serialize");

        let report = verify_redacted_document(&value, Some(&tampered_raw), None);
        assert!(!report.ok);
        assert!(!report.anchored);
        assert_eq!(report.verdict, "rejected");
        assert!(report.errors.iter().any(|error| error
            .contains("original proof failed offline verification")
            || error.contains("sha256 of the exact --original bytes")));
    }

    #[test]
    fn pinned_public_key_is_enforced() {
        let raw = smoke_proof();
        let (value, salts) = doc_and_salts(&raw, &["snapshot.records.0.node.label"], &[]);

        let good = verify_anchored(&value, &raw, &salts);
        assert!(good.ok, "{:?}", good.errors);
        assert!(good.anchored);

        let bad_key = "0".repeat(64);
        let bad = verify_redacted_document(&value, Some(&raw), Some(&bad_key));
        assert!(!bad.ok);
        assert!(!bad.anchored);
        assert!(bad
            .errors
            .iter()
            .any(|error| error.contains("does not equal the ledger_public_key")));
    }

    #[test]
    fn cannot_reveal_inside_a_redacted_container() {
        let raw = clean_proof();
        let error = build_redacted_projection(
            &raw,
            &["snapshot.records.0.node.attributes".to_string()],
            &["snapshot.records.0.node.attributes.note".to_string()],
        )
        .expect_err("revealing a descendant of a redacted container must fail");
        assert!(
            error.to_string().contains("redacted container"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn selectors_cover_bare_name_dotted_and_json_pointer() {
        let raw = clean_proof();

        let bare = build_redacted_projection(&raw, &["label".to_string()], &[])
            .expect("bare field name selector");
        let label_paths = bare
            .redactions
            .iter()
            .filter(|redaction| redaction.path.ends_with("/label"))
            .count();
        assert!(
            label_paths >= 1
                || bare
                    .redactions
                    .iter()
                    .any(|item| item.path == "/snapshot/nodes"),
            "expected label copies or a committed nodes map, got {label_paths}"
        );

        let dotted = build_redacted_projection(
            &raw,
            &["snapshot.records.0.node.attributes.site".to_string()],
            &[],
        )
        .expect("dotted selector");
        let pointer = build_redacted_projection(
            &raw,
            &["/snapshot/records/0/node/attributes/site".to_string()],
            &[],
        )
        .expect("JSON Pointer selector");
        assert!(
            dotted.redactions.len() >= 2,
            "record + node index copy, plus record bindings"
        );
        let mut dotted_paths: Vec<_> = dotted.redactions.iter().map(|r| r.path.clone()).collect();
        let mut pointer_paths: Vec<_> = pointer.redactions.iter().map(|r| r.path.clone()).collect();
        dotted_paths.sort();
        pointer_paths.sort();
        assert_eq!(dotted_paths, pointer_paths);

        let error = build_redacted_projection(&raw, &["does-not-exist".to_string()], &[])
            .expect_err("unknown selector must fail");
        assert!(error.to_string().contains("does not match"));
    }

    #[test]
    fn default_redacts_every_leaf_and_container_reveal_keeps_subtree_clear() {
        let raw = smoke_proof();
        let (value, salts) = doc_and_salts(&raw, &[], &[]);
        let text = serde_json::to_string(&value).expect("serialize");
        assert!(!text.contains("final-smoke host"));
        assert!(!text.contains("\"windows\""));
        assert!(value["redactions"].as_array().map(Vec::len).unwrap_or(0) > 10);
        let report = verify_anchored(&value, &raw, &salts);
        assert!(report.ok, "{:?}", report.errors);
        assert!(report.anchored);

        // Revealing an enclosing container keeps its whole subtree in the clear
        // (plaintext), with no openings for its leaves.
        let (value, salts) = doc_and_salts(&raw, &[], &["snapshot.records.0.node"]);
        let text = serde_json::to_string(&value).expect("serialize");
        assert!(text.contains("final-smoke host"));
        assert!(text.contains("\"windows\""));
        let openings = value["openings"].as_array().expect("openings");
        assert!(openings
            .iter()
            .all(|opening| !opening["path"].as_str().unwrap_or("").ends_with("/label")));
        let report = verify_anchored(&value, &raw, &salts);
        assert!(report.ok, "{:?}", report.errors);
        assert!(report.anchored);
    }

    #[test]
    fn empty_ledger_proof_still_works_or_fails_honestly() {
        // The smoke fixture is non-empty; this only asserts that an entirely
        // redacted proof keeps a valid reference to its head/key.
        let raw = smoke_proof();
        let value = doc_value(&raw, &[], &[]);
        assert_eq!(value["original"]["record_count"], 1);
        assert!(
            value["original"]["ledger_public_key"]
                .as_str()
                .unwrap_or("")
                .len()
                == 64
        );
        assert!(value["original"]["proof_sha256"]
            .as_str()
            .unwrap_or("")
            .is_empty());
    }

    #[test]
    fn hidden_salt_and_record_hash_are_not_published() {
        let raw = smoke_proof();
        let original: Value = serde_json::from_str(&raw).expect("parse fixture");
        let record_hash = original
            .pointer("/snapshot/records/0/node/blake3")
            .and_then(Value::as_str)
            .expect("record hash")
            .to_string();
        let (value, salts) = doc_and_salts(&raw, &["snapshot.records.0.node.label"], &[]);
        let text = serde_json::to_string(&value).expect("serialize");
        assert!(
            !text.contains(&record_hash),
            "unsalted record hash stayed in the public projection"
        );
        for redaction in value["redactions"].as_array().expect("redactions") {
            if redaction["revealed"] == false {
                assert!(
                    redaction.get("salt").is_none(),
                    "hidden salt published for {}",
                    redaction["path"]
                );
            }
        }
        assert!(!salts.is_empty());
        // Guessing the hidden label cannot be confirmed from the public document:
        // the salt is absent, so a candidate commitment cannot be recomputed.
        assert!(value["redactions"].as_array().unwrap().iter().any(|item| {
            item["path"] == "/snapshot/records/0/node/label" && item.get("salt").is_none()
        }));
        assert!(
            !text.contains("final-smoke host"),
            "hidden label stayed in the public document"
        );
        let without_salts = verify_redacted_document_with_salts(
            &value,
            Some(&raw),
            value["original"]["ledger_public_key"].as_str(),
            None,
        );
        assert!(
            !without_salts.ok,
            "hidden commitments must not verify without the holder salts"
        );
        let report = verify_anchored(&value, &raw, &salts);
        assert!(report.ok, "{:?}", report.errors);
    }

    #[test]
    fn guessed_hidden_label_cannot_be_confirmed_from_the_public_document() {
        let raw = smoke_proof();
        let (value, _) = doc_and_salts(&raw, &["snapshot.records.0.node.label"], &[]);
        let commitment = value["redactions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["path"] == "/snapshot/records/0/node/label")
            .expect("label commitment")["commitment"]
            .as_str()
            .unwrap()
            .to_string();
        for guess in ["final-smoke host", "allow", "deny", ""] {
            let invented = qat_zk::commit::commit_field(
                &[0u8; 32],
                "/snapshot/records/0/node/label",
                &json!(guess),
            );
            assert_ne!(invented, commitment);
        }
    }

    #[test]
    fn container_redaction_does_not_publish_the_record_id() {
        let raw = smoke_proof();
        let original: Value = serde_json::from_str(&raw).expect("parse fixture");
        let record_id = original
            .pointer("/snapshot/records/0/node/id")
            .and_then(Value::as_str)
            .expect("record id")
            .to_string();
        let (value, salts) = doc_and_salts(&raw, &["/snapshot/records/0/node"], &[]);
        let text = serde_json::to_string(&value).expect("serialize");
        assert!(
            !text.contains(&record_id),
            "container redaction left the record id in the public document"
        );
        assert!(
            value
                .pointer("/projection/snapshot/nodes")
                .and_then(|nodes| nodes.get(MARKER_KEY))
                .is_some(),
            "nodes map key is the record id, so the map must be committed"
        );
        let report = verify_anchored(&value, &raw, &salts);
        assert!(report.ok, "{:?}", report.errors);
    }

    #[test]
    fn unsigned_json_members_are_rejected() {
        let raw = smoke_proof();
        let mut proof: Value = serde_json::from_str(&raw).expect("parse fixture");
        proof["unsigned_note"] = json!("not covered by the signature");
        let tampered = serde_json::to_string(&proof).expect("serialize");
        let error = build_redacted_projection(&tampered, &["label".to_string()], &[])
            .expect_err("unsigned members must be rejected");
        assert!(
            error.to_string().contains("unsigned members")
                || error.to_string().contains("offline verification"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn recipe_tampering_is_rejected() {
        let raw = smoke_proof();
        let mut value = doc_value(&raw, &["snapshot.records.0.node.label"], &[]);
        value["recipe"][0] = json!("1. Trust the issuer.");
        let report = verify_redacted_document(&value, Some(&raw), None);
        assert!(!report.ok);
        assert!(report
            .errors
            .iter()
            .any(|error| error.contains("recipe do not match")));
    }
}
