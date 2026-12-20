//! Canonical JSON preimages, content digests and Ed25519 verification.
//!
//! Every rule here is a byte-for-byte re-implementation of the verification
//! subset of `qat-ledger::canonical` (canonical JSON, node/edge preimages,
//! BLAKE3/SHA-256 digests, `verify_strict` Ed25519 checks).

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::model::{
    LedgerRecord, SijillBundle, Snapshot, BODY_VERSION, GENESIS_HASH, SIJILL_FORMAT,
};

/// Length of a BLAKE3/SHA-256 hex digest.
pub const DIGEST_HEX_LEN: usize = 64;

/// The subset of a bundle that its `bundle_hash` and signature cover.
#[derive(Serialize)]
struct SijillPayload<'a> {
    format: &'a str,
    issued_at_us: i64,
    ledger_public_key: &'a str,
    snapshot: &'a Snapshot,
}

impl SijillBundle {
    /// Canonical JSON of the signed payload (everything except `bundle_hash`
    /// and `signature`), exactly as `SijillBundle::canonical_payload` computes it.
    pub fn canonical_payload(&self) -> Result<String, String> {
        let payload = SijillPayload {
            format: &self.format,
            issued_at_us: self.issued_at_us,
            ledger_public_key: &self.ledger_public_key,
            snapshot: &self.snapshot,
        };
        let value = serde_json::to_value(&payload).map_err(|error| {
            format!("record codec error: cannot encode the sijill payload: {error}")
        })?;
        Ok(canonical_json(&value))
    }
}

/// Serialize a JSON value into the canonical form documented in
/// `docs/QAT_PROOF_SPEC.md` §3: UTF-8, compact, object keys sorted by Unicode
/// code point at every level, arrays in order, serde_json number formatting and
/// standard JSON string escapes.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(&number.to_string()),
        Value::String(text) => write_json_string(text, out),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|left, right| left.0.cmp(right.0));
            out.push('{');
            for (index, (key, item)) in entries.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_json_string(key, out);
                out.push(':');
                write_canonical(item, out);
            }
            out.push('}');
        }
    }
}

fn write_json_string(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            control if (control as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

fn insert_common(
    fields: &mut BTreeMap<String, Value>,
    record_type: &'static str,
    sequence: u64,
    created_at_us: i64,
    prev_hash: &str,
    public_key: &str,
) {
    fields.insert("version".to_string(), Value::from(BODY_VERSION));
    fields.insert("record_type".to_string(), Value::from(record_type));
    fields.insert("sequence".to_string(), Value::from(sequence));
    fields.insert("created_at_us".to_string(), Value::from(created_at_us));
    fields.insert("prev_hash".to_string(), Value::from(prev_hash));
    fields.insert("public_key".to_string(), Value::from(public_key));
}

/// Rebuild the exact canonical preimage text that was hashed into
/// `id`/`blake3`/`sha256` and signed into `signature`.
///
/// The key sets and value encodings match `qat-ledger::record_preimage`:
/// node preimages carry `attributes, created_at_us, evidence, kind, label,
/// parents, prev_hash, public_key, record_type, sequence, version`; edge
/// preimages carry `created_at_us, evidence, from, prev_hash, public_key,
/// record_type, relation, sequence, to, version`.
pub fn record_preimage(record: &LedgerRecord) -> String {
    match record {
        LedgerRecord::Node { prev_hash, node } => {
            let mut fields: BTreeMap<String, Value> = BTreeMap::new();
            insert_common(
                &mut fields,
                "node",
                node.sequence,
                node.created_at_us,
                prev_hash,
                &node.public_key,
            );
            fields.insert("kind".to_string(), Value::from(node.kind.as_str()));
            fields.insert("label".to_string(), Value::from(node.label.as_str()));
            let attributes: serde_json::Map<String, Value> = node
                .attributes
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            fields.insert("attributes".to_string(), Value::Object(attributes));
            fields.insert("evidence".to_string(), Value::from(node.evidence.as_str()));
            fields.insert(
                "parents".to_string(),
                Value::Array(node.parents.iter().cloned().map(Value::String).collect()),
            );
            canonical_json(&Value::Object(fields.into_iter().collect()))
        }
        LedgerRecord::Edge { prev_hash, edge } => {
            let mut fields: BTreeMap<String, Value> = BTreeMap::new();
            insert_common(
                &mut fields,
                "edge",
                edge.sequence,
                edge.created_at_us,
                prev_hash,
                &edge.public_key,
            );
            fields.insert("from".to_string(), Value::from(edge.from.as_str()));
            fields.insert("to".to_string(), Value::from(edge.to.as_str()));
            fields.insert("relation".to_string(), Value::from(edge.relation.as_str()));
            fields.insert("evidence".to_string(), Value::from(edge.evidence.as_str()));
            canonical_json(&Value::Object(fields.into_iter().collect()))
        }
    }
}

/// Lowercase BLAKE3-256 hex digest of arbitrary bytes.
pub fn blake3_hex_of(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

/// Raw 32-byte BLAKE3-256 digest of arbitrary bytes.
pub fn blake3_digest_of(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

/// Lowercase SHA-256 hex digest of arbitrary bytes.
pub fn sha256_hex_of(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Whether `text` is a full, lowercase, 64-character hex digest.
pub fn is_hash_hex(text: &str) -> bool {
    text.len() == DIGEST_HEX_LEN
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Verify a hex Ed25519 signature over a 32-byte digest.
///
/// Like `qat-ledger`, this uses `verify_strict` (cofactorless equation), so
/// malleable and small-order signatures are rejected. Error strings are kept
/// identical to the ledger verifier so that per-record diagnostics match.
pub fn verify_signature(
    public_key_hex: &str,
    digest: &[u8; 32],
    signature_hex: &str,
) -> Result<(), String> {
    let public_key_bytes =
        hex::decode(public_key_hex).map_err(|_| "public_key is not valid hex".to_string())?;
    let public_key_array: [u8; 32] = public_key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "public_key must be 32 bytes".to_string())?;
    let verifying_key = VerifyingKey::from_bytes(&public_key_array)
        .map_err(|error| format!("public_key is not a valid Ed25519 point: {error}"))?;
    let signature_bytes =
        hex::decode(signature_hex).map_err(|_| "signature is not valid hex".to_string())?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|error| format!("signature must be 64 bytes: {error}"))?;
    verifying_key
        .verify_strict(digest, &signature)
        .map_err(|error| format!("Ed25519 signature does not verify: {error}"))
}

/// Re-exported for tests and callers that want the documented constants.
pub const FORMAT: &str = SIJILL_FORMAT;
/// Re-exported genesis constant.
pub const GENESIS: &str = GENESIS_HASH;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EvidenceClass, LedgerEdge, LedgerNode, NodeKind};

    fn sample_node() -> LedgerRecord {
        let mut attributes = BTreeMap::new();
        attributes.insert("z_key".to_string(), Value::from(1));
        attributes.insert("a_key".to_string(), Value::from("value"));
        attributes.insert(
            "nested".to_string(),
            serde_json::json!({"z": [1, 2, {"b": true, "a": null}], "a": "x"}),
        );
        LedgerRecord::Node {
            prev_hash: "00".repeat(32),
            node: LedgerNode {
                id: "ab".repeat(32),
                kind: NodeKind::Host,
                label: "host-1".to_string(),
                attributes,
                evidence: EvidenceClass::Observed,
                parents: vec!["cd".repeat(32)],
                sequence: 1,
                created_at_us: 1_700_000_000_000_000,
                blake3: "ab".repeat(32),
                sha256: "ef".repeat(32),
                signature: "12".repeat(64),
                public_key: "34".repeat(32),
            },
        }
    }

    #[test]
    fn canonical_json_sorts_nested_keys_without_whitespace() {
        let value = serde_json::json!({
            "z": 1,
            "a": {"y": [3, {"b": 2, "a": 1}], "x": "line\nbreak"},
        });
        assert_eq!(
            canonical_json(&value),
            r#"{"a":{"x":"line\nbreak","y":[3,{"a":1,"b":2}]},"z":1}"#
        );
    }

    #[test]
    fn canonical_json_escapes_controls_and_quotes() {
        let value = Value::String("quote\" slash\\ tab\t ctrl\u{01} unicode\u{00e9}".to_string());
        assert_eq!(
            canonical_json(&value),
            "\"quote\\\" slash\\\\ tab\\t ctrl\\u0001 unicode\u{00e9}\""
        );
    }

    #[test]
    fn node_preimage_matches_the_ledger_vector_byte_for_byte() {
        let record = sample_node();
        let preimage = record_preimage(&record);
        let parsed: Value = serde_json::from_str(&preimage).expect("preimage is JSON");
        let keys: Vec<&str> = parsed
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            vec![
                "attributes",
                "created_at_us",
                "evidence",
                "kind",
                "label",
                "parents",
                "prev_hash",
                "public_key",
                "record_type",
                "sequence",
                "version",
            ]
        );
        assert_eq!(parsed["record_type"], "node");
        assert_eq!(parsed["kind"], "host");
        assert_eq!(parsed["evidence"], "observed");
        assert_eq!(parsed["version"], 1);
        assert_eq!(
            preimage,
            concat!(
                r#"{"attributes":{"a_key":"value","nested":{"a":"x","z":[1,2,{"a":null,"b":true}]},"z_key":1},"#,
                r#""created_at_us":1700000000000000,"evidence":"observed","kind":"host","label":"host-1","#,
                r#""parents":["cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"],"#,
                r#""prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","#,
                r#""public_key":"3434343434343434343434343434343434343434343434343434343434343434","#,
                r#""record_type":"node","sequence":1,"version":1}"#
            )
        );
    }

    #[test]
    fn edge_preimage_matches_the_ledger_vector_byte_for_byte() {
        let record = LedgerRecord::Edge {
            prev_hash: "00".repeat(32),
            edge: LedgerEdge {
                id: "ab".repeat(32),
                from: "11".repeat(32),
                to: "22".repeat(32),
                relation: "runs_on".to_string(),
                evidence: EvidenceClass::Inferred,
                sequence: 2,
                created_at_us: 42,
                blake3: "ab".repeat(32),
                sha256: "ef".repeat(32),
                signature: "12".repeat(64),
                public_key: "34".repeat(32),
            },
        };
        let preimage = record_preimage(&record);
        assert_eq!(
            preimage,
            concat!(
                r#"{"created_at_us":42,"evidence":"inferred","from":"1111111111111111111111111111111111111111111111111111111111111111","#,
                r#""prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","#,
                r#""public_key":"3434343434343434343434343434343434343434343434343434343434343434","#,
                r#""record_type":"edge","relation":"runs_on","sequence":2,"#,
                r#""to":"2222222222222222222222222222222222222222222222222222222222222222","version":1}"#
            )
        );
    }

    #[test]
    fn digest_helpers_match_published_vectors() {
        assert_eq!(
            blake3_hex_of(b"abc"),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        assert_eq!(
            sha256_hex_of(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(is_hash_hex(&"ab".repeat(32)));
        assert!(!is_hash_hex(&"AB".repeat(32)));
        assert!(!is_hash_hex("abc"));
        assert!(!is_hash_hex(&"é".repeat(32)));
    }

    #[test]
    fn signature_verification_rejects_modified_digests_keys_and_signatures() {
        use ed25519_dalek::{Signer, SigningKey};

        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let public_hex = hex::encode(signing.verifying_key().to_bytes());
        let digest = blake3_digest_of(b"qat-ledger-test");
        let signature_hex = hex::encode(signing.sign(&digest).to_bytes());
        assert!(verify_signature(&public_hex, &digest, &signature_hex).is_ok());

        let mut other_digest = digest;
        other_digest[0] ^= 0x01;
        assert!(verify_signature(&public_hex, &other_digest, &signature_hex).is_err());
        assert!(verify_signature(&public_hex, &digest, "zz").is_err());
        assert!(verify_signature(&"00".repeat(32), &digest, &signature_hex).is_err());
        assert!(verify_signature("not-hex", &digest, &signature_hex).is_err());
        assert!(verify_signature(&public_hex, &digest, "").is_err());
        assert!(verify_signature(&public_hex, &digest, &"00".repeat(63)).is_err());
    }
}
