//! rkyv-encoded record bodies.
//!
//! The SQLite `records.body` column holds an rkyv 0.8 archive of
//! [`RecordBody`]. The archive mirrors the signed facts of the record: the
//! chain position, timestamp, previous hash, signer, and the node or edge
//! payload. It is a redundant, validated representation of the record whose
//! canonical preimage hash and Ed25519 signature live in the adjacent columns.
//!
//! Decoding always goes through the checked rkyv API (`bytecheck` validation)
//! after copying the blob into a properly aligned buffer, so malformed or
//! truncated bytes are reported as [`LedgerError::Codec`] instead of causing
//! undefined behaviour.

use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};

use crate::error::LedgerError;
use crate::model::{EvidenceClass, NodeKind};

/// Version of the rkyv record body layout and of the canonical preimage.
pub const BODY_VERSION: u32 = 1;

/// The signed payload of a record: either a node assertion or an edge.
#[derive(
    Archive, RkyvSerialize, RkyvDeserialize, Debug, Clone, PartialEq, Serialize, Deserialize,
)]
pub enum BodyPayload {
    /// A node assertion. `attributes_json` is the canonical JSON text of the
    /// attribute map (sorted keys, no whitespace).
    Node {
        /// Kind of node.
        kind: NodeKind,
        /// Human-readable label.
        label: String,
        /// Canonical JSON text of the attribute map.
        attributes_json: String,
        /// Evidence class.
        evidence: EvidenceClass,
        /// Full ids of parent nodes.
        parents: Vec<String>,
    },
    /// An edge assertion between two existing nodes.
    Edge {
        /// Full source node id.
        from: String,
        /// Full target node id.
        to: String,
        /// Relation name.
        relation: String,
        /// Evidence class.
        evidence: EvidenceClass,
    },
}

/// The rkyv-encoded record body stored in `records.body`.
#[derive(Archive, RkyvSerialize, RkyvDeserialize, Debug, Clone, PartialEq)]
pub struct RecordBody {
    /// Body layout version ([`BODY_VERSION`]).
    pub version: u32,
    /// One-based chain position (must equal the row's `sequence`).
    pub sequence: u64,
    /// Creation timestamp in Unix microseconds.
    pub created_at_us: i64,
    /// Id of the previous record ([`crate::GENESIS_HASH`] for sequence 1).
    pub prev_hash: String,
    /// Signing public key (Ed25519, hex) bound into the preimage.
    pub public_key: String,
    /// Node or edge payload.
    pub payload: BodyPayload,
}

/// Encode a record body with rkyv (deterministic, little-endian archive).
pub fn encode_record_body(body: &RecordBody) -> Result<Vec<u8>, LedgerError> {
    rkyv::to_bytes::<RkyvError>(body)
        .map(|archived| archived.to_vec())
        .map_err(|error| LedgerError::Codec(format!("rkyv encode failed: {error}")))
}

/// Decode and validate a record body that was produced by
/// [`encode_record_body`].
///
/// The bytes are copied into an aligned buffer before checked rkyv access so
/// the function behaves identically for slices returned by SQLite.
pub fn decode_record_body(bytes: &[u8]) -> Result<RecordBody, LedgerError> {
    if bytes.is_empty() {
        return Err(LedgerError::Codec("rkyv record body is empty".to_string()));
    }
    let mut aligned: AlignedVec<16> = AlignedVec::with_capacity(bytes.len());
    aligned.extend_from_slice(bytes);
    let body = rkyv::from_bytes::<RecordBody, RkyvError>(&aligned)
        .map_err(|error| LedgerError::Codec(format!("rkyv decode failed: {error}")))?;
    if body.version != BODY_VERSION {
        return Err(LedgerError::Codec(format!(
            "unsupported record body version {} (this build understands version {BODY_VERSION})",
            body.version
        )));
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node_body() -> RecordBody {
        RecordBody {
            version: BODY_VERSION,
            sequence: 7,
            created_at_us: 1_700_000_000_000_000,
            prev_hash: "ab".repeat(32),
            public_key: "cd".repeat(32),
            payload: BodyPayload::Node {
                kind: NodeKind::Vulnerability,
                label: "CVE-2026-0001".to_string(),
                attributes_json: r#"{"cvss":9.8,"notes":"unicode \u00e9 \u4e2d"}"#.to_string(),
                evidence: EvidenceClass::Observed,
                parents: vec!["11".repeat(32), "22".repeat(32)],
            },
        }
    }

    fn edge_body() -> RecordBody {
        RecordBody {
            version: BODY_VERSION,
            sequence: 8,
            created_at_us: 1_700_000_000_000_001,
            prev_hash: "ef".repeat(32),
            public_key: "cd".repeat(32),
            payload: BodyPayload::Edge {
                from: "11".repeat(32),
                to: "22".repeat(32),
                relation: "exploits".to_string(),
                evidence: EvidenceClass::Inferred,
            },
        }
    }

    #[test]
    fn rkyv_round_trip_preserves_node_and_edge_bodies() {
        let node = node_body();
        let encoded = encode_record_body(&node).expect("encode node");
        assert!(!encoded.is_empty());
        assert_eq!(decode_record_body(&encoded).expect("decode node"), node);

        let edge = edge_body();
        let encoded_edge = encode_record_body(&edge).expect("encode edge");
        assert_ne!(encoded, encoded_edge);
        assert_eq!(
            decode_record_body(&encoded_edge).expect("decode edge"),
            edge
        );
    }

    #[test]
    fn rkyv_encoding_is_deterministic() {
        let body = node_body();
        let first = encode_record_body(&body).expect("first encode");
        let second = encode_record_body(&body).expect("second encode");
        assert_eq!(first, second);
    }

    #[test]
    fn rkyv_decode_accepts_unaligned_slices() {
        let body = node_body();
        let encoded = encode_record_body(&body).expect("encode");
        for offset in 0..8usize {
            let mut shifted = vec![0u8; offset];
            shifted.extend_from_slice(&encoded);
            let expected = body.clone();
            assert_eq!(
                decode_record_body(&shifted[offset..]).expect("decode shifted"),
                expected
            );
        }
    }

    #[test]
    fn rkyv_decode_rejects_truncated_and_corrupted_bodies() {
        let encoded = encode_record_body(&node_body()).expect("encode");
        assert!(decode_record_body(&[]).is_err());
        assert!(decode_record_body(&encoded[..encoded.len() / 2]).is_err());
        assert!(decode_record_body(&encoded[..encoded.len() - 1]).is_err());

        let mut flipped = encoded.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0xff;
        let outcome = decode_record_body(&flipped);
        assert!(outcome.is_err() || outcome.expect("decoded") != node_body());
    }

    #[test]
    fn rkyv_decode_rejects_unknown_body_version() {
        let mut body = node_body();
        body.version = BODY_VERSION + 1;
        let encoded = encode_record_body(&body).expect("encode");
        let error = decode_record_body(&encoded).expect_err("unknown version must be rejected");
        assert!(error
            .to_string()
            .contains("unsupported record body version"));
    }
}
