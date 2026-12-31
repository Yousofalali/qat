//! Structural reader for ordered Sijill proof records.
//!
//! This is **not** a cryptographic verifier. It reads the ordered
//! `snapshot.records` array, extracts node records and resolves the parent DAG
//! from record order. Hashes, signatures, mirrors in `snapshot.nodes` /
//! `snapshot.edges`, and the `prev_hash` chain are intentionally not checked
//! here: use `qat proof verify` or `qat-verify-wasm` first when authenticity
//! matters.
//!
//! Accepted parent spellings, in priority order:
//!
//! 1. `node.parent_ids`;
//! 2. `node.parents` (the current Sijill spelling);
//! 3. record-level `parent_ids` (for simple/flattened inputs);
//! 4. record-level `parents`.
//!
//! A parent must resolve to a **strictly earlier node record**. Unknown,
//! forward, self and therefore cyclic references are rejected. Edge records
//! are counted but do not participate in taint propagation or blame; the causal
//! graph is the node `parent_ids` DAG, as specified by the flow model.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

use serde_json::Value;
use thiserror::Error;

/// One node record, normalised from either the nested Sijill shape or a flat
/// `parent_ids` shape.
#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    /// Content id (`node.id`).
    pub id: String,
    /// Node kind (for example `syscall_event` or `operator_decision`).
    pub kind: String,
    /// Human-readable label.
    pub label: String,
    /// One-based position of this record in the ordered records array.
    pub record: usize,
    /// Claimed sequence number (defaults to the record position).
    pub sequence: u64,
    /// Evidence class string; `observed` is the only value trusted by default.
    pub evidence: String,
    /// Structured attributes used by the labelling rules.
    pub attributes: BTreeMap<String, Value>,
    /// Parents exactly as declared, in declaration order.
    pub parent_ids: Vec<String>,
    /// Resolved parent node indices (always strictly smaller than this node's
    /// index in [`Proof::nodes`]).
    pub parents: Vec<usize>,
}

/// A structurally parsed proof: ordered nodes plus record counts.
#[derive(Debug, Clone, PartialEq)]
pub struct Proof {
    /// The top-level `format` string, reported verbatim.
    pub format: String,
    /// Number of entries in the ordered records array.
    pub records: usize,
    /// Number of edge records (ignored by the flow graph).
    pub edge_records: usize,
    /// Node records in record order. Index is the internal node index.
    pub nodes: Vec<Node>,
}

/// Errors from reading, parsing, validating or labelling a proof.
#[derive(Debug, Error)]
pub enum FlowError {
    /// The proof file could not be read.
    #[error("cannot read proof {path}: {source}")]
    Io {
        /// Path shown to the user.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The input is not valid JSON.
    #[error("proof JSON is invalid: {0}")]
    Json(#[from] serde_json::Error),
    /// The JSON has the wrong proof shape.
    #[error("invalid proof: {0}")]
    InvalidProof(String),
    /// A parent reference is unknown, forward, self-referential or cyclic.
    #[error(
        "record {record} ({node}): parent {parent:?} is not an earlier node; parent_ids must be acyclic and point backwards"
    )]
    ParentNotEarlier {
        /// One-based record position of the child.
        record: usize,
        /// Child node id.
        node: String,
        /// The offending parent id.
        parent: String,
    },
    /// Two node records use the same id.
    #[error("record {record}: duplicate node id {id:?} (first seen at record {first_record})")]
    DuplicateNodeId {
        /// One-based record position of the duplicate.
        record: usize,
        /// One-based record position of the first node.
        first_record: usize,
        /// Duplicated content id.
        id: String,
    },
    /// A taint-label or sink attribute is malformed.
    #[error("record {record} ({node}): invalid {field}={value}: {detail}")]
    InvalidLabel {
        /// One-based record position of the node.
        record: usize,
        /// Node id.
        node: String,
        /// Attribute name (for example `confidentiality` or `taint.integrity`).
        field: String,
        /// Debug rendering of the offending value.
        value: String,
        /// What was expected.
        detail: String,
    },
}

impl Proof {
    /// Read and parse a proof file.
    pub fn from_file(path: &Path) -> Result<Self, FlowError> {
        let source = fs::read_to_string(path).map_err(|source| FlowError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_json_str(&source)
    }

    /// Parse a proof JSON document.
    ///
    /// Both the nested Sijill shape (`snapshot.records[].node`) and a simple
    /// top-level `records` array are accepted. Only ordered node records are
    /// used; edge records are counted and skipped. A proof with no node records
    /// is rejected rather than treated as vacuously clean.
    pub fn from_json_str(json: &str) -> Result<Self, FlowError> {
        let root: Value = serde_json::from_str(json)?;
        let format = root
            .get("format")
            .and_then(Value::as_str)
            .ok_or_else(|| FlowError::InvalidProof("missing string field `format`".to_string()))?
            .to_string();

        let records_value = root
            .pointer("/snapshot/records")
            .or_else(|| root.get("records"))
            .ok_or_else(|| {
                FlowError::InvalidProof(
                    "missing ordered records at `snapshot.records` (or `records`)".to_string(),
                )
            })?;
        let records = records_value.as_array().ok_or_else(|| {
            FlowError::InvalidProof("`records` must be an array in proof order".to_string())
        })?;
        if records.is_empty() {
            return Err(FlowError::InvalidProof(
                "the ordered records array is empty".to_string(),
            ));
        }

        let mut nodes: Vec<Node> = Vec::new();
        let mut edge_records = 0usize;
        let mut node_index: HashMap<String, (usize, usize)> = HashMap::new();

        for (index, raw) in records.iter().enumerate() {
            let position = index + 1;
            if !raw.is_object() {
                return Err(FlowError::InvalidProof(format!(
                    "record {position} is not a JSON object"
                )));
            }
            let declared_type = raw.get("record_type").and_then(Value::as_str);
            let is_edge = match declared_type {
                Some("edge") => true,
                Some("node") => false,
                Some(other) => {
                    return Err(FlowError::InvalidProof(format!(
                        "record {position}: unsupported record_type {other:?}"
                    )))
                }
                None => raw.get("edge").is_some() && raw.get("node").is_none(),
            };
            if is_edge {
                edge_records += 1;
                continue;
            }

            let node_value = raw.get("node").unwrap_or(raw);
            if !node_value.is_object() {
                return Err(FlowError::InvalidProof(format!(
                    "record {position}: node payload is not a JSON object"
                )));
            }
            let id = required_string(node_value, &["id"], position, "node.id")?;
            if id.is_empty() {
                return Err(FlowError::InvalidProof(format!(
                    "record {position}: node.id must not be empty"
                )));
            }
            let kind = required_string(node_value, &["kind"], position, "node.kind")?;
            let label = optional_string(node_value, &["label"], position, "node.label")?
                .unwrap_or_default();
            let sequence = match node_value.get("sequence") {
                None | Some(Value::Null) => position as u64,
                Some(value) => value.as_u64().ok_or_else(|| {
                    FlowError::InvalidProof(format!(
                        "record {position}: node.sequence must be an unsigned integer"
                    ))
                })?,
            };
            let evidence = evidence_string(node_value, raw, position)?;
            let attributes = attributes_of(node_value, position)?;
            let parent_ids = parent_ids_of(node_value, raw, position)?;

            if let Some((_, first_record)) = node_index.get(&id) {
                return Err(FlowError::DuplicateNodeId {
                    record: position,
                    first_record: *first_record,
                    id,
                });
            }

            let mut parents = Vec::with_capacity(parent_ids.len());
            for parent in &parent_ids {
                let Some(&(parent_index, _)) = node_index.get(parent) else {
                    return Err(FlowError::ParentNotEarlier {
                        record: position,
                        node: id,
                        parent: parent.clone(),
                    });
                };
                parents.push(parent_index);
            }

            let node = Node {
                id: id.clone(),
                kind,
                label,
                record: position,
                sequence,
                evidence,
                attributes,
                parent_ids,
                parents,
            };
            let node_idx = nodes.len();
            node_index.insert(id, (node_idx, position));
            nodes.push(node);
        }

        if nodes.is_empty() {
            return Err(FlowError::InvalidProof(
                "proof contains no node records to analyse".to_string(),
            ));
        }

        Ok(Self {
            format,
            records: records.len(),
            edge_records,
            nodes,
        })
    }
}

fn required_string(
    object: &Value,
    keys: &[&str],
    position: usize,
    field: &str,
) -> Result<String, FlowError> {
    for key in keys {
        if let Some(value) = object.get(*key) {
            return value.as_str().map(str::to_string).ok_or_else(|| {
                FlowError::InvalidProof(format!("record {position}: {field} must be a string"))
            });
        }
    }
    Err(FlowError::InvalidProof(format!(
        "record {position}: missing string field {field}"
    )))
}

fn optional_string(
    object: &Value,
    keys: &[&str],
    position: usize,
    field: &str,
) -> Result<Option<String>, FlowError> {
    for key in keys {
        if let Some(value) = object.get(*key) {
            if value.is_null() {
                return Ok(None);
            }
            return value
                .as_str()
                .map(|text| Some(text.to_string()))
                .ok_or_else(|| {
                    FlowError::InvalidProof(format!("record {position}: {field} must be a string"))
                });
        }
    }
    Ok(None)
}

fn evidence_string(node: &Value, record: &Value, position: usize) -> Result<String, FlowError> {
    for target in [node, record] {
        for key in ["evidence", "evidence_class"] {
            if let Some(value) = target.get(key) {
                if value.is_null() {
                    continue;
                }
                return value.as_str().map(str::to_string).ok_or_else(|| {
                    FlowError::InvalidProof(format!(
                        "record {position}: evidence class must be a string"
                    ))
                });
            }
        }
    }
    // Missing evidence is not observed: labels.rs treats it as untrusted.
    Ok("unknown".to_string())
}

fn attributes_of(node: &Value, position: usize) -> Result<BTreeMap<String, Value>, FlowError> {
    match node.get("attributes") {
        None | Some(Value::Null) => Ok(BTreeMap::new()),
        Some(Value::Object(map)) => Ok(map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()),
        Some(_) => Err(FlowError::InvalidProof(format!(
            "record {position}: attributes must be a JSON object"
        ))),
    }
}

fn parent_ids_of(node: &Value, record: &Value, position: usize) -> Result<Vec<String>, FlowError> {
    let mut value = None;
    'search: for target in [node, record] {
        for key in ["parent_ids", "parents"] {
            if let Some(found) = target.get(key) {
                if !found.is_null() {
                    value = Some(found);
                    break 'search;
                }
            }
        }
    }
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let array = value.as_array().ok_or_else(|| {
        FlowError::InvalidProof(format!(
            "record {position}: parent_ids/parents must be an array of node ids"
        ))
    })?;
    let mut seen = HashSet::with_capacity(array.len());
    let mut parents = Vec::with_capacity(array.len());
    for item in array {
        let parent = item.as_str().ok_or_else(|| {
            FlowError::InvalidProof(format!(
                "record {position}: every parent id must be a string"
            ))
        })?;
        if parent.is_empty() {
            return Err(FlowError::InvalidProof(format!(
                "record {position}: parent ids must not be empty"
            )));
        }
        if !seen.insert(parent) {
            return Err(FlowError::InvalidProof(format!(
                "record {position}: duplicate parent id {parent:?} on one node"
            )));
        }
        parents.push(parent.to_string());
    }
    Ok(parents)
}
