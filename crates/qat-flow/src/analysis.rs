//! Forward taint propagation, egress decisions and upstream causal blame.
//!
//! # Propagation
//!
//! Nodes are visited in proof order. Each starts with the local label from
//! [`crate::labels::classify_node`]; its effective label is that label joined
//! with the effective label of every parent. Because every parent must be an
//! earlier record, one forward pass is a topological evaluation. The join only
//! adds taint, so a child cannot declassify its ancestry.
//!
//! Exception: a node whose `taint_flow.schema` is `qat-taint-flow/1` was
//! labelled by `qat proxy --taint-lattice` after the session decision, including
//! operator declassification and the fingerprint-only policy. That recorded
//! label is already the session verdict, so replay uses it as the effective
//! label and does not re-join ancestors.
//!
//! # Blame
//!
//! For each flagged egress sink `s`, let `paths(v, s)` be the number of
//! directed paths from upstream node `v` to `s` in the parent DAG. The reported
//! score is
//!
//! ```text
//! score(v) = paths(v, s) / sum(paths(u, s) for every upstream u)
//! ```
//!
//! Paths are counted exactly with arbitrary-precision integers; only the
//! displayed score is converted to `f64`. Entries are sorted by score
//! descending, then by record position ascending. This is a path-centrality
//! attribution, not a counterfactual or probabilistic claim of causation.

use num_bigint::BigUint;
use num_traits::{ToPrimitive, Zero};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::labels::classify_node;
use crate::lattice::{Taint, TaintDecision};
use crate::proof::{FlowError, Proof};

/// Schema id of the JSON report emitted by `qat-flow --json`.
pub const REPORT_SCHEMA: &str = "qat-flow-report/1";
/// Tool name embedded in reports.
pub const ENGINE: &str = "qat-flow";
/// Exact formula used for the blame scores.
pub const BLAME_METHOD: &str = "score(v) = paths(v -> sink) / sum(paths(u -> sink) for all upstream u); upstream only; ties by record position";

/// Counts of the structural input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofSummary {
    /// Top-level proof format string, reported verbatim.
    pub format: String,
    /// Number of ordered records.
    pub records: usize,
    /// Number of node records.
    pub nodes: usize,
    /// Number of edge records (ignored by the flow graph).
    pub edges: usize,
}

/// One node after local labelling and parent propagation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAnalysis {
    /// One-based position in the ordered records array.
    pub record: usize,
    /// Claimed sequence number.
    pub sequence: u64,
    /// Node content id.
    pub id: String,
    /// Node kind.
    pub kind: String,
    /// Human-readable node label.
    pub label: String,
    /// Evidence class as read from the proof.
    pub evidence: String,
    /// Parent ids in declaration order.
    pub parent_ids: Vec<String>,
    /// Local label before ancestor propagation.
    pub own_taint: Taint,
    /// Local label joined with every ancestor's effective label.
    pub effective_taint: Taint,
    /// Whether this node is flagged as an outbound egress sink.
    pub egress_sink: bool,
    /// Why the local label and sink flag were assigned.
    pub own_taint_basis: Vec<String>,
}

/// One blocked egress decision (the parts needed by `check`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Violation {
    /// Content id of the blocked sink.
    pub sink_id: String,
    /// One-based record position of the sink.
    pub sink_record: usize,
    /// Human-readable sink label.
    pub sink_label: String,
    /// Joined taint at the sink.
    pub taint: Taint,
    /// Human-readable blocking rule.
    pub rule: String,
}

/// One upstream node's contribution to a flagged sink.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlameEntry {
    /// One-based record position of the upstream node.
    pub record: usize,
    /// Claimed sequence number.
    pub sequence: u64,
    /// Node content id.
    pub node_id: String,
    /// Human-readable node label.
    pub label: String,
    /// Exact number of directed paths from this node to the sink (decimal).
    pub path_count: String,
    /// Normalised share of all upstream path counts, in `[0, 1]`.
    pub score: f64,
    /// Local label at this upstream node.
    pub own_taint: Taint,
    /// Effective label at this upstream node.
    pub effective_taint: Taint,
}

/// Causal blame for one flagged egress sink.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlameReport {
    /// Content id of the flagged sink.
    pub sink_id: String,
    /// One-based record position of the sink.
    pub sink_record: usize,
    /// Human-readable sink label.
    pub sink_label: String,
    /// Joined taint at the sink.
    pub sink_taint: Taint,
    /// Whether the sink decision is a blocking violation.
    pub blocked: bool,
    /// Sum of exact upstream path counts (the normalisation denominator).
    pub total_path_incidences: String,
    /// Upstream entries, sorted by score descending then record ascending.
    pub entries: Vec<BlameEntry>,
}

/// Complete machine-readable result of a taint-bearing flow replay.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalysisReport {
    /// Report schema id ([`REPORT_SCHEMA`]).
    pub schema: String,
    /// Tool name ([`ENGINE`]).
    pub engine: String,
    /// Crate version.
    pub engine_version: String,
    /// Always `true`: this analysis does not verify signatures or hashes.
    pub structural_only: bool,
    /// True iff no blocked egress sink was found.
    pub ok: bool,
    /// Structural input counts.
    pub proof: ProofSummary,
    /// Formula used for blame scores.
    pub blame_method: String,
    /// All node analyses in record order.
    pub nodes: Vec<NodeAnalysis>,
    /// One decision per flagged egress sink, in record order.
    pub decisions: Vec<TaintDecision>,
    /// One blame report per flagged egress sink, in record order.
    pub blame: Vec<BlameReport>,
    /// Blocked decisions only, in record order.
    pub violations: Vec<Violation>,
}

/// Analyse a structurally parsed proof.
///
/// Fails only on malformed labels or malformed sink attributes; structural DAG
/// errors were already rejected by [`Proof::from_json_str`]. A clean result
/// means "no rule found SECRET data at an UNTRUSTED_EXTERNAL egress sink", not
/// that the underlying execution was safe.
pub fn analyze(proof: &Proof) -> Result<AnalysisReport, FlowError> {
    let labels = proof
        .nodes
        .iter()
        .map(classify_node)
        .collect::<Result<Vec<_>, _>>()?;

    let mut nodes: Vec<NodeAnalysis> = Vec::with_capacity(proof.nodes.len());
    for (index, node) in proof.nodes.iter().enumerate() {
        let label = &labels[index];
        let mut effective_taint = label.taint;
        // Proxy session records already carry the post-policy label. Re-joining
        // a SECRET ancestor would undo declassification and fingerprint-only
        // allows, so `qat-flow check` would disagree with the proxy.
        if !session_flow_recorded(node) {
            for &parent in &node.parents {
                effective_taint = effective_taint.join(nodes[parent].effective_taint);
            }
        }
        nodes.push(NodeAnalysis {
            record: node.record,
            sequence: node.sequence,
            id: node.id.clone(),
            kind: node.kind.clone(),
            label: node.label.clone(),
            evidence: node.evidence.clone(),
            parent_ids: node.parent_ids.clone(),
            own_taint: label.taint,
            effective_taint,
            egress_sink: label.egress_sink,
            own_taint_basis: label.basis.clone(),
        });
    }

    let mut children: Vec<Vec<usize>> = vec![Vec::new(); proof.nodes.len()];
    for (index, node) in proof.nodes.iter().enumerate() {
        for &parent in &node.parents {
            children[parent].push(index);
        }
    }

    let mut decisions = Vec::new();
    let mut blame = Vec::new();
    let mut violations = Vec::new();

    for (sink_index, node) in proof.nodes.iter().enumerate() {
        let analysis = &nodes[sink_index];
        if !analysis.egress_sink {
            continue;
        }
        let decision = TaintDecision::evaluate(
            &node.id,
            node.record,
            &node.label,
            analysis.effective_taint,
            true,
        );
        if decision.blocked {
            violations.push(Violation {
                sink_id: node.id.clone(),
                sink_record: node.record,
                sink_label: node.label.clone(),
                taint: analysis.effective_taint,
                rule: decision.rule.clone(),
            });
        }
        blame.push(blame_for_sink(
            sink_index,
            &proof.nodes,
            &nodes,
            &children,
            &decision,
        ));
        decisions.push(decision);
    }

    Ok(AnalysisReport {
        schema: REPORT_SCHEMA.to_string(),
        engine: ENGINE.to_string(),
        engine_version: env!("CARGO_PKG_VERSION").to_string(),
        structural_only: true,
        ok: violations.is_empty(),
        proof: ProofSummary {
            format: proof.format.clone(),
            records: proof.records,
            nodes: proof.nodes.len(),
            edges: proof.edge_records,
        },
        blame_method: BLAME_METHOD.to_string(),
        nodes,
        decisions,
        blame,
        violations,
    })
}

fn blame_for_sink(
    sink_index: usize,
    proof_nodes: &[crate::proof::Node],
    analyses: &[NodeAnalysis],
    children: &[Vec<usize>],
    decision: &TaintDecision,
) -> BlameReport {
    let count = proof_nodes.len();
    let zero = BigUint::zero();
    let mut paths: Vec<BigUint> = vec![zero.clone(); count];
    paths[sink_index] = BigUint::from(1u8);

    // Every edge goes from a lower index to a higher index. Walking backwards
    // from the sink therefore evaluates ways(v) = sum(ways(child)) exactly.
    for node in (0..sink_index).rev() {
        let mut total = zero.clone();
        for &child in &children[node] {
            if child <= sink_index {
                total += &paths[child];
            }
        }
        paths[node] = total;
    }

    let mut denominator = zero.clone();
    for value in paths.iter().take(sink_index) {
        denominator += value;
    }

    let mut upstream: Vec<usize> = (0..sink_index)
        .filter(|&node| !paths[node].is_zero())
        .collect();
    // Higher path count first; ties in record order for deterministic output.
    upstream.sort_by(|&left, &right| {
        paths[right]
            .cmp(&paths[left])
            .then_with(|| proof_nodes[left].record.cmp(&proof_nodes[right].record))
    });

    let entries = upstream
        .into_iter()
        .map(|node| {
            let analysis = &analyses[node];
            BlameEntry {
                record: analysis.record,
                sequence: analysis.sequence,
                node_id: analysis.id.clone(),
                label: analysis.label.clone(),
                path_count: paths[node].to_string(),
                score: ratio_f64(&paths[node], &denominator),
                own_taint: analysis.own_taint,
                effective_taint: analysis.effective_taint,
            }
        })
        .collect();

    BlameReport {
        sink_id: decision.sink_id.clone(),
        sink_record: decision.sink_record,
        sink_label: decision.sink_label.clone(),
        sink_taint: decision.taint,
        blocked: decision.blocked,
        total_path_incidences: denominator.to_string(),
        entries,
    }
}

/// True when the proxy already recorded a session-flow decision on this node.
fn session_flow_recorded(node: &crate::proof::Node) -> bool {
    node.attributes
        .get("taint_flow")
        .and_then(|value| value.get("schema"))
        .and_then(Value::as_str)
        == Some(crate::session::FLOW_SCHEMA)
}

/// Convert an exact integer ratio to `f64` without overflowing when both
/// integers have more than 1024 bits. The ratio is only for presentation.
fn ratio_f64(numerator: &BigUint, denominator: &BigUint) -> f64 {
    if denominator.is_zero() {
        return 0.0;
    }
    let widest_bits = numerator.bits().max(denominator.bits());
    let shift = widest_bits.saturating_sub(900) as usize;
    let numerator = (numerator >> shift).to_f64().unwrap_or(f64::INFINITY);
    let denominator = (denominator >> shift).to_f64().unwrap_or(f64::INFINITY);
    if denominator == 0.0 || !denominator.is_finite() {
        return 0.0;
    }
    (numerator / denominator).clamp(0.0, 1.0)
}
