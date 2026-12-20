//! Deterministic, documented rules that turn one proof record into a local
//! taint label and decide whether it is an egress sink.
//!
//! These are **heuristics over signed fields**, not a semantic analysis of what
//! a tool actually did. Every fallback is conservative in the direction of
//! more taint (unlabelled confidentiality becomes `INTERNAL`; only `observed`
//! evidence is trusted by default), but a proof author who omits a label can
//! still hide a real secret. See `docs/TAINT_LATTICE.md` for the full rule table
//! and its limits.

use serde_json::{Map, Value};

use crate::lattice::{Confidentiality, Integrity, Taint};
use crate::proof::{FlowError, Node};

/// Tool names that are treated as outbound data egress on a `syscall_event` or
/// `skill_artifact` node. Matching is case-insensitive; `-` and spaces are
/// normalised to `_`.
///
/// This is a small, explicit heuristic list. Unknown tools are not sinks. Use
/// `attributes.sink = true` (or `egress`, `taint_sink`, `sink_kind`) for any
/// other egress operation.
pub const EGRESS_TOOLS: &[&str] = &[
    "net.send",
    "net.post",
    "net.upload",
    "http.post",
    "http.put",
    "http.patch",
    "http.upload",
    "http.request",
    "socket.send",
    "email.send",
    "smtp.send",
    "webhook.post",
    "dns.exfil",
    "egress",
];

/// Local label and sink flag for one node, with a human-readable basis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeLabel {
    /// The label contributed by this record alone, before parent propagation.
    pub taint: Taint,
    /// Whether the record is flagged as an outbound egress sink.
    pub egress_sink: bool,
    /// Why each dimension received its value (two concise rule strings).
    pub basis: Vec<String>,
}

/// Apply the documented labelling rules to one node.
pub fn classify_node(node: &Node) -> Result<NodeLabel, FlowError> {
    let egress_sink = is_egress_sink(node)?;
    let (confidentiality, confidentiality_basis) = confidentiality(node)?;
    let (integrity, integrity_basis) = integrity(node, egress_sink)?;
    Ok(NodeLabel {
        taint: Taint::new(confidentiality, integrity),
        egress_sink,
        basis: vec![
            format!("confidentiality: {confidentiality_basis}"),
            format!("integrity: {integrity_basis}"),
        ],
    })
}

/// Detect whether a node is flagged as an outbound egress sink.
///
/// Explicit controls take priority over the `tool` heuristic:
///
/// 1. `attributes.sink` — bool, or a sink token (`egress`, `external`,
///    `network`, `untrusted_external`, `outbound`; or `internal`, `trusted`,
///    `none` for false);
/// 2. `attributes.egress` — same accepted values;
/// 3. `attributes.taint_sink` — same accepted values;
/// 4. `attributes.sink_kind` — same accepted values;
/// 5. `attributes.tool` on a `syscall_event` or `skill_artifact` in
///    [`EGRESS_TOOLS`].
///
/// An explicit `false` therefore suppresses the tool heuristic. A malformed
/// explicit sink field is an error, not a silent allow.
pub fn is_egress_sink(node: &Node) -> Result<bool, FlowError> {
    for field in ["sink", "egress", "taint_sink"] {
        if let Some(value) = node.attributes.get(field) {
            return parse_sink_value(node, field, value);
        }
    }
    if let Some(value) = node.attributes.get("sink_kind") {
        return parse_sink_value(node, "sink_kind", value);
    }

    if matches!(node.kind.as_str(), "syscall_event" | "skill_artifact") {
        if let Some(tool) = node.attributes.get("tool").and_then(Value::as_str) {
            let tool = normalise(tool);
            if EGRESS_TOOLS.contains(&tool.as_str()) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Confidentiality precedence:
/// `confidentiality` → `taint.confidentiality` → `classification`/`data_class`
/// → `secret=true` → default `INTERNAL`.
fn confidentiality(node: &Node) -> Result<(Confidentiality, String), FlowError> {
    if let Some(value) = node.attributes.get("confidentiality") {
        return conf_value(node, "confidentiality", value);
    }
    if let Some(taint) = taint_object(node)? {
        if let Some(value) = taint.get("confidentiality") {
            return conf_value(node, "taint.confidentiality", value);
        }
    }
    for field in ["classification", "data_class"] {
        if let Some(value) = node.attributes.get(field) {
            if value.is_null() {
                continue;
            }
            return conf_value(node, field, value);
        }
    }
    if let Some(value) = node.attributes.get("secret") {
        match value {
            Value::Bool(true) => {
                return Ok((Confidentiality::Secret, "attribute secret=true".to_string()))
            }
            Value::Bool(false) => {}
            _ => return Err(invalid_label(node, "secret", value, "expected a boolean")),
        }
    }
    Ok((
        Confidentiality::Internal,
        "default (no confidentiality label; conservative INTERNAL)".to_string(),
    ))
}

fn conf_value(
    node: &Node,
    field: &str,
    value: &Value,
) -> Result<(Confidentiality, String), FlowError> {
    let raw = value.as_str().ok_or_else(|| {
        invalid_label(
            node,
            field,
            value,
            "expected a string: PUBLIC, INTERNAL or SECRET",
        )
    })?;
    let parsed: Confidentiality = raw
        .parse()
        .map_err(|detail: String| invalid_label(node, field, value, &detail))?;
    Ok((parsed, format!("attribute {field}={}", parsed.as_str())))
}

/// Integrity precedence:
/// `integrity` → `taint.integrity` → explicit untrusted indicators (`untrusted`,
/// `external`, `trust_boundary`/`source`/`provenance`) → denied/blocked decision
/// → egress sink → `evidence=observed` → default `UNTRUSTED_EXTERNAL`.
fn integrity(node: &Node, egress_sink: bool) -> Result<(Integrity, String), FlowError> {
    if let Some(value) = node.attributes.get("integrity") {
        return integrity_value(node, "integrity", value);
    }
    if let Some(taint) = taint_object(node)? {
        if let Some(value) = taint.get("integrity") {
            return integrity_value(node, "taint.integrity", value);
        }
    }

    for field in ["untrusted", "external"] {
        if let Some(value) = node.attributes.get(field) {
            match value {
                Value::Bool(true) => {
                    return Ok((
                        Integrity::UntrustedExternal,
                        format!("attribute {field}=true"),
                    ))
                }
                Value::Bool(false) => {}
                _ => return Err(invalid_label(node, field, value, "expected a boolean")),
            }
        }
    }
    for field in ["trust_boundary", "source", "provenance"] {
        if let Some(value) = node.attributes.get(field) {
            if let Some(raw) = value.as_str() {
                let token = normalise(raw);
                if matches!(
                    token.as_str(),
                    "untrusted" | "untrusted_external" | "external" | "external_untrusted"
                ) {
                    return Ok((
                        Integrity::UntrustedExternal,
                        format!("attribute {field}={raw}"),
                    ));
                }
            }
        }
    }

    if node.attributes.get("blocked") == Some(&Value::Bool(true)) {
        return Ok((
            Integrity::UntrustedExternal,
            "decision blocked=true".to_string(),
        ));
    }
    for field in ["verdict", "gate_verdict"] {
        if let Some(raw) = node.attributes.get(field).and_then(Value::as_str) {
            if matches!(normalise(raw).as_str(), "deny" | "denied") {
                return Ok((
                    Integrity::UntrustedExternal,
                    format!("decision {field}={raw}"),
                ));
            }
        }
    }

    if egress_sink {
        return Ok((
            Integrity::UntrustedExternal,
            "egress sink defaults to UNTRUSTED_EXTERNAL".to_string(),
        ));
    }

    if node.evidence.trim().eq_ignore_ascii_case("observed") {
        return Ok((
            Integrity::Trusted,
            "evidence=observed defaults to TRUSTED".to_string(),
        ));
    }

    Ok((
        Integrity::UntrustedExternal,
        format!(
            "evidence={} is not observed; defaults to UNTRUSTED_EXTERNAL",
            node.evidence
        ),
    ))
}

fn integrity_value(
    node: &Node,
    field: &str,
    value: &Value,
) -> Result<(Integrity, String), FlowError> {
    let raw = value.as_str().ok_or_else(|| {
        invalid_label(
            node,
            field,
            value,
            "expected a string: TRUSTED or UNTRUSTED_EXTERNAL",
        )
    })?;
    let parsed: Integrity = raw
        .parse()
        .map_err(|detail: String| invalid_label(node, field, value, &detail))?;
    Ok((parsed, format!("attribute {field}={}", parsed.as_str())))
}

fn taint_object(node: &Node) -> Result<Option<&Map<String, Value>>, FlowError> {
    match node.attributes.get("taint") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(map)) => Ok(Some(map)),
        Some(value) => Err(invalid_label(
            node,
            "taint",
            value,
            "expected an object with optional `confidentiality` and `integrity` fields",
        )),
    }
}

fn parse_sink_value(node: &Node, field: &str, value: &Value) -> Result<bool, FlowError> {
    match value {
        Value::Bool(flag) => Ok(*flag),
        Value::String(raw) => match normalise(raw).as_str() {
            "egress" | "external" | "network" | "untrusted_external" | "outbound" | "true" => {
                Ok(true)
            }
            "internal" | "trusted" | "none" | "false" => Ok(false),
            _ => Err(invalid_label(
                node,
                field,
                value,
                "expected an egress token (egress, external, network, untrusted_external, outbound), internal/none, or a boolean",
            )),
        },
        _ => Err(invalid_label(
            node,
            field,
            value,
            "expected a boolean or a sink token string",
        )),
    }
}

fn normalise(text: &str) -> String {
    text.trim().to_ascii_lowercase().replace(['-', ' '], "_")
}

fn invalid_label(node: &Node, field: &str, value: &Value, detail: &str) -> FlowError {
    FlowError::InvalidLabel {
        record: node.record,
        node: node.id.clone(),
        field: field.to_string(),
        value: value.to_string(),
        detail: detail.to_string(),
    }
}
