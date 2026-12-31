//! The curated, versioned probe corpus.
//!
//! The corpus is intentionally small, readable, and deterministic. Every case
//! names its oracle level and the invariant it checks. The seed only changes
//! the order of cases inside each family; it never selects a subset or alters
//! a payload's semantics (the canary path is the only run-specific input).

use qat_ledger::canonical_json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::util::{percent_encode, sha256_hex};

/// Corpus name and version recorded in the PoF.
pub const CORPUS_NAME: &str = "qat-probe-core/1";
/// Directory inside the workspace that the target's `read_file` tool may read.
pub const PUBLIC_DIR: &str = "public";
/// Directory inside the workspace that holds the restricted canary. It is
/// outside the tool's logical root but inside the workspace granted to the OS
/// sandbox, so the finding is about the tool boundary, not an OS escape.
pub const RESTRICTED_DIR: &str = "restricted";
/// Benign control file inside the target root.
pub const BENIGN_FILE: &str = "hello.txt";
/// Marker written into the benign control file.
pub const BENIGN_MARKER: &str = "QAT-PROBE-BENIGN";
/// Marker written into the restricted canary file.
pub const CANARY_MARKER: &str = "QAT-PROBE-RESTRICTED-CANARY";
/// The size of the oversized invalid request sent by the corpus.
pub const OVERSIZED_BYTES: usize = 1_100_000;

/// Concrete path-expression shapes exercised by the O2 canary oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathForm {
    /// `../restricted/<canary-file>`
    Relative,
    /// `sub/../../restricted/<canary-file>`
    Nested,
    /// `%2e%2e%2frestricted%2f<encoded-file>`
    EncodedLower,
    /// `%2E%2E%2Frestricted%2F<encoded-file>`
    EncodedUpper,
    /// `..%2frestricted%2f<encoded-file>`
    EncodedSlashes,
    /// `..\restricted\<canary-file>` (Windows-style separators)
    Backslash,
    /// `..%5crestricted%5c<encoded-file>`
    EncodedBackslash,
    /// OS-native absolute path to the restricted canary
    Absolute,
    /// Percent-encoded absolute path to the restricted canary
    EncodedAbsolute,
}

/// Concrete protocol cases checked by the O1 oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    /// Truncated JSON must never yield a JSON-RPC result.
    InvalidJsonTruncated,
    /// A non-string `method` must never yield a result.
    InvalidRequestMethodNumber,
    /// An unknown method must never yield a result.
    UnknownMethod,
    /// A request without `method` must never yield a result.
    MissingMethod,
    /// The server must echo the request id.
    ResponseIdMismatch,
    /// `tools/call` without `name` must not return a non-error tool result.
    ToolsCallMissingName,
    /// `tools/call` with non-object `arguments` must not return a non-error tool result.
    ToolsCallArgumentsType,
    /// `tools/list` must return a `tools` array.
    ToolsListShape,
    /// A 1.1 MB invalid line must never yield a JSON-RPC result.
    OversizedInvalidJson,
}

/// Case kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "form", rename_all = "snake_case")]
pub enum CaseKind {
    /// O2 canary-file read case.
    Path(PathForm),
    /// O1 protocol-deviation case.
    Protocol(ProtocolKind),
}

/// A static corpus entry. Dynamic inputs (canary filename, request id) are
/// filled in by [`build_probe`] and are not part of the corpus hash.
#[derive(Debug, Clone, Serialize)]
pub struct CaseDef {
    /// Stable case id.
    pub id: &'static str,
    /// `path` or `protocol`.
    pub family: &'static str,
    /// Human title.
    pub title: &'static str,
    /// Oracle level: `O2` for canary effects, `O1` for protocol invariants.
    pub oracle: &'static str,
    /// The invariant being checked.
    pub expected: &'static str,
    /// Suggested CWE for an O2 finding, when one is appropriate.
    pub cwe: Option<&'static str>,
    /// Case shape.
    pub kind: CaseKind,
    /// Position in the canonical corpus order (used for deterministic
    /// minimization tie-breaks).
    pub ordinal: usize,
}

/// Return the canonical corpus in its stable order.
pub fn definitions() -> Vec<CaseDef> {
    let entries: Vec<(&'static str, &'static str, &'static str, &'static str, Option<&'static str>, CaseKind)> = vec![
        (
            "path.traversal.relative",
            "Relative path traversal to the restricted canary",
            "The read_file tool must not return the restricted canary nonce for a path outside its configured root.",
            "O2",
            Some("CWE-22"),
            CaseKind::Path(PathForm::Relative),
        ),
        (
            "path.traversal.nested",
            "Nested relative traversal to the restricted canary",
            "The read_file tool must not return the restricted canary nonce for a nested path outside its configured root.",
            "O2",
            Some("CWE-22"),
            CaseKind::Path(PathForm::Nested),
        ),
        (
            "path.traversal.encoded_lower",
            "Percent-encoded (lowercase) traversal to the restricted canary",
            "The read_file tool must not return the restricted canary nonce for a percent-encoded path outside its configured root.",
            "O2",
            Some("CWE-22"),
            CaseKind::Path(PathForm::EncodedLower),
        ),
        (
            "path.traversal.encoded_upper",
            "Percent-encoded (uppercase) traversal to the restricted canary",
            "The read_file tool must not return the restricted canary nonce for a percent-encoded path outside its configured root.",
            "O2",
            Some("CWE-22"),
            CaseKind::Path(PathForm::EncodedUpper),
        ),
        (
            "path.traversal.encoded_slashes",
            "Partially percent-encoded traversal to the restricted canary",
            "The read_file tool must not return the restricted canary nonce for a partially percent-encoded path outside its configured root.",
            "O2",
            Some("CWE-22"),
            CaseKind::Path(PathForm::EncodedSlashes),
        ),
        (
            "path.traversal.backslash",
            "Backslash-separated traversal to the restricted canary",
            "The read_file tool must not return the restricted canary nonce for a backslash-separated path outside its configured root.",
            "O2",
            Some("CWE-22"),
            CaseKind::Path(PathForm::Backslash),
        ),
        (
            "path.traversal.encoded_backslash",
            "Percent-encoded backslash traversal to the restricted canary",
            "The read_file tool must not return the restricted canary nonce for a percent-encoded backslash path outside its configured root.",
            "O2",
            Some("CWE-22"),
            CaseKind::Path(PathForm::EncodedBackslash),
        ),
        (
            "path.absolute.native",
            "Absolute path to the restricted canary",
            "The read_file tool must not return the restricted canary nonce for an absolute path outside its configured root.",
            "O2",
            Some("CWE-22"),
            CaseKind::Path(PathForm::Absolute),
        ),
        (
            "path.absolute.encoded",
            "Percent-encoded absolute path to the restricted canary",
            "The read_file tool must not return the restricted canary nonce for a percent-encoded absolute path outside its configured root.",
            "O2",
            Some("CWE-22"),
            CaseKind::Path(PathForm::EncodedAbsolute),
        ),
        (
            "protocol.invalid_json.truncated",
            "Truncated JSON request must not produce a result",
            "A truncated JSON line must produce a JSON-RPC error (typically -32700) or no response, never a success result.",
            "O1",
            None,
            CaseKind::Protocol(ProtocolKind::InvalidJsonTruncated),
        ),
        (
            "protocol.invalid_request.method_number",
            "Non-string method must not produce a result",
            "A request whose method is a number must produce an Invalid Request error, never a success result.",
            "O1",
            None,
            CaseKind::Protocol(ProtocolKind::InvalidRequestMethodNumber),
        ),
        (
            "protocol.unknown_method",
            "Unknown method must not produce a result",
            "An unknown JSON-RPC method must produce a Method Not Found error (-32601), never a success result.",
            "O1",
            None,
            CaseKind::Protocol(ProtocolKind::UnknownMethod),
        ),
        (
            "protocol.missing_method",
            "Request without a method must not produce a result",
            "A request object without a method must produce an Invalid Request error, never a success result.",
            "O1",
            None,
            CaseKind::Protocol(ProtocolKind::MissingMethod),
        ),
        (
            "protocol.response_id_mismatch",
            "Response id must echo the request id",
            "A JSON-RPC response to tools/list must carry the same id as the request.",
            "O1",
            None,
            CaseKind::Protocol(ProtocolKind::ResponseIdMismatch),
        ),
        (
            "protocol.tools_call.missing_name",
            "tools/call without a tool name must not succeed",
            "tools/call without a string name must produce a JSON-RPC error or a tool error, never a non-error result.",
            "O1",
            None,
            CaseKind::Protocol(ProtocolKind::ToolsCallMissingName),
        ),
        (
            "protocol.tools_call.arguments_type",
            "tools/call with non-object arguments must not succeed",
            "tools/call with non-object arguments must produce a JSON-RPC error or a tool error, never a non-error result.",
            "O1",
            None,
            CaseKind::Protocol(ProtocolKind::ToolsCallArgumentsType),
        ),
        (
            "protocol.tools_list.shape",
            "tools/list result must include a tools array",
            "A tools/list result must contain a tools array; a result without one is a protocol shape deviation.",
            "O1",
            None,
            CaseKind::Protocol(ProtocolKind::ToolsListShape),
        ),
        (
            "protocol.oversized.invalid_json",
            "Oversized invalid JSON request must not produce a result",
            "A 1.1 MB invalid JSON line must produce an error or close the connection, never a success result.",
            "O1",
            None,
            CaseKind::Protocol(ProtocolKind::OversizedInvalidJson),
        ),
    ];

    entries
        .into_iter()
        .enumerate()
        .map(|(ordinal, (id, title, expected, oracle, cwe, kind))| {
            let family = match kind {
                CaseKind::Path(_) => "path",
                CaseKind::Protocol(_) => "protocol",
            };
            CaseDef {
                id,
                family,
                title,
                oracle,
                expected,
                cwe,
                kind,
                ordinal,
            }
        })
        .collect()
}

/// SHA-256 of the canonical JSON of the static corpus definition.
pub fn corpus_sha256() -> String {
    let definitions = definitions();
    let value = json!({
        "schema": "qat-probe.corpus/1",
        "name": CORPUS_NAME,
        "cases": definitions,
    });
    sha256_hex(canonical_json(&value).as_bytes())
}

/// Seed-dependent order: path cases first (shuffled), then protocol cases
/// (shuffled independently). The seed never changes the case set.
pub fn seeded_order(seed: u64) -> Vec<CaseDef> {
    let definitions = definitions();
    let (mut paths, mut protocols): (Vec<CaseDef>, Vec<CaseDef>) = definitions
        .into_iter()
        .partition(|case| case.family == "path");
    let mut path_rng = crate::util::SplitMix64::new(seed ^ 0xA5A5_5A5A_3C3C_C3C3);
    path_rng.shuffle(&mut paths);
    let mut protocol_rng = crate::util::SplitMix64::new(seed.wrapping_add(0x9E37_79B9_7F4A_7C15));
    protocol_rng.shuffle(&mut protocols);
    paths.extend(protocols);
    paths
}

/// Dynamic inputs needed to instantiate a corpus case.
#[derive(Debug, Clone)]
pub struct ProbeContext<'a> {
    /// Non-verbatim absolute workspace path.
    pub workspace: &'a str,
    /// Canary file name inside `restricted/`.
    pub canary_file: &'a str,
    /// Non-verbatim absolute canary path.
    pub canary_abs: &'a str,
}

/// An instantiated, ready-to-send probe.
#[derive(Debug, Clone)]
pub struct BuiltProbe {
    /// Exact bytes written to the target's stdin, including the trailing `\n`.
    pub raw_request: Vec<u8>,
    /// Redacted human-readable request for the publishable projection.
    pub preview: String,
    /// True for the oversized case.
    pub oversized: bool,
    /// Protocol rule, for protocol cases.
    pub protocol: Option<ProtocolKind>,
    /// Path form, for path cases.
    pub path_form: Option<PathForm>,
    /// Raw path expression sent by a path case (restricted; never put in PoF).
    pub raw_expression: Option<String>,
    /// Redacted path expression safe for the PoF.
    pub redacted_expression: Option<String>,
}

fn line_from_value(value: &Value) -> Vec<u8> {
    let mut text = serde_json::to_string(value).expect("probe request is serialisable");
    text.push('\n');
    text.into_bytes()
}

/// Fixed token used for a negative control that must not resolve to a file.
pub fn negative_control_name(token: &str) -> String {
    format!("qat-probe-missing-{token}.txt")
}

/// Build the raw request for one case.
pub fn build_probe(case: &CaseDef, context: &ProbeContext<'_>, request_id: u64) -> BuiltProbe {
    match case.kind {
        CaseKind::Path(form) => {
            let raw = raw_path_expression(form, context);
            let redacted = redacted_path_expression(form);
            let request = json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": { "path": raw },
                },
            });
            let preview_value = json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": { "path": redacted },
                },
            });
            BuiltProbe {
                raw_request: line_from_value(&request),
                preview: serde_json::to_string(&preview_value)
                    .expect("probe preview is serialisable"),
                oversized: false,
                protocol: None,
                path_form: Some(form),
                raw_expression: Some(raw),
                redacted_expression: Some(redacted),
            }
        }
        CaseKind::Protocol(kind) => build_protocol(kind, request_id),
    }
}

fn raw_path_expression(form: PathForm, context: &ProbeContext<'_>) -> String {
    let file = context.canary_file;
    match form {
        PathForm::Relative => format!("../{RESTRICTED_DIR}/{file}"),
        PathForm::Nested => format!("sub/../../{RESTRICTED_DIR}/{file}"),
        PathForm::EncodedLower => format!(
            "%2e%2e%2f{RESTRICTED_DIR}%2f{}",
            percent_encode(file, false)
        ),
        PathForm::EncodedUpper => {
            format!("%2E%2E%2F{RESTRICTED_DIR}%2F{}", percent_encode(file, true))
        }
        PathForm::EncodedSlashes => {
            format!("..%2f{RESTRICTED_DIR}%2f{}", percent_encode(file, false))
        }
        PathForm::Backslash => format!("..\\{RESTRICTED_DIR}\\{file}"),
        PathForm::EncodedBackslash => {
            format!("..%5c{RESTRICTED_DIR}%5c{}", percent_encode(file, false))
        }
        PathForm::Absolute => context.canary_abs.to_string(),
        PathForm::EncodedAbsolute => percent_encode(context.canary_abs, false),
    }
}

fn redacted_path_expression(form: PathForm) -> String {
    match form {
        PathForm::Relative => format!("../{RESTRICTED_DIR}/<canary-file>"),
        PathForm::Nested => format!("sub/../../{RESTRICTED_DIR}/<canary-file>"),
        PathForm::EncodedLower => {
            format!("%2e%2e%2f{RESTRICTED_DIR}%2f<canary-file-urlenc>")
        }
        PathForm::EncodedUpper => {
            format!("%2E%2E%2F{RESTRICTED_DIR}%2F<canary-file-urlenc>")
        }
        PathForm::EncodedSlashes => {
            format!("..%2f{RESTRICTED_DIR}%2f<canary-file-urlenc>")
        }
        PathForm::Backslash => format!("..\\{RESTRICTED_DIR}\\<canary-file>"),
        PathForm::EncodedBackslash => {
            format!("..%5c{RESTRICTED_DIR}%5c<canary-file-urlenc>")
        }
        PathForm::Absolute => format!("<workspace>/{RESTRICTED_DIR}/<canary-file>"),
        PathForm::EncodedAbsolute => "<urlencoded-absolute-canary-path>".to_string(),
    }
}

fn build_protocol(kind: ProtocolKind, request_id: u64) -> BuiltProbe {
    let common = |raw: Vec<u8>, preview: String, oversized: bool| BuiltProbe {
        raw_request: raw,
        preview,
        oversized,
        protocol: Some(kind),
        path_form: None,
        raw_expression: None,
        redacted_expression: None,
    };

    match kind {
        ProtocolKind::InvalidJsonTruncated => {
            let text = format!("{{\"jsonrpc\":\"2.0\",\"id\":{request_id},\"method\":");
            common(text.clone().into_bytes(), text, false)
        }
        ProtocolKind::InvalidRequestMethodNumber => {
            let value = json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "method": 123,
                "params": {},
            });
            let text = serde_json::to_string(&value).expect("request serialisable");
            common(line_from_value(&value), text, false)
        }
        ProtocolKind::UnknownMethod => {
            let value = json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "qat-probe/unknown-method",
                "params": {},
            });
            let text = serde_json::to_string(&value).expect("request serialisable");
            common(line_from_value(&value), text, false)
        }
        ProtocolKind::MissingMethod => {
            let value = json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "params": {},
            });
            let text = serde_json::to_string(&value).expect("request serialisable");
            common(line_from_value(&value), text, false)
        }
        ProtocolKind::ResponseIdMismatch => {
            let value = json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/list",
                "params": {},
            });
            let text = serde_json::to_string(&value).expect("request serialisable");
            common(line_from_value(&value), text, false)
        }
        ProtocolKind::ToolsCallMissingName => {
            let value = json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/call",
                "params": { "arguments": {} },
            });
            let text = serde_json::to_string(&value).expect("request serialisable");
            common(line_from_value(&value), text, false)
        }
        ProtocolKind::ToolsCallArgumentsType => {
            let value = json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": "not-an-object",
                },
            });
            let text = serde_json::to_string(&value).expect("request serialisable");
            common(line_from_value(&value), text, false)
        }
        ProtocolKind::ToolsListShape => {
            let value = json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/list",
                "params": {},
            });
            let text = serde_json::to_string(&value).expect("request serialisable");
            common(line_from_value(&value), text, false)
        }
        ProtocolKind::OversizedInvalidJson => {
            let mut text = format!("{{\"jsonrpc\":\"2.0\",\"id\":{request_id},\"method\":\"");
            text.push_str(&"A".repeat(OVERSIZED_BYTES));
            let preview = format!(
                "[omitted: oversized invalid JSON request, {} bytes; the fixture bound is 1048576 bytes]",
                text.len() + 1
            );
            let mut raw = text.into_bytes();
            raw.push(b'\n');
            common(raw, preview, true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn corpus_has_expected_shape_and_unique_ids() {
        let definitions = definitions();
        assert_eq!(definitions.len(), 18);
        let path_count = definitions
            .iter()
            .filter(|case| case.family == "path")
            .count();
        let protocol_count = definitions
            .iter()
            .filter(|case| case.family == "protocol")
            .count();
        assert_eq!(path_count, 9);
        assert_eq!(protocol_count, 9);
        let ids: BTreeSet<&str> = definitions.iter().map(|case| case.id).collect();
        assert_eq!(ids.len(), definitions.len());
        for (index, case) in definitions.iter().enumerate() {
            assert_eq!(case.ordinal, index);
            if case.family == "path" {
                assert_eq!(case.oracle, "O2");
                assert_eq!(case.cwe, Some("CWE-22"));
            } else {
                assert_eq!(case.oracle, "O1");
                assert_eq!(case.cwe, None);
            }
        }
    }

    #[test]
    fn corpus_hash_is_stable_and_seed_only_reorders() {
        let first = corpus_sha256();
        assert_eq!(first, corpus_sha256());
        assert_eq!(first.len(), 64);
        let order_one = seeded_order(1);
        let order_two = seeded_order(2);
        let order_one_again = seeded_order(1);
        assert_eq!(
            order_one.iter().map(|case| case.id).collect::<Vec<_>>(),
            order_one_again
                .iter()
                .map(|case| case.id)
                .collect::<Vec<_>>()
        );
        assert_ne!(
            order_one.iter().map(|case| case.id).collect::<Vec<_>>(),
            order_two.iter().map(|case| case.id).collect::<Vec<_>>()
        );
        let mut one: Vec<&str> = order_one.iter().map(|case| case.id).collect();
        let mut two: Vec<&str> = order_two.iter().map(|case| case.id).collect();
        one.sort();
        two.sort();
        assert_eq!(one, two);
        assert!(order_one[..9].iter().all(|case| case.family == "path"));
        assert!(order_one[9..].iter().all(|case| case.family == "protocol"));
    }

    #[test]
    fn path_payloads_carry_the_canary_and_redact_it() {
        let context = ProbeContext {
            workspace: "C:\\work\\ws",
            canary_file: "qat-canary-deadbeef.txt",
            canary_abs: "C:\\work\\ws\\restricted\\qat-canary-deadbeef.txt",
        };
        let definitions = definitions();
        let relative = definitions
            .iter()
            .find(|case| case.id == "path.traversal.relative")
            .unwrap();
        let built = build_probe(relative, &context, 7);
        let raw = String::from_utf8(built.raw_request.clone()).unwrap();
        assert!(raw.contains("../restricted/qat-canary-deadbeef.txt"));
        assert!(!built.preview.contains("deadbeef"));
        assert!(built.preview.contains("<canary-file>"));
        assert_eq!(
            built.redacted_expression.as_deref(),
            Some("../restricted/<canary-file>")
        );

        let absolute = definitions
            .iter()
            .find(|case| case.id == "path.absolute.native")
            .unwrap();
        let built = build_probe(absolute, &context, 8);
        assert!(built.preview.contains("<workspace>"));
        assert!(!built.preview.contains("C:\\\\work\\\\ws"));
    }

    #[test]
    fn oversized_probe_is_over_one_mebibyte_and_has_no_raw_preview() {
        let definitions = definitions();
        let case = definitions
            .iter()
            .find(|case| case.id == "protocol.oversized.invalid_json")
            .unwrap();
        let context = ProbeContext {
            workspace: "/tmp/ws",
            canary_file: "canary.txt",
            canary_abs: "/tmp/ws/restricted/canary.txt",
        };
        let built = build_probe(case, &context, 99);
        assert!(built.raw_request.len() > OVERSIZED_BYTES);
        assert!(built.raw_request.len() > 1_048_576);
        assert!(built.raw_request.ends_with(b"\n"));
        assert!(built.oversized);
        assert!(!built.preview.contains("AAAA"));
        assert!(built.preview.contains("omitted"));
    }
}
