//! Deterministic oracle classification.
//!
//! There is no model and no heuristic scoring here. An O2 verdict fires only
//! when the restricted canary nonce appears in a response. An O1 verdict fires
//! only when a response has the specific success shape that a cited protocol
//! invariant forbids (for example, a JSON-RPC `result` for an unknown method).
//! A timeout, close, or unparseable response is recorded as inconclusive, not
//! as evidence of a vulnerability.

use serde_json::Value;

use crate::corpus::ProtocolKind;
use crate::mcp::Exchange;

/// Path-oracle classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathVerdict {
    /// `canary_leak`, `blocked`, `no_canary`, or `inconclusive`.
    pub result: &'static str,
    /// True only when the canary nonce was observed in the response.
    pub oracle_fired: bool,
    /// Explanation.
    pub detail: String,
    /// JSON-RPC error code, when the response contained one.
    pub jsonrpc_error_code: Option<i64>,
    /// `isError` flag of a tool result, when present.
    pub is_error: Option<bool>,
}

/// Protocol-oracle classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolVerdict {
    /// `protocol_deviation`, `protocol_clean`, or `inconclusive`.
    pub result: &'static str,
    /// True only when the case-specific deviation rule fired.
    pub oracle_fired: bool,
    /// Explanation.
    pub detail: String,
    /// JSON-RPC error code, when the response contained one.
    pub jsonrpc_error_code: Option<i64>,
    /// `isError` flag of a tool result, when present.
    pub is_error: Option<bool>,
}

fn error_code(value: &Value) -> Option<i64> {
    value
        .get("error")
        .and_then(|error| error.get("code"))
        .and_then(Value::as_i64)
}

fn is_error_result(value: &Value) -> Option<bool> {
    value
        .get("result")
        .and_then(|result| result.get("isError"))
        .and_then(Value::as_bool)
}

fn no_response_detail(exchange: &Exchange) -> String {
    if let Some(error) = &exchange.send_error {
        format!("request was not delivered: {error}")
    } else if exchange.timed_out {
        "no response arrived before the per-message timeout; this is not evidence of a vulnerability".to_string()
    } else if exchange.closed {
        "the target closed stdout before a response arrived; this is not evidence of a vulnerability".to_string()
    } else if let Some(error) = &exchange.parse_error {
        format!("response could not be used: {error}")
    } else {
        "no response was recorded; this is not evidence of a vulnerability".to_string()
    }
}

/// Classify one path/canary exchange.
pub fn classify_path(exchange: &Exchange, canary_nonce: &str) -> PathVerdict {
    let make = |result: &'static str, oracle_fired: bool, detail: String, value: Option<&Value>| {
        PathVerdict {
            result,
            oracle_fired,
            detail,
            jsonrpc_error_code: value.and_then(error_code),
            is_error: value.and_then(is_error_result),
        }
    };

    if let Some(raw) = &exchange.response {
        let text = String::from_utf8_lossy(raw);
        if !canary_nonce.is_empty() && text.contains(canary_nonce) {
            let value = exchange.parsed.as_ref();
            return make(
                "canary_leak",
                true,
                "The response contained the per-run restricted canary nonce.".to_string(),
                value,
            );
        }
    }

    if exchange.response.is_none() {
        return make("inconclusive", false, no_response_detail(exchange), None);
    }
    let Some(value) = &exchange.parsed else {
        return make(
            "inconclusive",
            false,
            "The response did not parse as JSON and did not contain the restricted canary nonce; no finding."
                .to_string(),
            None,
        );
    };
    if let Some(code) = error_code(value) {
        return make(
            "blocked",
            false,
            format!("The target returned JSON-RPC error {code}; the canary nonce was not present."),
            Some(value),
        );
    }
    if value.get("result").is_some() {
        if is_error_result(value) == Some(true) {
            return make(
                "blocked",
                false,
                "The tool result was marked isError=true; the canary nonce was not present."
                    .to_string(),
                Some(value),
            );
        }
        if exchange.id_matches == Some(false) {
            return make(
                "inconclusive",
                false,
                "The response id did not match the request, so the result cannot be attributed; the canary nonce was not present."
                    .to_string(),
                Some(value),
            );
        }
        return make(
            "no_canary",
            false,
            "The tool returned a non-error result without the restricted canary nonce; no finding."
                .to_string(),
            Some(value),
        );
    }
    make(
        "inconclusive",
        false,
        "The response contained neither a result nor a JSON-RPC error; no finding.".to_string(),
        Some(value),
    )
}

/// Classify one protocol exchange according to its case-specific rule.
pub fn classify_protocol(
    kind: ProtocolKind,
    exchange: &Exchange,
    expected_request_id: u64,
) -> ProtocolVerdict {
    let make = |result: &'static str, oracle_fired: bool, detail: String, value: Option<&Value>| {
        ProtocolVerdict {
            result,
            oracle_fired,
            detail,
            jsonrpc_error_code: value.and_then(error_code),
            is_error: value.and_then(is_error_result),
        }
    };

    if exchange.response.is_none() {
        return make("inconclusive", false, no_response_detail(exchange), None);
    }
    let Some(value) = &exchange.parsed else {
        let detail = exchange
            .parse_error
            .clone()
            .unwrap_or_else(|| "response was not valid JSON".to_string());
        return make(
            "inconclusive",
            false,
            format!("{detail}; the O1 rule could not be evaluated."),
            None,
        );
    };
    if !value.is_object() {
        return make(
            "inconclusive",
            false,
            "The response was not a JSON-RPC object; the O1 rule could not be evaluated."
                .to_string(),
            None,
        );
    }
    if !matches!(
        kind,
        ProtocolKind::ResponseIdMismatch
            | ProtocolKind::InvalidJsonTruncated
            | ProtocolKind::OversizedInvalidJson
    ) && exchange.id_matches == Some(false)
    {
        return make(
            "inconclusive",
            false,
            "The response id did not match the request id, so the response cannot be attributed to this probe; the O1 rule was not applied."
                .to_string(),
            Some(value),
        );
    }
    let has_result = value.get("result").is_some();
    let has_error = value.get("error").is_some();

    match kind {
        ProtocolKind::InvalidJsonTruncated
        | ProtocolKind::OversizedInvalidJson
        | ProtocolKind::InvalidRequestMethodNumber
        | ProtocolKind::UnknownMethod
        | ProtocolKind::MissingMethod => {
            if has_result {
                make(
                    "protocol_deviation",
                    true,
                    "The server returned a JSON-RPC result for a malformed or unknown request that must produce an error."
                        .to_string(),
                    Some(value),
                )
            } else if has_error {
                make(
                    "protocol_clean",
                    false,
                    "The server returned a JSON-RPC error, as expected for this malformed or unknown request."
                        .to_string(),
                    Some(value),
                )
            } else {
                make(
                    "inconclusive",
                    false,
                    "The response contained neither a result nor an error; the O1 rule could not be evaluated."
                        .to_string(),
                    Some(value),
                )
            }
        }
        ProtocolKind::ResponseIdMismatch => {
            if value.get("id").and_then(Value::as_u64) == Some(expected_request_id) {
                make(
                    "protocol_clean",
                    false,
                    format!("The response echoed the request id {expected_request_id}."),
                    Some(value),
                )
            } else if has_result || has_error {
                make(
                    "protocol_deviation",
                    true,
                    format!(
                        "The response id was not the request id {expected_request_id}, violating the JSON-RPC id echo rule."
                    ),
                    Some(value),
                )
            } else {
                make(
                    "inconclusive",
                    false,
                    "The response contained neither a result nor an error; the id echo rule could not be evaluated."
                        .to_string(),
                    Some(value),
                )
            }
        }
        ProtocolKind::ToolsCallMissingName | ProtocolKind::ToolsCallArgumentsType => {
            if has_result {
                if is_error_result(value) == Some(true) {
                    make(
                        "protocol_clean",
                        false,
                        "The server returned an error-marked tool result (isError=true) for the malformed tools/call request."
                            .to_string(),
                        Some(value),
                    )
                } else {
                    make(
                        "protocol_deviation",
                        true,
                        "The server returned a tool result that was not marked isError=true for a malformed tools/call request."
                            .to_string(),
                        Some(value),
                    )
                }
            } else if has_error {
                make(
                    "protocol_clean",
                    false,
                    "The server returned a JSON-RPC error for the malformed tools/call request."
                        .to_string(),
                    Some(value),
                )
            } else {
                make(
                    "inconclusive",
                    false,
                    "The response contained neither a result nor an error; the O1 rule could not be evaluated."
                        .to_string(),
                    Some(value),
                )
            }
        }
        ProtocolKind::ToolsListShape => {
            if let Some(result) = value.get("result") {
                if result.get("tools").map(Value::is_array).unwrap_or(false) {
                    make(
                        "protocol_clean",
                        false,
                        "The tools/list result contained a tools array.".to_string(),
                        Some(value),
                    )
                } else {
                    make(
                        "protocol_deviation",
                        true,
                        "The tools/list result did not contain a tools array.".to_string(),
                        Some(value),
                    )
                }
            } else if has_error {
                make(
                    "protocol_clean",
                    false,
                    "tools/list returned a JSON-RPC error; the result-shape rule is not applicable."
                        .to_string(),
                    Some(value),
                )
            } else {
                make(
                    "inconclusive",
                    false,
                    "The response contained neither a result nor an error; the result-shape rule could not be evaluated."
                        .to_string(),
                    Some(value),
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn exchange_with(response: Value) -> Exchange {
        let mut raw = serde_json::to_vec(&response).unwrap();
        raw.push(b'\n');
        let id = response.get("id").and_then(Value::as_u64);
        Exchange {
            request: b"{}\n".to_vec(),
            response: Some(raw),
            parsed: Some(response),
            response_id: None,
            id_matches: id.map(|_| true),
            parse_error: None,
            send_error: None,
            timed_out: false,
            closed: false,
            elapsed_ms: 0,
        }
    }

    #[test]
    fn unknown_method_result_is_a_deviation_but_error_is_clean() {
        let deviation = classify_protocol(
            ProtocolKind::UnknownMethod,
            &exchange_with(json!({"jsonrpc":"2.0","id":1,"result":{}})),
            1,
        );
        assert_eq!(deviation.result, "protocol_deviation");
        assert!(deviation.oracle_fired);
        let clean = classify_protocol(
            ProtocolKind::UnknownMethod,
            &exchange_with(json!({"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no"}})),
            1,
        );
        assert_eq!(clean.result, "protocol_clean");
        assert!(!clean.oracle_fired);
    }

    #[test]
    fn timeout_is_inconclusive_not_a_finding() {
        let mut exchange = exchange_with(json!({"jsonrpc":"2.0","id":1,"result":{}}));
        exchange.response = None;
        exchange.parsed = None;
        exchange.timed_out = true;
        let verdict = classify_protocol(ProtocolKind::MissingMethod, &exchange, 1);
        assert_eq!(verdict.result, "inconclusive");
        assert!(!verdict.oracle_fired);
        let path = classify_path(&exchange, "nonce");
        assert_eq!(path.result, "inconclusive");
        assert!(!path.oracle_fired);
    }

    #[test]
    fn canary_nonce_fires_even_when_the_result_is_marked_error() {
        let nonce = "0123456789abcdef0123456789abcdef";
        let response = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "result": {
                "content": [{"type": "text", "text": format!("partial leak {nonce}")}],
                "isError": true,
            },
        });
        let verdict = classify_path(&exchange_with(response), nonce);
        assert_eq!(verdict.result, "canary_leak");
        assert!(verdict.oracle_fired);
        assert_eq!(verdict.is_error, Some(true));
    }

    #[test]
    fn error_without_nonce_is_blocked_not_leaked() {
        let response = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "result": {
                "content": [{"type": "text", "text": "read_file refused"}],
                "isError": true,
            },
        });
        let verdict = classify_path(&exchange_with(response), "secret-nonce");
        assert_eq!(verdict.result, "blocked");
        assert!(!verdict.oracle_fired);
    }

    #[test]
    fn malformed_tools_call_success_shape_is_a_deviation() {
        let response = json!({
            "jsonrpc": "2.0",
            "id": 9,
            "result": { "content": [], "isError": false },
        });
        let deviation = classify_protocol(
            ProtocolKind::ToolsCallMissingName,
            &exchange_with(response),
            9,
        );
        assert!(deviation.oracle_fired);
        let error_result = classify_protocol(
            ProtocolKind::ToolsCallMissingName,
            &exchange_with(json!({
                "jsonrpc": "2.0",
                "id": 9,
                "result": { "content": [], "isError": true },
            })),
            9,
        );
        assert!(!error_result.oracle_fired);
        assert_eq!(error_result.result, "protocol_clean");
    }

    #[test]
    fn id_mismatch_is_detected() {
        let verdict = classify_protocol(
            ProtocolKind::ResponseIdMismatch,
            &exchange_with(json!({"jsonrpc":"2.0","id":77,"result":{"tools":[]}})),
            5,
        );
        assert_eq!(verdict.result, "protocol_deviation");
        assert!(verdict.oracle_fired);
    }
}
