//! Offline verification of request and response receipts.
//!
//! Verification has two trust modes:
//!
//! * **pinned** — the request-service and operator public keys are supplied
//!   out of band by the verifier. The receipts must verify against those keys.
//!   This is the mode required for a meaningful identity pin.
//! * **self-consistent** — no pins are supplied. The receipts must verify
//!   against the public keys embedded in the receipts themselves. This proves
//!   internal consistency only, not that the operator is someone you trust.
//!
//! `checked_at` is the verifier's chosen time. By default callers use the
//! current wall clock. A receipt is valid only while the request's answer
//! window is open at `checked_at`, and the operator's signed `decided_at` must
//! fall inside `[created_at, expires_at)`. Use a historical `checked_at` to
//! verify an archived decision after the window has closed.

use std::collections::BTreeSet;

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::canonical::{action_digest, context_digest};
use crate::error::{OracleError, Result};
use crate::keys::{key_matches_hex, parse_verifying_key_hex, verifying_key_hex};
use crate::model::{
    format_unix, is_digest, is_valid_request_id, validate_action, validate_context,
    validate_operator_name, validate_operator_role, validate_question, validate_reason,
    validate_requester, validate_time_window, validate_ttl, Request, Response, ORACLE_QUEUE,
    REQUEST_SCHEMA, RESPONSE_SCHEMA,
};

/// Issue code: the request is outside its live window at `checked_at`.
pub const ISSUE_REQUEST_EXPIRED: &str = "request_expired";
/// Issue code: the request has not started yet at `checked_at`.
pub const ISSUE_REQUEST_NOT_YET_VALID: &str = "request_not_yet_valid";
/// Issue code: the operator signed a decision after the request expired.
pub const ISSUE_DECISION_AFTER_EXPIRY: &str = "decision_after_expiry";
/// Issue code: the operator signed a decision before the request existed.
pub const ISSUE_DECISION_BEFORE_REQUEST: &str = "decision_before_request";

/// Disclaimer shown for pinned verification.
pub const DISCLAIMER_PINNED: &str = "Pinned verification confirms that the receipts' Ed25519 signatures \
verify against the supplied service and operator public keys and that the receipts bind the stated \
question, action, context, operator, reason, and time window. It does not prove that the operator is \
human, competent, authorized, independent, or uncompromised, that the action is safe, or that a \
trusted timestamp exists. Keys are local software keys: there is no hardware attestation, stake, \
quorum, or SLA. A signed human decision is not proof of competence.";

/// Disclaimer shown for self-consistent verification.
pub const DISCLAIMER_SELF_CONSISTENT: &str =
    "Self-consistent verification only: signatures match the \
public keys embedded in the receipts themselves. This does NOT bind the receipts to an operator or \
service you trust; supply pinned public keys obtained out of band for a meaningful check. A signed \
human decision is not proof of competence.";

/// Public keys pinned out of band by a verifier.
#[derive(Debug, Clone)]
pub struct PinnedKeys {
    service_key: VerifyingKey,
    operator_key: VerifyingKey,
    service_key_hex: String,
    operator_key_hex: String,
}

impl PinnedKeys {
    /// Build pins from two hex Ed25519 public keys. The keys must be valid and
    /// distinct; using one key for both roles defeats role separation.
    pub fn from_hex(service_key_hex: &str, operator_key_hex: &str) -> Result<Self> {
        let service_key = parse_verifying_key_hex(service_key_hex)
            .map_err(|error| OracleError::InvalidKey(format!("service key pin: {error}")))?;
        let operator_key = parse_verifying_key_hex(operator_key_hex)
            .map_err(|error| OracleError::InvalidKey(format!("operator key pin: {error}")))?;
        Self::from_verifying_keys(service_key, operator_key)
    }

    /// Build pins from already parsed verifying keys.
    pub fn from_verifying_keys(
        service_key: VerifyingKey,
        operator_key: VerifyingKey,
    ) -> Result<Self> {
        if service_key.to_bytes() == operator_key.to_bytes() {
            return Err(OracleError::InvalidKey(
                "request-service and operator keys must be distinct; one key for both roles is not supported"
                    .to_string(),
            ));
        }
        Ok(Self {
            service_key_hex: verifying_key_hex(&service_key),
            operator_key_hex: verifying_key_hex(&operator_key),
            service_key,
            operator_key,
        })
    }

    /// Pinned request-service key.
    pub fn service_key(&self) -> &VerifyingKey {
        &self.service_key
    }

    /// Pinned operator key.
    pub fn operator_key(&self) -> &VerifyingKey {
        &self.operator_key
    }

    /// Pinned request-service key, lowercase hex.
    pub fn service_key_hex(&self) -> &str {
        &self.service_key_hex
    }

    /// Pinned operator key, lowercase hex.
    pub fn operator_key_hex(&self) -> &str {
        &self.operator_key_hex
    }
}

/// Trust mode for verification.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum KeyPins {
    /// Verify against service and operator keys supplied out of band.
    Pinned(PinnedKeys),
    /// Verify only against keys embedded in the receipts.
    SelfConsistent,
}

impl KeyPins {
    /// Construct pinned mode from two hex public keys.
    pub fn pinned(service_key_hex: &str, operator_key_hex: &str) -> Result<Self> {
        Ok(KeyPins::Pinned(PinnedKeys::from_hex(
            service_key_hex,
            operator_key_hex,
        )?))
    }

    /// True when keys are pinned.
    pub fn is_pinned(&self) -> bool {
        matches!(self, KeyPins::Pinned(_))
    }
}

/// One named verification check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    /// Stable check name.
    pub name: String,
    /// Whether the check passed.
    pub passed: bool,
    /// Human-readable explanation.
    pub detail: String,
}

/// One failed check, with a stable machine-readable code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    /// Stable issue code.
    pub code: String,
    /// Human-readable explanation.
    pub message: String,
}

/// Result of verifying a request (and optionally a response).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationReport {
    /// True only when every check passed.
    pub valid: bool,
    /// True when verification used externally pinned keys.
    pub pinned: bool,
    /// `"pinned"` or `"self-consistent"`.
    pub verification_mode: String,
    /// Unix seconds at which validity was evaluated.
    pub checked_at: i64,
    /// RFC 3339 rendering of `checked_at`.
    pub checked_at_iso: String,
    /// Request identifier from the request receipt.
    pub request_id: String,
    /// Whether a response receipt was provided.
    pub response_present: bool,
    /// Authentic decision (`approved` / `denied`), or null when no response was
    /// provided or a check other than current-time expiry failed.
    pub decision: Option<String>,
    /// True when `checked_at >= expires_at`.
    pub expired: bool,
    /// Request expiry, Unix seconds.
    pub expires_at: i64,
    /// RFC 3339 rendering of `expires_at`.
    pub expires_at_iso: String,
    /// Recomputed digest of the complete signed request.
    pub request_digest: String,
    /// Service key embedded in the request.
    pub request_service_key: String,
    /// Operator key embedded in the response, if any.
    pub response_operator_key: Option<String>,
    /// Pinned service key, if any.
    pub pinned_service_key: Option<String>,
    /// Pinned operator key, if any.
    pub pinned_operator_key: Option<String>,
    /// Every check that was run, in order.
    pub checks: Vec<Check>,
    /// Failed checks; `valid` is `issues.is_empty()`.
    pub issues: Vec<Issue>,
    /// Honest scope of what this verification establishes.
    pub disclaimer: String,
}

#[derive(Default)]
struct Checker {
    checks: Vec<Check>,
    issues: Vec<Issue>,
}

impl Checker {
    fn pass(&mut self, name: &str, detail: impl Into<String>) {
        self.checks.push(Check {
            name: name.to_string(),
            passed: true,
            detail: detail.into(),
        });
    }

    fn fail(&mut self, name: &str, code: &str, detail: impl Into<String>) {
        let detail = detail.into();
        self.checks.push(Check {
            name: name.to_string(),
            passed: false,
            detail: detail.clone(),
        });
        self.issues.push(Issue {
            code: code.to_string(),
            message: detail,
        });
    }

    fn check(
        &mut self,
        name: &str,
        passed: bool,
        pass_detail: impl Into<String>,
        code: &str,
        fail_detail: impl Into<String>,
    ) {
        if passed {
            self.pass(name, pass_detail);
        } else {
            self.fail(name, code, fail_detail);
        }
    }
}

/// Verify a request receipt alone at `checked_at`, using `pins`.
///
/// This is useful for checking that a pending request is authentic before an
/// operator considers it. It does not verify any decision.
pub fn verify_request_only(
    request: &Request,
    pins: &KeyPins,
    checked_at: i64,
) -> VerificationReport {
    let mut checker = Checker::default();
    check_request(&mut checker, request, pins, checked_at);
    finish_report(request, None, pins, checked_at, request.digest(), checker)
}

/// Verify a request and an operator response at `checked_at`, using `pins`.
///
/// Both receipts are checked for schema, field limits, signatures, embedded or
/// pinned keys, digests, cross-receipt bindings, distinct service/operator
/// keys, the request's live window at `checked_at`, and that the signed
/// `decided_at` falls inside the request's TTL window.
pub fn verify_receipt(
    request: &Request,
    response: &Response,
    pins: &KeyPins,
    checked_at: i64,
) -> VerificationReport {
    let mut checker = Checker::default();
    let request_digest = request.digest();
    check_request(&mut checker, request, pins, checked_at);
    check_response(&mut checker, request, response, pins, &request_digest);
    finish_report(
        request,
        Some(response),
        pins,
        checked_at,
        request_digest,
        checker,
    )
}

fn check_request(checker: &mut Checker, request: &Request, pins: &KeyPins, checked_at: i64) {
    checker.check(
        "request_schema",
        request.schema == REQUEST_SCHEMA,
        "request schema is qat-oracle.request/1",
        "request_schema_invalid",
        format!(
            "request schema must be {REQUEST_SCHEMA:?}, found {:?}",
            request.schema
        ),
    );
    checker.check(
        "request_id",
        is_valid_request_id(&request.request_id),
        "request_id has the req-<32 lowercase hex> form",
        "request_id_invalid",
        format!(
            "request_id {:?} is not req- followed by 32 lowercase hex characters",
            request.request_id
        ),
    );
    checker.check(
        "request_queue",
        request.queue == ORACLE_QUEUE,
        "request queue is bench-os",
        "request_queue_invalid",
        format!(
            "request queue must be {ORACLE_QUEUE:?}, found {:?}",
            request.queue
        ),
    );

    let mut field_errors = Vec::new();
    if let Err(error) = validate_question(&request.question) {
        field_errors.push(error);
    }
    if let Err(error) = validate_requester(&request.requester) {
        field_errors.push(error);
    }
    if let Err(error) = validate_action(&request.action) {
        field_errors.push(error);
    }
    if let Err(error) = validate_context(&request.context) {
        field_errors.push(error);
    }
    if let Err(error) = validate_ttl(request.ttl_seconds) {
        field_errors.push(error);
    }
    if let Err(error) =
        validate_time_window(request.created_at, request.expires_at, request.ttl_seconds)
    {
        field_errors.push(error);
    }
    if field_errors.is_empty() {
        checker.pass(
            "request_fields",
            "question, requester, action, context, TTL, and time window are within limits",
        );
    } else {
        checker.fail(
            "request_fields",
            "request_fields_invalid",
            field_errors.join("; "),
        );
    }

    let expected_action = action_digest(&request.action);
    checker.check(
        "request_action_digest",
        request.action_digest == expected_action,
        "action_digest matches SHA-256 of the canonical action",
        "action_digest_mismatch",
        format!(
            "declared action_digest {} but computed {}",
            request.action_digest, expected_action
        ),
    );
    let expected_context = context_digest(&request.context);
    checker.check(
        "request_context_digest",
        request.context_digest == expected_context,
        "context_digest matches SHA-256 of the canonical context",
        "context_digest_mismatch",
        format!(
            "declared context_digest {} but computed {}",
            request.context_digest, expected_context
        ),
    );

    match request.verify_signature() {
        Ok(()) => checker.pass(
            "request_signature",
            "Ed25519 request signature verifies with the embedded service_key",
        ),
        Err(error) => checker.fail(
            "request_signature",
            "request_signature_invalid",
            format!("request signature does not verify with the embedded service_key: {error}"),
        ),
    }

    if let KeyPins::Pinned(pinned) = pins {
        checker.check(
            "service_key_pin",
            key_matches_hex(&request.service_key, pinned.service_key()),
            "request service_key matches the pinned request-service key",
            "service_key_pin_mismatch",
            "request service_key does not match the pinned request-service key",
        );
    }

    checker.check(
        "request_started",
        checked_at >= request.created_at,
        "checked_at is at or after created_at",
        ISSUE_REQUEST_NOT_YET_VALID,
        format!(
            "request not valid yet at checked_at {} ({}): created_at is {} ({})",
            checked_at,
            format_unix(checked_at),
            request.created_at,
            format_unix(request.created_at)
        ),
    );
    checker.check(
        "request_not_expired",
        checked_at < request.expires_at,
        "checked_at is before expires_at",
        ISSUE_REQUEST_EXPIRED,
        format!(
            "request expired at {} ({}); checked_at is {} ({})",
            request.expires_at,
            format_unix(request.expires_at),
            checked_at,
            format_unix(checked_at)
        ),
    );
}

fn check_response(
    checker: &mut Checker,
    request: &Request,
    response: &Response,
    pins: &KeyPins,
    request_digest: &str,
) {
    checker.check(
        "response_schema",
        response.schema == RESPONSE_SCHEMA,
        "response schema is qat-oracle.response/1",
        "response_schema_invalid",
        format!(
            "response schema must be {RESPONSE_SCHEMA:?}, found {:?}",
            response.schema
        ),
    );

    let mut field_errors = Vec::new();
    if let Err(error) = validate_operator_name(&response.operator_name) {
        field_errors.push(error);
    }
    if let Err(error) = validate_operator_role(&response.operator_role) {
        field_errors.push(error);
    }
    if let Err(error) = validate_reason(&response.reason) {
        field_errors.push(error);
    }
    if !is_valid_request_id(&response.request_id) {
        field_errors.push(format!(
            "request_id {:?} is not req- followed by 32 lowercase hex characters",
            response.request_id
        ));
    }
    if !is_digest(&response.request_digest) {
        field_errors.push("request_digest is not sha256:<64 lowercase hex>".to_string());
    }
    if !is_digest(&response.action_digest) {
        field_errors.push("action_digest is not sha256:<64 lowercase hex>".to_string());
    }
    if response.decided_at <= 0 {
        field_errors.push("decided_at must be a positive Unix timestamp".to_string());
    }
    if field_errors.is_empty() {
        checker.pass(
            "response_fields",
            "operator name, role, reason, digests, request id, and decided_at are well formed",
        );
    } else {
        checker.fail(
            "response_fields",
            "response_fields_invalid",
            field_errors.join("; "),
        );
    }

    match response.verify_signature() {
        Ok(()) => checker.pass(
            "response_signature",
            "Ed25519 response signature verifies with the embedded operator_key",
        ),
        Err(error) => checker.fail(
            "response_signature",
            "response_signature_invalid",
            format!("response signature does not verify with the embedded operator_key: {error}"),
        ),
    }

    if let KeyPins::Pinned(pinned) = pins {
        checker.check(
            "operator_key_pin",
            key_matches_hex(&response.operator_key, pinned.operator_key()),
            "response operator_key matches the pinned operator key",
            "operator_key_pin_mismatch",
            "response operator_key does not match the pinned operator key",
        );
    }

    let distinct_keys = match (
        parse_verifying_key_hex(&request.service_key),
        parse_verifying_key_hex(&response.operator_key),
    ) {
        (Ok(service), Ok(operator)) => service.to_bytes() != operator.to_bytes(),
        _ => false,
    };
    checker.check(
        "key_separation",
        distinct_keys,
        "request-service and operator keys are valid and distinct",
        "keys_not_separate",
        "request-service and operator keys must be distinct valid Ed25519 keys; one key for both roles is not supported",
    );

    checker.check(
        "request_id_binding",
        response.request_id == request.request_id,
        "response.request_id matches request.request_id",
        "request_id_binding_mismatch",
        format!(
            "response is bound to request_id {:?}, request is {:?}",
            response.request_id, request.request_id
        ),
    );
    checker.check(
        "request_digest_binding",
        response.request_digest == request_digest,
        "response.request_digest matches the complete signed request",
        "request_digest_binding_mismatch",
        format!(
            "response.request_digest is {}, computed request digest is {}",
            response.request_digest, request_digest
        ),
    );
    checker.check(
        "action_binding",
        response.action_digest == request.action_digest,
        "response.action_digest matches request.action_digest",
        "action_binding_mismatch",
        format!(
            "response.action_digest is {}, request.action_digest is {}",
            response.action_digest, request.action_digest
        ),
    );

    if response.decided_at < request.created_at {
        checker.fail(
            "decision_time",
            ISSUE_DECISION_BEFORE_REQUEST,
            format!(
                "decided_at {} ({}) is before created_at {} ({})",
                response.decided_at,
                format_unix(response.decided_at),
                request.created_at,
                format_unix(request.created_at)
            ),
        );
    } else if response.decided_at >= request.expires_at {
        checker.fail(
            "decision_time",
            ISSUE_DECISION_AFTER_EXPIRY,
            format!(
                "decided_at {} ({}) is at or after expires_at {} ({})",
                response.decided_at,
                format_unix(response.decided_at),
                request.expires_at,
                format_unix(request.expires_at)
            ),
        );
    } else {
        checker.pass(
            "decision_time",
            "decided_at falls inside [created_at, expires_at)",
        );
    }
}

fn finish_report(
    request: &Request,
    response: Option<&Response>,
    pins: &KeyPins,
    checked_at: i64,
    request_digest: String,
    checker: Checker,
) -> VerificationReport {
    let Checker { checks, issues } = checker;
    let only_expiry_failed = issues
        .iter()
        .all(|issue| issue.code == ISSUE_REQUEST_EXPIRED);
    let decision = match response {
        Some(response) if only_expiry_failed => Some(response.decision.as_str().to_string()),
        _ => None,
    };
    let (pinned, verification_mode, pinned_service_key, pinned_operator_key, disclaimer) =
        match pins {
            KeyPins::Pinned(pinned) => (
                true,
                "pinned",
                Some(pinned.service_key_hex().to_string()),
                Some(pinned.operator_key_hex().to_string()),
                DISCLAIMER_PINNED,
            ),
            KeyPins::SelfConsistent => (
                false,
                "self-consistent",
                None,
                None,
                DISCLAIMER_SELF_CONSISTENT,
            ),
        };
    VerificationReport {
        valid: issues.is_empty(),
        pinned,
        verification_mode: verification_mode.to_string(),
        checked_at,
        checked_at_iso: format_unix(checked_at),
        request_id: request.request_id.clone(),
        response_present: response.is_some(),
        decision,
        expired: checked_at >= request.expires_at,
        expires_at: request.expires_at,
        expires_at_iso: format_unix(request.expires_at),
        request_digest,
        request_service_key: request.service_key.clone(),
        response_operator_key: response.map(|response| response.operator_key.clone()),
        pinned_service_key,
        pinned_operator_key,
        checks,
        issues,
        disclaimer: disclaimer.to_string(),
    }
}

/// Names of all check groups that can appear in a verification report, for
/// documentation and tooling tests.
pub fn known_check_names() -> BTreeSet<&'static str> {
    [
        "request_schema",
        "request_id",
        "request_queue",
        "request_fields",
        "request_action_digest",
        "request_context_digest",
        "request_signature",
        "service_key_pin",
        "request_started",
        "request_not_expired",
        "response_schema",
        "response_fields",
        "response_signature",
        "operator_key_pin",
        "key_separation",
        "request_id_binding",
        "request_digest_binding",
        "action_binding",
        "decision_time",
    ]
    .into_iter()
    .collect()
}
