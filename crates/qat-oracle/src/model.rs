//! Signed request and response receipts, risk levels, decisions, and limits.
//!
//! # Schemas
//!
//! * `qat-oracle.request/1` — an agent's signed escalation request.
//! * `qat-oracle.response/1` — an operator's signed final decision.
//!
//! # Signature preimages
//!
//! Ed25519 signs `qat-oracle.request/1\n` + canonical JSON of the request with
//! the `signature` field removed (the `service_key` field is included). A
//! response signs `qat-oracle.response/1\n` + canonical JSON of the response
//! with the `signature` field removed (the `operator_key` field is included).
//! Signatures are raw 64-byte Ed25519 signatures, lowercase hex encoded.
//!
//! `action_digest` and `context_digest` are `sha256:` + SHA-256 of a
//! domain-separated canonical JSON value. `request_digest` in a response is
//! `sha256:` + SHA-256 of `qat-oracle.request-doc/1\n` + canonical JSON of the
//! complete signed request (including its signature).

use std::fmt;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::canonical::{
    action_digest, canonical_json, context_digest, domain_bytes, domain_digest,
    REQUEST_DIGEST_DOMAIN,
};
use crate::error::{OracleError, Result};
use crate::keys::{self, public_key_hex};

/// Schema identifier for a signed escalation request.
pub const REQUEST_SCHEMA: &str = "qat-oracle.request/1";
/// Schema identifier for a signed operator response.
pub const RESPONSE_SCHEMA: &str = "qat-oracle.response/1";
/// The only queue implemented by this crate. It is a routing label, not a
/// queue service.
pub const ORACLE_QUEUE: &str = "bench-os";
/// Request identifiers are `req-` followed by 32 lowercase hex characters.
pub const REQUEST_ID_PREFIX: &str = "req-";

/// Default request TTL in seconds (10 minutes).
pub const DEFAULT_TTL_SECONDS: u64 = 600;
/// Minimum accepted request TTL in seconds.
pub const MIN_TTL_SECONDS: u64 = 1;
/// Maximum accepted request TTL in seconds (24 hours).
pub const MAX_TTL_SECONDS: u64 = 86_400;

/// Maximum question size in UTF-8 bytes.
pub const MAX_QUESTION_BYTES: usize = 16 * 1024;
/// Maximum canonical action size in UTF-8 bytes.
pub const MAX_ACTION_BYTES: usize = 256 * 1024;
/// Maximum canonical context size in UTF-8 bytes.
pub const MAX_CONTEXT_BYTES: usize = 256 * 1024;
/// Maximum requester identifier size in UTF-8 bytes.
pub const MAX_REQUESTER_BYTES: usize = 128;
/// Maximum operator name size in UTF-8 bytes.
pub const MAX_OPERATOR_NAME_BYTES: usize = 128;
/// Maximum operator role size in UTF-8 bytes.
pub const MAX_OPERATOR_ROLE_BYTES: usize = 128;
/// Maximum operator reason size in UTF-8 bytes.
pub const MAX_REASON_BYTES: usize = 4096;

/// Current Unix time in whole seconds.
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// RFC 3339 UTC rendering of Unix seconds (for humans; not part of any
/// signature).
pub fn format_unix(timestamp: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(timestamp, 0)
        .map(|datetime| datetime.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| format!("@{timestamp}"))
}

/// Risk level declared by the requester. These labels are informational; they
/// are not independently assessed and this crate does not map them to a
/// quorum, approval threshold, or automatic action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Risk {
    /// No material effect; informational escalation.
    #[serde(rename = "R0")]
    R0,
    /// Low impact: reversible local or low-stakes change.
    #[serde(rename = "R1")]
    R1,
    /// Consequential: production-affecting or costly-to-reverse change.
    #[serde(rename = "R2")]
    R2,
    /// High impact: irreversible, safety-critical, or externally visible.
    #[serde(rename = "R3")]
    R3,
}

impl Risk {
    /// All risk levels in ascending order.
    pub const ALL: [Risk; 4] = [Risk::R0, Risk::R1, Risk::R2, Risk::R3];

    /// Canonical schema string (`R0`–`R3`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Risk::R0 => "R0",
            Risk::R1 => "R1",
            Risk::R2 => "R2",
            Risk::R3 => "R3",
        }
    }

    /// Short description of the label's intended meaning.
    pub const fn description(self) -> &'static str {
        match self {
            Risk::R0 => "informational: no material effect",
            Risk::R1 => "low impact: reversible local or low-stakes change",
            Risk::R2 => "consequential: production-affecting or costly to reverse",
            Risk::R3 => "high impact: irreversible, safety-critical, or externally visible",
        }
    }
}

impl fmt::Display for Risk {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Risk {
    type Err = String;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        match text.trim().to_ascii_uppercase().as_str() {
            "R0" => Ok(Risk::R0),
            "R1" => Ok(Risk::R1),
            "R2" => Ok(Risk::R2),
            "R3" => Ok(Risk::R3),
            other => Err(format!("risk must be one of R0, R1, R2, R3; got {other:?}")),
        }
    }
}

/// The operator's final decision for a request. Only these two values are
/// valid; there is no implicit approval, timeout-approval, or abstention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    /// The operator approves the proposed action.
    Approved,
    /// The operator denies the proposed action.
    Denied,
}

impl Decision {
    /// Canonical schema string (`approved` or `denied`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Decision::Approved => "approved",
            Decision::Denied => "denied",
        }
    }
}

impl fmt::Display for Decision {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Decision {
    type Err = String;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        match text.trim().to_ascii_lowercase().as_str() {
            "approved" => Ok(Decision::Approved),
            "denied" => Ok(Decision::Denied),
            other => Err(format!(
                "decision must be `approved` or `denied`; got {other:?}"
            )),
        }
    }
}

/// A signed escalation request (`qat-oracle.request/1`).
///
/// Top-level unknown fields are rejected by deserialization. `action` and
/// `context` are arbitrary JSON values, covered by their digests and by the
/// request signature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Constant `qat-oracle.request/1`.
    pub schema: String,
    /// Unique request identifier, `req-` + 32 lowercase hex.
    pub request_id: String,
    /// Routing label; always `bench-os` in this implementation.
    pub queue: String,
    /// Requester-declared risk level (R0–R3).
    pub risk: Risk,
    /// Who is asking (agent, session, or tool identifier).
    pub requester: String,
    /// The yes/no question a human is being asked to decide.
    pub question: String,
    /// The exact action the requester proposes to take. Must not be null.
    pub action: Value,
    /// Supporting context for the operator. Empty object when omitted.
    pub context: Value,
    /// `sha256:` digest of the action.
    pub action_digest: String,
    /// `sha256:` digest of the context.
    pub context_digest: String,
    /// Unix seconds when the request was signed.
    pub created_at: i64,
    /// Requested lifetime in seconds.
    pub ttl_seconds: u64,
    /// Unix seconds at which the request expires (`created_at + ttl_seconds`).
    pub expires_at: i64,
    /// Ed25519 public key of the request service, 64 lowercase hex.
    pub service_key: String,
    /// Ed25519 signature by the request service, 128 lowercase hex.
    pub signature: String,
}

impl Request {
    /// The exact bytes the request-service Ed25519 key signs.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let unsigned = unsigned_value(self);
        domain_bytes(REQUEST_SCHEMA, &canonical_json(&unsigned))
    }

    /// Verify the embedded request-service signature.
    pub fn verify_signature(&self) -> std::result::Result<(), String> {
        keys::verify_hex(&self.service_key, &self.signing_bytes(), &self.signature)
    }

    /// Sign this request with `service_key`, filling `service_key` and
    /// `signature`. `signature` itself is excluded from the preimage.
    pub fn sign(&mut self, service_key: &SigningKey) {
        self.service_key = public_key_hex(service_key);
        self.signature = String::new();
        self.signature = keys::sign_hex(service_key, &self.signing_bytes());
    }

    /// Digest of the complete signed request (including its signature):
    /// `sha256:` + SHA-256 of `qat-oracle.request-doc/1\n` + canonical JSON.
    pub fn digest(&self) -> String {
        let value = serde_json::to_value(self).expect("request receipt serializes to JSON");
        domain_digest(REQUEST_DIGEST_DOMAIN, &canonical_json(&value))
    }

    /// True when the request's answer window has closed at `now`.
    pub fn is_expired(&self, now: i64) -> bool {
        now >= self.expires_at
    }

    /// True while an operator may answer: `created_at <= now < expires_at`.
    pub fn is_live(&self, now: i64) -> bool {
        now >= self.created_at && now < self.expires_at
    }

    /// Validate schema, limits, timestamps, and declared digests. Does not
    /// verify the signature or check expiry.
    pub fn validate_shape(&self) -> std::result::Result<(), String> {
        if self.schema != REQUEST_SCHEMA {
            return Err(format!(
                "request schema must be {REQUEST_SCHEMA:?}, found {:?}",
                self.schema
            ));
        }
        validate_request_id(&self.request_id)?;
        if self.queue != ORACLE_QUEUE {
            return Err(format!(
                "request queue must be {ORACLE_QUEUE:?}, found {:?}",
                self.queue
            ));
        }
        validate_question(&self.question)?;
        validate_requester(&self.requester)?;
        validate_action(&self.action)?;
        validate_context(&self.context)?;
        validate_ttl(self.ttl_seconds)?;
        validate_time_window(self.created_at, self.expires_at, self.ttl_seconds)?;
        let expected_action = action_digest(&self.action);
        if self.action_digest != expected_action {
            return Err(format!(
                "action_digest does not match action: declared {}, computed {}",
                self.action_digest, expected_action
            ));
        }
        let expected_context = context_digest(&self.context);
        if self.context_digest != expected_context {
            return Err(format!(
                "context_digest does not match context: declared {}, computed {}",
                self.context_digest, expected_context
            ));
        }
        Ok(())
    }
}

/// A signed operator decision (`qat-oracle.response/1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    /// Constant `qat-oracle.response/1`.
    pub schema: String,
    /// The request this decision answers.
    pub request_id: String,
    /// `sha256:` digest of the complete signed request.
    pub request_digest: String,
    /// Copy of the request's `action_digest`, binding the decision to the
    /// action the operator reviewed.
    pub action_digest: String,
    /// Final decision: `approved` or `denied`.
    pub decision: Decision,
    /// Human operator's name as they state it.
    pub operator_name: String,
    /// Human operator's role as they state it.
    pub operator_role: String,
    /// Why the operator decided this.
    pub reason: String,
    /// Unix seconds the operator states the decision was made.
    pub decided_at: i64,
    /// Ed25519 public key of the operator, 64 lowercase hex.
    pub operator_key: String,
    /// Ed25519 signature by the operator, 128 lowercase hex.
    pub signature: String,
}

impl Response {
    /// The exact bytes the operator Ed25519 key signs.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let unsigned = unsigned_value(self);
        domain_bytes(RESPONSE_SCHEMA, &canonical_json(&unsigned))
    }

    /// Verify the embedded operator signature.
    pub fn verify_signature(&self) -> std::result::Result<(), String> {
        keys::verify_hex(&self.operator_key, &self.signing_bytes(), &self.signature)
    }

    /// Sign this response with `operator_key`, filling `operator_key` and
    /// `signature`.
    pub fn sign(&mut self, operator_key: &SigningKey) {
        self.operator_key = public_key_hex(operator_key);
        self.signature = String::new();
        self.signature = keys::sign_hex(operator_key, &self.signing_bytes());
    }

    /// Validate schema, limits, digests format, and operator fields. Does not
    /// verify signatures, bind to a request, or check the expiry window.
    pub fn validate_shape(&self) -> std::result::Result<(), String> {
        if self.schema != RESPONSE_SCHEMA {
            return Err(format!(
                "response schema must be {RESPONSE_SCHEMA:?}, found {:?}",
                self.schema
            ));
        }
        validate_request_id(&self.request_id)?;
        if !is_digest(&self.request_digest) {
            return Err("request_digest must be sha256:<64 lowercase hex>".to_string());
        }
        if !is_digest(&self.action_digest) {
            return Err("action_digest must be sha256:<64 lowercase hex>".to_string());
        }
        validate_operator_name(&self.operator_name)?;
        validate_operator_role(&self.operator_role)?;
        validate_reason(&self.reason)?;
        if self.decided_at <= 0 {
            return Err("decided_at must be a positive Unix timestamp".to_string());
        }
        Ok(())
    }
}

/// Input used to create a signed escalation request.
#[derive(Debug, Clone, PartialEq)]
pub struct Escalation {
    /// Question for the human.
    pub question: String,
    /// Proposed action; must not be null.
    pub action: Value,
    /// Supporting context; defaults to `{}`.
    pub context: Value,
    /// Requester-declared risk level.
    pub risk: Risk,
    /// Request TTL in seconds.
    pub ttl_seconds: u64,
    /// Identifier of the requesting agent/session.
    pub requester: String,
}

impl Escalation {
    /// Start a draft with context `{}`, the default TTL, and requester
    /// `unspecified`. Call the builder methods to change those defaults.
    pub fn new(question: impl Into<String>, action: Value, risk: Risk) -> Self {
        Self {
            question: question.into(),
            action,
            context: json!({}),
            risk,
            ttl_seconds: DEFAULT_TTL_SECONDS,
            requester: "unspecified".to_string(),
        }
    }

    /// Set supporting context.
    pub fn context(mut self, context: Value) -> Self {
        self.context = context;
        self
    }

    /// Set the request TTL in seconds.
    pub fn ttl_seconds(mut self, ttl_seconds: u64) -> Self {
        self.ttl_seconds = ttl_seconds;
        self
    }

    /// Set the requester identifier.
    pub fn requester(mut self, requester: impl Into<String>) -> Self {
        self.requester = requester.into();
        self
    }
}

/// The operator's signed statement, before it is bound to a request.
#[derive(Debug, Clone, PartialEq)]
pub struct OperatorStatement {
    /// Final decision.
    pub decision: Decision,
    /// Operator's stated name.
    pub operator_name: String,
    /// Operator's stated role.
    pub operator_role: String,
    /// Reason for the decision.
    pub reason: String,
}

impl OperatorStatement {
    /// Construct an operator statement.
    pub fn new(
        decision: Decision,
        operator_name: impl Into<String>,
        operator_role: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            decision,
            operator_name: operator_name.into(),
            operator_role: operator_role.into(),
            reason: reason.into(),
        }
    }
}

/// Build and sign a request (`qat-oracle.request/1`). Validates all fields and
/// limits before signing. Does not persist the request.
pub fn build_request(
    request_id: &str,
    escalation: &Escalation,
    created_at: i64,
    service_key: &SigningKey,
) -> Result<Request> {
    validate_request_id(request_id).map_err(OracleError::InvalidArgument)?;
    validate_question(&escalation.question).map_err(OracleError::InvalidArgument)?;
    validate_requester(&escalation.requester).map_err(OracleError::InvalidArgument)?;
    validate_action(&escalation.action).map_err(OracleError::InvalidArgument)?;
    validate_context(&escalation.context).map_err(OracleError::InvalidArgument)?;
    validate_ttl(escalation.ttl_seconds).map_err(OracleError::InvalidArgument)?;
    if created_at <= 0 {
        return Err(OracleError::InvalidArgument(
            "created_at must be a positive Unix timestamp".to_string(),
        ));
    }
    let expires_at = created_at
        .checked_add(escalation.ttl_seconds as i64)
        .ok_or_else(|| OracleError::InvalidArgument("expires_at overflows i64".to_string()))?;

    let mut request = Request {
        schema: REQUEST_SCHEMA.to_string(),
        request_id: request_id.to_string(),
        queue: ORACLE_QUEUE.to_string(),
        risk: escalation.risk,
        requester: escalation.requester.clone(),
        question: escalation.question.clone(),
        action: escalation.action.clone(),
        context: escalation.context.clone(),
        action_digest: action_digest(&escalation.action),
        context_digest: context_digest(&escalation.context),
        created_at,
        ttl_seconds: escalation.ttl_seconds,
        expires_at,
        service_key: String::new(),
        signature: String::new(),
    };
    request
        .validate_shape()
        .map_err(OracleError::InvalidRequest)?;
    request.sign(service_key);
    Ok(request)
}

/// Build and sign an operator response bound to `request`.
///
/// This low-level builder validates the request's shape and embedded signature
/// and the operator fields, but it intentionally does **not** enforce the
/// request TTL or key separation. Use [`crate::ops::respond_request`] to
/// enforce both. It exists so tests and independent tools can create receipts
/// for verification edge cases.
pub fn build_response(
    request: &Request,
    statement: &OperatorStatement,
    decided_at: i64,
    operator_key: &SigningKey,
) -> Result<Response> {
    request
        .validate_shape()
        .map_err(OracleError::InvalidRequest)?;
    request.verify_signature().map_err(|error| {
        OracleError::InvalidRequest(format!("request signature does not verify: {error}"))
    })?;
    validate_operator_name(&statement.operator_name).map_err(OracleError::InvalidArgument)?;
    validate_operator_role(&statement.operator_role).map_err(OracleError::InvalidArgument)?;
    validate_reason(&statement.reason).map_err(OracleError::InvalidArgument)?;
    if decided_at <= 0 {
        return Err(OracleError::InvalidArgument(
            "decided_at must be a positive Unix timestamp".to_string(),
        ));
    }

    let mut response = Response {
        schema: RESPONSE_SCHEMA.to_string(),
        request_id: request.request_id.clone(),
        request_digest: request.digest(),
        action_digest: request.action_digest.clone(),
        decision: statement.decision,
        operator_name: statement.operator_name.clone(),
        operator_role: statement.operator_role.clone(),
        reason: statement.reason.clone(),
        decided_at,
        operator_key: String::new(),
        signature: String::new(),
    };
    response
        .validate_shape()
        .map_err(OracleError::InvalidRequest)?;
    response.sign(operator_key);
    Ok(response)
}

/// Validate a request identifier (`req-` + 32 lowercase hex characters).
///
/// Request identifiers are used as file names, so validation is strict and
/// happens before any path is constructed.
pub fn validate_request_id(request_id: &str) -> std::result::Result<(), String> {
    let Some(hex_part) = request_id.strip_prefix(REQUEST_ID_PREFIX) else {
        return Err(format!(
            "request_id must start with {REQUEST_ID_PREFIX:?} and be followed by 32 lowercase hex characters"
        ));
    };
    if hex_part.len() != 32
        || !hex_part
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(
            "request_id must be req- followed by exactly 32 lowercase hex characters".to_string(),
        );
    }
    Ok(())
}

/// True when `request_id` is a syntactically valid request identifier.
pub fn is_valid_request_id(request_id: &str) -> bool {
    validate_request_id(request_id).is_ok()
}

/// Generate a fresh random request identifier using the OS RNG.
pub fn new_request_id() -> String {
    let mut random = [0u8; 16];
    OsRng.fill_bytes(&mut random);
    format!("{REQUEST_ID_PREFIX}{}", hex::encode(random))
}

/// True when `value` is `sha256:` followed by 64 lowercase hex characters.
pub fn is_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex_part| {
        hex_part.len() == 64
            && hex_part
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// Validate a question: non-empty, no NUL, within `MAX_QUESTION_BYTES`.
pub fn validate_question(question: &str) -> std::result::Result<(), String> {
    validate_free_text(question, "question", MAX_QUESTION_BYTES)
}

/// Validate a requester identifier.
pub fn validate_requester(requester: &str) -> std::result::Result<(), String> {
    validate_label(requester, "requester", MAX_REQUESTER_BYTES)
}

/// Validate an action: non-null and within `MAX_ACTION_BYTES` canonical JSON.
pub fn validate_action(action: &Value) -> std::result::Result<(), String> {
    if action.is_null() {
        return Err("action must not be null; describe the proposed action".to_string());
    }
    let size = canonical_json(action).len();
    if size > MAX_ACTION_BYTES {
        return Err(format!(
            "action canonical JSON is {size} bytes; limit is {MAX_ACTION_BYTES}"
        ));
    }
    Ok(())
}

/// Validate a context value: within `MAX_CONTEXT_BYTES` canonical JSON.
pub fn validate_context(context: &Value) -> std::result::Result<(), String> {
    let size = canonical_json(context).len();
    if size > MAX_CONTEXT_BYTES {
        return Err(format!(
            "context canonical JSON is {size} bytes; limit is {MAX_CONTEXT_BYTES}"
        ));
    }
    Ok(())
}

/// Validate a TTL in seconds.
pub fn validate_ttl(ttl_seconds: u64) -> std::result::Result<(), String> {
    if !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&ttl_seconds) {
        return Err(format!(
            "ttl_seconds must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}; got {ttl_seconds}"
        ));
    }
    Ok(())
}

/// Validate operator name.
pub fn validate_operator_name(name: &str) -> std::result::Result<(), String> {
    validate_label(name, "operator_name", MAX_OPERATOR_NAME_BYTES)
}

/// Validate operator role.
pub fn validate_operator_role(role: &str) -> std::result::Result<(), String> {
    validate_label(role, "operator_role", MAX_OPERATOR_ROLE_BYTES)
}

/// Validate operator reason.
pub fn validate_reason(reason: &str) -> std::result::Result<(), String> {
    validate_free_text(reason, "reason", MAX_REASON_BYTES)
}

fn validate_text(value: &str, field: &str, max_bytes: usize) -> std::result::Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    if value.contains('\0') {
        return Err(format!("{field} must not contain NUL characters"));
    }
    if value.len() > max_bytes {
        return Err(format!(
            "{field} is {} UTF-8 bytes; limit is {max_bytes}",
            value.len()
        ));
    }
    Ok(())
}

/// A single-line label (requester, operator name, operator role): no control
/// characters at all.
fn validate_label(value: &str, field: &str, max_bytes: usize) -> std::result::Result<(), String> {
    validate_text(value, field, max_bytes)?;
    if value.chars().any(char::is_control) {
        return Err(format!(
            "{field} must be a single line without control characters"
        ));
    }
    Ok(())
}

/// Free text (question, reason): newlines, carriage returns, and tabs are
/// allowed, but other control characters are not.
fn validate_free_text(
    value: &str,
    field: &str,
    max_bytes: usize,
) -> std::result::Result<(), String> {
    validate_text(value, field, max_bytes)?;
    if value
        .chars()
        .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
    {
        return Err(format!(
            "{field} must not contain control characters other than newline, carriage return, or tab"
        ));
    }
    Ok(())
}

/// Validate that `expires_at == created_at + ttl_seconds` and that timestamps
/// are positive.
pub fn validate_time_window(
    created_at: i64,
    expires_at: i64,
    ttl_seconds: u64,
) -> std::result::Result<(), String> {
    if created_at <= 0 {
        return Err("created_at must be a positive Unix timestamp".to_string());
    }
    let expected = created_at
        .checked_add(ttl_seconds as i64)
        .ok_or_else(|| "expires_at overflows i64".to_string())?;
    if expires_at != expected {
        return Err(format!(
            "expires_at must equal created_at + ttl_seconds; expected {expected}, found {expires_at}"
        ));
    }
    Ok(())
}

/// Serialize a receipt to a JSON value with the `signature` field removed.
fn unsigned_value<T: Serialize>(value: &T) -> Value {
    let mut value = serde_json::to_value(value).expect("QAT Oracle receipt serializes to JSON");
    if let Some(object) = value.as_object_mut() {
        object.remove("signature");
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_ids_are_strict_and_random() {
        let id = new_request_id();
        assert!(is_valid_request_id(&id));
        assert_eq!(id.len(), 36);
        assert_ne!(id, new_request_id());
        assert!(validate_request_id("../escape").is_err());
        assert!(validate_request_id("req-abc").is_err());
        assert!(validate_request_id("req-ABCDEF0123456789abcdef0123456789").is_err());
        assert!(validate_request_id("req-0123456789abcdef0123456789abcdef").is_ok());
    }

    #[test]
    fn risk_and_decision_parse_canonically() {
        for risk in Risk::ALL {
            assert_eq!(risk.as_str().parse::<Risk>().unwrap(), risk);
        }
        assert_eq!("r2".parse::<Risk>().unwrap(), Risk::R2);
        assert!("R4".parse::<Risk>().is_err());
        assert_eq!("Approved".parse::<Decision>().unwrap(), Decision::Approved);
        assert!("maybe".parse::<Decision>().is_err());
    }

    #[test]
    fn digest_format_is_strict() {
        assert!(is_digest(&format!("sha256:{}", "a".repeat(64))));
        assert!(!is_digest(&format!("sha256:{}", "A".repeat(64))));
        assert!(!is_digest("sha256:abc"));
        assert!(!is_digest("md5:deadbeef"));
    }

    #[test]
    fn ttl_bounds_are_enforced() {
        assert!(validate_ttl(0).is_err());
        assert!(validate_ttl(1).is_ok());
        assert!(validate_ttl(MAX_TTL_SECONDS).is_ok());
        assert!(validate_ttl(MAX_TTL_SECONDS + 1).is_err());
    }
}
