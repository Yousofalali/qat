//! High-level Oracle operations shared by the CLI and MCP server.
//!
//! The operator's signing key is only used by [`respond_request`] (exposed via
//! the CLI `respond` command). The MCP server never signs decisions; it can
//! only create requests and read/verify receipts.

use std::path::Path;

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::error::{OracleError, Result};
use crate::keys::key_matches_hex;
use crate::model::{
    build_request, build_response, format_unix, new_request_id, Decision, Escalation,
    OperatorStatement, Request, Response,
};
use crate::store::{load_receipt_files, OracleHome};
use crate::verify::{
    verify_receipt, verify_request_only, Issue, KeyPins, VerificationReport, ISSUE_REQUEST_EXPIRED,
};

/// Disclaimer attached to status / get-decision results.
pub const STATUS_DISCLAIMER: &str = "`final: true` means a valid operator decision is recorded \
and the request is still inside its answer window at `checked_at`; `approved: true` additionally \
means the decision was `approved`. Proceed only when `final` and `approved` are both true. Pending, \
expired, and invalid results are not approval. This is a local single-operator Ed25519 signature: \
it does not prove the operator is human, competent, authorized, independent, or uncompromised, and \
it does not prove the action is safe. A signed human decision is not proof of competence. Receipts \
are bearer evidence, not single-use tokens; this Oracle does not enforce whether an action is \
performed once or repeatedly.";

/// Create, sign, and durably store an escalation request. Returns the signed
/// request after it has been written to `<home>/oracle/requests/`.
pub fn create_request(home: &OracleHome, escalation: Escalation, now: i64) -> Result<Request> {
    let service_key = home.load_service_key()?;
    for _ in 0..8 {
        let request_id = new_request_id();
        let request = build_request(&request_id, &escalation, now, &service_key)?;
        match home.save_request(&request) {
            Ok(_) => return Ok(request),
            Err(OracleError::AlreadyExists { .. }) => continue,
            Err(error) => return Err(error),
        }
    }
    Err(OracleError::InvalidArgument(
        "could not allocate a unique request id after 8 attempts".to_string(),
    ))
}

/// Verify a request, enforce the TTL window and key separation, sign the
/// operator's final decision, and durably store the response.
///
/// * `trusted_service_key` is the verifier pin used for the incoming request.
///   The request's embedded service key and signature must match it.
/// * `now` is the operator's wall-clock time; the request must satisfy
///   `created_at <= now < expires_at`.
/// * A response is written at most once per request. If a response file
///   already exists, this returns [`OracleError::ResponseExists`].
/// * The operator key must be distinct from the trusted request-service key.
pub fn respond_request(
    home: &OracleHome,
    request: &Request,
    statement: &OperatorStatement,
    trusted_service_key: &VerifyingKey,
    now: i64,
) -> Result<Response> {
    request
        .validate_shape()
        .map_err(OracleError::InvalidRequest)?;
    if !key_matches_hex(&request.service_key, trusted_service_key) {
        return Err(OracleError::InvalidRequest(
            "request service_key does not match the trusted request-service key".to_string(),
        ));
    }
    request.verify_signature().map_err(|error| {
        OracleError::InvalidRequest(format!(
            "request signature does not verify with the trusted request-service key: {error}"
        ))
    })?;
    if now < request.created_at {
        return Err(OracleError::RequestNotYetValid {
            created_at: request.created_at,
            now,
        });
    }
    if now >= request.expires_at {
        return Err(OracleError::RequestExpired {
            expires_at: request.expires_at,
            now,
        });
    }
    let response_path = home.response_path(&request.request_id)?;
    if response_path.exists() {
        return Err(OracleError::ResponseExists(request.request_id.clone()));
    }

    let operator_key = home.load_operator_key()?;
    if operator_key.verifying_key().to_bytes() == trusted_service_key.to_bytes() {
        return Err(OracleError::InvalidArgument(
            "operator key must be distinct from the request-service key; refusing to sign with one key in both roles"
                .to_string(),
        ));
    }
    // If the operator home publishes a `.pub` file, it must agree with the
    // signing key. Signing under a key that the home's own pin rejects would
    // produce a decision nobody using that home can verify.
    let pinned_operator = home.operator_public_key()?;
    if pinned_operator.to_bytes() != operator_key.verifying_key().to_bytes() {
        return Err(OracleError::InvalidKey(format!(
            "{} does not match the operator private key; refusing to sign a decision under a mismatched pin",
            home.operator_pub_path().display()
        )));
    }
    let response = build_response(request, statement, now, &operator_key)?;
    home.save_response(&response)?;
    Ok(response)
}

/// Current status of a request, evaluated at `checked_at`, using the Oracle
/// home's pinned service and operator public keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReport {
    /// Request identifier.
    pub request_id: String,
    /// `pending`, `expired`, `decided`, or `invalid`.
    pub status: String,
    /// True only for a verified decision whose request window is still open at
    /// `checked_at`.
    #[serde(rename = "final")]
    pub final_: bool,
    /// True only when `final` is true and the verified decision is `approved`.
    pub approved: bool,
    /// True when `checked_at >= expires_at`.
    pub expired: bool,
    /// Unix seconds at which status was evaluated.
    pub checked_at: i64,
    /// RFC 3339 rendering of `checked_at`.
    pub checked_at_iso: String,
    /// Requester-declared risk level.
    pub risk: String,
    /// The question shown to the operator.
    pub question: String,
    /// Digest of the proposed action.
    pub action_digest: String,
    /// Digest of the context.
    pub context_digest: String,
    /// Unix seconds the request was signed.
    pub created_at: i64,
    /// Unix seconds the request expires.
    pub expires_at: i64,
    /// RFC 3339 rendering of `expires_at`.
    pub expires_at_iso: String,
    /// Authentic decision, if one exists (`approved` / `denied`). Shown for an
    /// authentic decision even after the request window closes, but then
    /// `final` is false. Hidden for invalid receipts.
    pub decision: Option<String>,
    /// Operator name from an authentic response.
    pub operator_name: Option<String>,
    /// Operator role from an authentic response.
    pub operator_role: Option<String>,
    /// Operator reason from an authentic response.
    pub reason: Option<String>,
    /// Signed decision time from an authentic response.
    pub decided_at: Option<i64>,
    /// The complete request receipt.
    pub request: Request,
    /// The complete response receipt when it is authentic (even if the request
    /// has since expired); `None` when pending, expired without a response, or
    /// invalid.
    pub response: Option<Response>,
    /// Full verification report at `checked_at`.
    pub verification: VerificationReport,
    /// Failed checks (same as `verification.issues`).
    pub issues: Vec<Issue>,
    /// Honest scope of `final` / `approved`.
    pub disclaimer: String,
}

/// Evaluate and verify the status of a request.
///
/// Status meanings:
///
/// * `pending` — authentic request, no response yet, request window open.
/// * `expired` — request window closed at `checked_at`; an authentic decision
///   may still be shown with `final: false`, or there may be no response.
/// * `decided` — authentic operator decision, request window still open;
///   `final: true`.
/// * `invalid` — a check other than current-time expiry failed (wrong pinned
///   key, bad signature, tampering, decision outside the TTL window, etc.).
///   Decision fields are hidden.
pub fn status_report(home: &OracleHome, request_id: &str, checked_at: i64) -> Result<StatusReport> {
    let pins = KeyPins::Pinned(home.pinned_keys()?);
    status_report_with_pins(home, request_id, &pins, checked_at)
}

/// Like [`status_report`], but verifies against explicit pins. The MCP server
/// uses the pins loaded at startup so its status and verification results stay
/// consistent for the lifetime of the process.
pub fn status_report_with_pins(
    home: &OracleHome,
    request_id: &str,
    pins: &KeyPins,
    checked_at: i64,
) -> Result<StatusReport> {
    let request = home.load_request(request_id)?;
    let response = home.load_response(request_id)?;
    let verification = match &response {
        Some(response) => verify_receipt(&request, response, pins, checked_at),
        None => verify_request_only(&request, pins, checked_at),
    };
    let hard_failure = verification
        .issues
        .iter()
        .any(|issue| issue.code != ISSUE_REQUEST_EXPIRED);
    let authentic = response.is_some() && !hard_failure;
    let status = if hard_failure {
        "invalid"
    } else if verification.expired {
        "expired"
    } else if authentic {
        "decided"
    } else {
        "pending"
    };
    let final_ = status == "decided";
    let decision = if authentic {
        response
            .as_ref()
            .map(|response| response.decision.as_str().to_string())
    } else {
        None
    };
    let approved = final_ && decision.as_deref() == Some(Decision::Approved.as_str());
    let response_out = if authentic { response } else { None };

    Ok(StatusReport {
        request_id: request.request_id.clone(),
        status: status.to_string(),
        final_,
        approved,
        expired: verification.expired,
        checked_at,
        checked_at_iso: format_unix(checked_at),
        risk: request.risk.as_str().to_string(),
        question: request.question.clone(),
        action_digest: request.action_digest.clone(),
        context_digest: request.context_digest.clone(),
        created_at: request.created_at,
        expires_at: request.expires_at,
        expires_at_iso: format_unix(request.expires_at),
        decision,
        operator_name: response_out.as_ref().map(|r| r.operator_name.clone()),
        operator_role: response_out.as_ref().map(|r| r.operator_role.clone()),
        reason: response_out.as_ref().map(|r| r.reason.clone()),
        decided_at: response_out.as_ref().map(|r| r.decided_at),
        request,
        response: response_out,
        issues: verification.issues.clone(),
        verification,
        disclaimer: STATUS_DISCLAIMER.to_string(),
    })
}

/// Verify a stored request/response pair by request id using explicit pins.
///
/// Returns [`OracleError::ResponseNotFound`] if no operator response exists.
pub fn verify_stored(
    home: &OracleHome,
    request_id: &str,
    pins: &KeyPins,
    checked_at: i64,
) -> Result<VerificationReport> {
    let request = home.load_request(request_id)?;
    let Some(response) = home.load_response(request_id)? else {
        return Err(OracleError::ResponseNotFound(request_id.to_string()));
    };
    Ok(verify_receipt(&request, &response, pins, checked_at))
}

/// Verify a request/response pair loaded from explicit files, using `pins` and
/// `checked_at`. This is fully offline: no home, keys directory, or network is
/// consulted.
pub fn verify_files(
    request_path: &Path,
    response_path: &Path,
    pins: &KeyPins,
    checked_at: i64,
) -> Result<VerificationReport> {
    let pair = load_receipt_files(request_path, response_path)?;
    Ok(verify_receipt(
        &pair.request,
        &pair.response,
        pins,
        checked_at,
    ))
}
