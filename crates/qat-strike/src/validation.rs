//! Scope-bound validation plans for crash reproducers.
//!
//! A [`ValidationPlan`] describes how to re-execute a crash reproducer that
//! `qat-forge` reported, under the authority of an `exploit` capability for one
//! concrete target. It is a **test plan**: it never carries an exploit payload
//! or shell command. The plan is only produced after the capability engine
//! approves `exploit` for the target (see `crate::engine::StrikeEngine`), and
//! it records the exact authorization it was bound to so downstream executors
//! can re-check the token before every step.

use qat_core_lib::scope::{Authorization, ScopeTarget};
use serde::{Deserialize, Serialize};

use crate::error::StrikeError;
use crate::util::{blake3_hex, format_utc};

/// Operation name under which validation plans are authorized.
pub const VALIDATION_OPERATION: &str = "exploit";

/// One ordered, test-only step of a validation plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationStep {
    /// One-based position of the step.
    pub order: u32,
    /// Stable step identifier.
    pub id: String,
    /// What the operator or executor must do.
    pub description: String,
    /// Observable outcome that supports the step.
    pub expected: String,
    /// True when fresh scope authorization must be checked before the step.
    pub requires_authorization: bool,
}

/// A scope-bound, exploit-payload-free plan for validating a crash reproducer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationPlan {
    /// Deterministic plan identifier derived from the crash hash, target and
    /// authorizing token.
    pub plan_id: String,
    /// Lowercase crash hash reported by the forge.
    pub crash_hash: String,
    /// Concrete target the plan is bound to.
    pub target: ScopeTarget,
    /// The capability operation (`exploit`) the plan was authorized under.
    pub operation: String,
    /// The capability decision that binds the plan to a token and expiry.
    pub authorization: Authorization,
    /// Ordered test-only steps.
    pub steps: Vec<ValidationStep>,
    /// Hard constraints every executor must respect.
    pub constraints: Vec<String>,
    /// UTC timestamp (RFC 3339) at which the plan was produced.
    pub created_utc: String,
}

impl ValidationPlan {
    /// Build a validation plan from an already-issued authorization. Callers
    /// must obtain `authorization` from the capability engine for `exploit` on
    /// `target`; [`crate::StrikeEngine::validation_plan`] does this for them.
    pub fn build(
        crash_hash: &str,
        target: ScopeTarget,
        authorization: Authorization,
        now_us: i64,
    ) -> Result<Self, StrikeError> {
        if authorization.operation != VALIDATION_OPERATION {
            return Err(StrikeError::InvalidInput(format!(
                "validation plans require an `{VALIDATION_OPERATION}` authorization, got `{}`",
                authorization.operation
            )));
        }
        if authorization.target != target {
            return Err(StrikeError::InvalidInput(format!(
                "authorization target `{}` does not match validation target `{target}`",
                authorization.target
            )));
        }
        let crash_hash = normalize_crash_hash(crash_hash)?;
        let target_text = target.to_string();
        let token_id = &authorization.token_id;
        let expires_utc = format_utc(authorization.expires_at_us);
        let plan_digest = blake3_hex(
            format!(
                "qat-strike-validation|{crash_hash}|{target_text}|{token_id}|{}",
                authorization.expires_at_us
            )
            .as_bytes(),
        );
        let plan_id = format!("validation-{}", &plan_digest[..16]);

        let steps = vec![
            ValidationStep {
                order: 1,
                id: "scope-preflight".to_string(),
                description: format!(
                    "Re-check that capability token `{token_id}` still authorizes `{VALIDATION_OPERATION}` against `{target_text}` and has not been revoked or expired."
                ),
                expected: "The capability engine approves the operation at execution time.".to_string(),
                requires_authorization: true,
            },
            ValidationStep {
                order: 2,
                id: "reproduce".to_string(),
                description: format!(
                    "In an isolated sandbox, submit the recorded crash input referenced by crash hash `{crash_hash}` to the target's instrumented harness. No exploit payload is generated or embedded."
                ),
                expected: format!(
                    "The harness exits with the recorded fault signature and the captured evidence hashes to `{crash_hash}`."
                ),
                requires_authorization: true,
            },
            ValidationStep {
                order: 3,
                id: "capture".to_string(),
                description: "Capture raw stdout, stderr, exit code and UTC wall-clock time, and store the raw bytes under a SHA-256 digest in the evidence ledger.".to_string(),
                expected: "An evidence record exists with a SHA-256 digest, a UTC timestamp and the same crash hash.".to_string(),
                requires_authorization: false,
            },
            ValidationStep {
                order: 4,
                id: "minimize".to_string(),
                description: format!(
                    "Optionally minimize the reproducer while the fault signature remains `{crash_hash}`."
                ),
                expected: "The minimized input still reproduces the identical crash signature.".to_string(),
                requires_authorization: true,
            },
            ValidationStep {
                order: 5,
                id: "retest-after-patch".to_string(),
                description: "After a candidate patch is installed, rerun the identical reproducer against the same target and record the executed result.".to_string(),
                expected: "The reproducer no longer triggers a crash; mark Verified only when this rerun actually executed.".to_string(),
                requires_authorization: true,
            },
            ValidationStep {
                order: 6,
                id: "close".to_string(),
                description: "Close the validation as Verified, Failed or Inconclusive from the executed checks and attach the evidence digests.".to_string(),
                expected: "The final status is consistent with raw, timestamped evidence and never inferred from a source diff alone.".to_string(),
                requires_authorization: false,
            },
        ];

        let constraints = vec![
            "Test-only: this plan carries a crash reproducer reference and no exploit payload.".to_string(),
            format!("Target is restricted to `{target_text}`; do not contact hosts or processes outside this scope."),
            format!(
                "Authorization token `{token_id}` expires at {expires_utc}; stop immediately if it expires, is revoked, or the capability engine denies a re-check."
            ),
            "Abort on any redirect, DNS change, or resolved address that is not itself authorized for the operation.".to_string(),
            "Never claim Verified without an executed reproducer and a recorded evidence digest.".to_string(),
            "Redact credentials and secrets from captured output before persisting it.".to_string(),
        ];

        Ok(Self {
            plan_id,
            crash_hash,
            target,
            operation: VALIDATION_OPERATION.to_string(),
            authorization,
            steps,
            constraints,
            created_utc: format_utc(now_us),
        })
    }

    /// Ordered step ids, useful for compact event payloads.
    pub fn step_ids(&self) -> Vec<&str> {
        self.steps.iter().map(|step| step.id.as_str()).collect()
    }

    /// Serialize the plan as pretty JSON.
    pub fn to_json_pretty(&self) -> Result<String, StrikeError> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

/// Validate and normalize a crash hash (lowercase hexadecimal, 8..=128 chars).
pub fn normalize_crash_hash(raw: &str) -> Result<String, StrikeError> {
    let trimmed = raw.trim();
    if trimmed.len() < 8 || trimmed.len() > 128 {
        return Err(StrikeError::InvalidInput(format!(
            "crash hash must be 8..=128 hexadecimal characters, got {} characters",
            trimmed.len()
        )));
    }
    if !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(StrikeError::InvalidInput(
            "crash hash must be hexadecimal".to_string(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authorization() -> Authorization {
        let target = ScopeTarget::BinarySha256("a".repeat(64));
        Authorization {
            token_id: "token-abc".to_string(),
            operation: "exploit".to_string(),
            target,
            expires_at_us: 1_900_000_000_000_000,
        }
    }

    #[test]
    fn validation_plan_is_bound_and_payload_free() {
        let auth = authorization();
        let plan = ValidationPlan::build(&"DEADBEEF".repeat(8), auth.target.clone(), auth, 1)
            .expect("plan builds");
        assert_eq!(plan.operation, "exploit");
        assert_eq!(plan.crash_hash, "deadbeef".repeat(8));
        assert_eq!(plan.steps.len(), 6);
        assert!(plan.steps.iter().all(|step| !step.description.is_empty()));
        assert!(plan
            .constraints
            .iter()
            .any(|line| line.contains("no exploit payload")));
        let json = plan.to_json_pretty().expect("json");
        assert!(json.contains("reproduce"));
    }

    #[test]
    fn wrong_operation_or_hash_is_rejected() {
        let mut auth = authorization();
        auth.operation = "recon".to_string();
        assert!(
            ValidationPlan::build("deadbeef".repeat(8).as_str(), auth.target.clone(), auth, 1)
                .is_err()
        );

        let auth = authorization();
        assert!(ValidationPlan::build("not-hex!", auth.target.clone(), auth.clone(), 1).is_err());
        assert!(ValidationPlan::build("abc", auth.target.clone(), auth, 1).is_err());
    }
}
