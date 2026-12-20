//! Host-neutral, default-deny BPF-LSM policy evaluator.
//!
//! The evaluator is the Windows-safe decision surface for a compiled policy:
//! it answers "what would the policy do for this hook/syscall context?" while
//! [`PolicyDecision::enforced`] honestly reports whether the host can attach
//! kernel enforcement. On Windows the capability is
//! [`EnforcementCapability::Unsupported`], `backend` is `"advisory"` and
//! `enforced` is `false`; decisions are advisory only.
//!
//! # Decision order
//!
//! 1. An expired (or not-yet-valid) policy denies everything.
//! 2. Every rule on the same hook whose `syscall` and `Some` selectors all
//!    match the request is a candidate.
//! 3. If any candidate is [`BpfAction::DenyEperm`] the request is denied
//!    (the first such rule in canonical order is reported).
//! 4. Otherwise, if a candidate is [`BpfAction::Audit`], the request is allowed
//!    and audited.
//! 5. Otherwise the request is denied by **default** with no rule id: missing
//!    or unmatched evidence never implies allow.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::capability::{probe, EnforcementCapability};
use crate::policy::{BpfAction, BpfLsmPolicy, LsmHook, PolicyError};

/// A hook-level request context to evaluate against a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRequest {
    /// Hook the syscall would reach.
    pub hook: LsmHook,
    /// Syscall name, compared ASCII case-insensitively.
    pub syscall: String,
    /// Process name, if known.
    pub process: Option<String>,
    /// Path involved in the operation, if known.
    pub path: Option<String>,
    /// Executable SHA-256, if known.
    pub binary_sha256: Option<String>,
}

impl PolicyRequest {
    /// Start a request for `hook` and `syscall` with no optional evidence.
    pub fn new(hook: LsmHook, syscall: impl Into<String>) -> Self {
        Self {
            hook,
            syscall: syscall.into(),
            process: None,
            path: None,
            binary_sha256: None,
        }
    }

    /// Attach the process name evidence.
    pub fn process(mut self, process: impl Into<String>) -> Self {
        self.process = Some(process.into());
        self
    }

    /// Attach the path evidence.
    pub fn path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// Attach the executable SHA-256 evidence.
    pub fn binary_sha256(mut self, digest: impl Into<String>) -> Self {
        self.binary_sha256 = Some(digest.into());
        self
    }
}

/// Result of evaluating a [`PolicyRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDecision {
    /// Whether the policy allows the operation (advisory on non-Linux hosts).
    pub allowed: bool,
    /// Action the matching rule requests; default-deny reports `DenyEperm`.
    pub action: BpfAction,
    /// Matching rule id, or `None` for a default-deny / out-of-window denial.
    pub rule_id: Option<String>,
    /// Decision backend: `bpf-lsm`, `bpf-lsm-audit` or `advisory`.
    pub backend: String,
    /// True only when the host actually can enforce BPF-LSM (never on Windows).
    pub enforced: bool,
}

/// Errors from constructing an evaluator.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EvaluatorError {
    /// The policy failed validation or compilation.
    #[error(transparent)]
    Policy(#[from] PolicyError),
}

/// Default-deny policy evaluator bound to a compiled policy and a capability.
#[derive(Debug, Clone)]
pub struct PolicyEvaluator {
    policy: BpfLsmPolicy,
    capability: EnforcementCapability,
}

impl PolicyEvaluator {
    /// Compile `policy` and bind it to the host's probed capability.
    ///
    /// On Windows the probe always yields [`EnforcementCapability::Unsupported`].
    pub fn new(policy: BpfLsmPolicy) -> Result<Self, EvaluatorError> {
        Ok(Self {
            policy: policy.compile()?,
            capability: probe(),
        })
    }

    /// Compile `policy` and bind it to an explicit capability (used by tests
    /// and by the Linux loader to model `AuditOnly` / `Full`).
    pub fn with_capability(
        policy: BpfLsmPolicy,
        capability: EnforcementCapability,
    ) -> Result<Self, EvaluatorError> {
        Ok(Self {
            policy: policy.compile()?,
            capability,
        })
    }

    /// Parse a policy from JSON and bind it to the host capability.
    pub fn from_json(json: &str) -> Result<Self, EvaluatorError> {
        let policy = BpfLsmPolicy::from_json(json)?;
        Ok(Self {
            policy,
            capability: probe(),
        })
    }

    /// The compiled policy in use.
    pub fn policy(&self) -> &BpfLsmPolicy {
        &self.policy
    }

    /// The capability bound at construction time.
    pub fn capability(&self) -> EnforcementCapability {
        self.capability
    }

    /// Backend label placed in decisions: `advisory` unless a Linux BPF-LSM
    /// backend is actually available.
    pub fn backend(&self) -> &'static str {
        match self.capability {
            EnforcementCapability::Full => "bpf-lsm",
            EnforcementCapability::AuditOnly => "bpf-lsm-audit",
            EnforcementCapability::Disabled | EnforcementCapability::Unsupported => "advisory",
        }
    }

    /// Evaluate at the current wall clock.
    pub fn evaluate(&self, request: &PolicyRequest) -> PolicyDecision {
        self.evaluate_at(request, now_unix_us())
    }

    /// Evaluate deterministically at `now_us` (Unix microseconds).
    pub fn evaluate_at(&self, request: &PolicyRequest, now_us: i64) -> PolicyDecision {
        let backend = self.backend().to_string();
        let enforced = self.capability.enforced();
        let default_deny = PolicyDecision {
            allowed: false,
            action: BpfAction::DenyEperm,
            rule_id: None,
            backend: backend.clone(),
            enforced,
        };

        // Fail closed outside the policy validity window: an expired policy
        // cannot grant audit-only allows, and a future policy is not active.
        if !self.policy.is_active(now_us) {
            return default_deny;
        }

        let mut audit_rule: Option<String> = None;
        for rule in &self.policy.rules {
            if rule.hook != request.hook {
                continue;
            }
            if !rule.syscall.eq_ignore_ascii_case(request.syscall.trim()) {
                continue;
            }
            if !selector_matches(rule.process.as_deref(), request.process.as_deref(), false)
                || !path_selector_matches(rule.path_prefix.as_deref(), request.path.as_deref())
                || !selector_matches(
                    rule.binary_sha256.as_deref(),
                    request.binary_sha256.as_deref(),
                    true,
                )
            {
                continue;
            }
            match rule.action {
                BpfAction::DenyEperm => {
                    return PolicyDecision {
                        allowed: false,
                        action: BpfAction::DenyEperm,
                        rule_id: Some(rule.id.clone()),
                        backend,
                        enforced,
                    };
                }
                BpfAction::Audit => {
                    if audit_rule.is_none() {
                        audit_rule = Some(rule.id.clone());
                    }
                }
            }
        }

        match audit_rule {
            Some(rule_id) => PolicyDecision {
                allowed: true,
                action: BpfAction::Audit,
                rule_id: Some(rule_id),
                backend,
                enforced,
            },
            None => default_deny,
        }
    }
}

/// Compare an optional rule selector with optional request evidence.
///
/// A missing selector matches anything; a present selector requires the
/// request evidence to be present and equal. `insensitive` enables ASCII
/// case-insensitive comparison (used for SHA-256 hex, which is normalised
/// lower-case regardless of host) or process names on Windows.
fn selector_matches(rule: Option<&str>, request: Option<&str>, insensitive: bool) -> bool {
    let Some(expected) = rule else {
        return true;
    };
    let Some(actual) = request else {
        return false;
    };
    // SHA-256 hex is always compared case-insensitively (it is normalised to
    // lower-case anyway); other selectors are case-insensitive on Windows and
    // exact elsewhere.
    if insensitive || cfg!(windows) {
        expected.eq_ignore_ascii_case(actual.trim())
    } else {
        expected == actual.trim()
    }
}

/// Compare a path prefix selector against request path evidence.
///
/// Separators are normalised to `/`; on Windows the comparison is ASCII
/// case-insensitive (matching NTFS semantics for advisory evaluation).
fn path_selector_matches(rule: Option<&str>, request: Option<&str>) -> bool {
    let Some(prefix) = rule else {
        return true;
    };
    let Some(path) = request else {
        return false;
    };
    let prefix = prefix.replace('\\', "/");
    let path = path.replace('\\', "/");
    if cfg!(windows) {
        path.to_ascii_lowercase()
            .starts_with(&prefix.to_ascii_lowercase())
    } else {
        path.starts_with(&prefix)
    }
}

/// Current Unix time in microseconds.
pub fn now_unix_us() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_micros().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::BpfRule;

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn policy() -> BpfLsmPolicy {
        let rules = vec![
            BpfRule::new("deny-shadow", LsmHook::FileOpen, BpfAction::DenyEperm)
                .path_prefix("/etc/shadow")
                .process("curl"),
            BpfRule::new("audit-connect", LsmHook::SocketConnect, BpfAction::Audit)
                .process("curl")
                .binary_sha256(SHA),
            BpfRule::new("deny-kill", LsmHook::TaskKill, BpfAction::DenyEperm).process("curl"),
        ];
        BpfLsmPolicy::new(rules, 1, 0, Some(10_000_000))
            .compile()
            .expect("policy compiles")
    }

    #[test]
    fn default_deny_without_matching_rule() {
        let evaluator =
            PolicyEvaluator::with_capability(policy(), EnforcementCapability::Unsupported)
                .expect("evaluator");
        // Wrong path selector -> no rule matches -> default deny.
        let decision = evaluator.evaluate_at(
            &PolicyRequest::new(LsmHook::FileOpen, "openat")
                .process("curl")
                .path("/etc/passwd"),
            1_000,
        );
        assert!(!decision.allowed);
        assert_eq!(decision.action, BpfAction::DenyEperm);
        assert_eq!(decision.rule_id, None);
        assert_eq!(decision.backend, "advisory");
        assert!(!decision.enforced);

        // Unconfigured hook -> default deny as well.
        let decision = evaluator.evaluate_at(
            &PolicyRequest::new(LsmHook::BprmCheck, "execve").process("curl"),
            1_000,
        );
        assert!(!decision.allowed);
        assert_eq!(decision.rule_id, None);

        // Missing evidence for a selector never implies allow.
        let decision =
            evaluator.evaluate_at(&PolicyRequest::new(LsmHook::FileOpen, "openat"), 1_000);
        assert!(!decision.allowed);
    }

    #[test]
    fn matching_deny_rule_is_reported() {
        let evaluator =
            PolicyEvaluator::with_capability(policy(), EnforcementCapability::Unsupported)
                .expect("evaluator");
        let decision = evaluator.evaluate_at(
            &PolicyRequest::new(LsmHook::FileOpen, "openat")
                .process("curl")
                .path("/etc/shadow/../shadow"),
            1_000,
        );
        assert!(!decision.allowed);
        assert_eq!(decision.action, BpfAction::DenyEperm);
        assert_eq!(decision.rule_id.as_deref(), Some("deny-shadow"));
        assert!(!decision.enforced);

        let kill = evaluator.evaluate_at(
            &PolicyRequest::new(LsmHook::TaskKill, "kill").process("CURL"),
            1_000,
        );
        // Denied either way; on Windows the case-insensitive process selector
        // matches the rule, on Linux the unmatched request is blocked by the
        // default-deny fallback (rule_id is None).
        assert!(!kill.allowed);
        if cfg!(windows) {
            assert_eq!(kill.rule_id.as_deref(), Some("deny-kill"));
        } else {
            assert_eq!(kill.rule_id, None);
        }
    }

    #[test]
    fn audit_rule_allows_only_when_all_selectors_match() {
        let evaluator =
            PolicyEvaluator::with_capability(policy(), EnforcementCapability::Unsupported)
                .expect("evaluator");
        let matching = evaluator.evaluate_at(
            &PolicyRequest::new(LsmHook::SocketConnect, "connect")
                .process("curl")
                .binary_sha256(SHA),
            1_000,
        );
        assert!(matching.allowed, "audit rule allows when matched");
        assert_eq!(matching.action, BpfAction::Audit);
        assert_eq!(matching.rule_id.as_deref(), Some("audit-connect"));
        assert!(!matching.enforced);

        let missing_sha = evaluator.evaluate_at(
            &PolicyRequest::new(LsmHook::SocketConnect, "connect").process("curl"),
            1_000,
        );
        assert!(!missing_sha.allowed, "missing selector evidence is denied");

        let wrong_syscall = evaluator.evaluate_at(
            &PolicyRequest::new(LsmHook::SocketConnect, "bind")
                .process("curl")
                .binary_sha256(SHA),
            1_000,
        );
        assert!(!wrong_syscall.allowed);
    }

    #[test]
    fn deny_takes_precedence_over_audit() {
        let rules = vec![
            BpfRule::new("audit-connect", LsmHook::SocketConnect, BpfAction::Audit),
            BpfRule::new("deny-connect", LsmHook::SocketConnect, BpfAction::DenyEperm),
        ];
        let evaluator = PolicyEvaluator::with_capability(
            BpfLsmPolicy::new(rules, 1, 0, None).compile().unwrap(),
            EnforcementCapability::Unsupported,
        )
        .unwrap();
        let decision =
            evaluator.evaluate_at(&PolicyRequest::new(LsmHook::SocketConnect, "connect"), 1);
        assert!(!decision.allowed);
        assert_eq!(decision.action, BpfAction::DenyEperm);
        assert_eq!(decision.rule_id.as_deref(), Some("deny-connect"));
    }

    #[test]
    fn expired_and_future_policies_fail_closed() {
        let evaluator =
            PolicyEvaluator::with_capability(policy(), EnforcementCapability::Unsupported)
                .expect("evaluator");
        let request = PolicyRequest::new(LsmHook::SocketConnect, "connect")
            .process("curl")
            .binary_sha256(SHA);

        let expired = evaluator.evaluate_at(&request, 10_000_000);
        assert!(!expired.allowed);
        assert_eq!(expired.rule_id, None);

        let future = PolicyEvaluator::with_capability(
            BpfLsmPolicy::new(
                vec![BpfRule::new("audit", LsmHook::FileOpen, BpfAction::Audit)],
                1,
                5_000,
                None,
            )
            .compile()
            .unwrap(),
            EnforcementCapability::Unsupported,
        )
        .unwrap();
        let decision = future.evaluate_at(&PolicyRequest::new(LsmHook::FileOpen, "openat"), 4_999);
        assert!(!decision.allowed);
    }

    #[test]
    fn capability_gates_enforced_flag_and_backend() {
        let audit =
            PolicyEvaluator::with_capability(policy(), EnforcementCapability::AuditOnly).unwrap();
        let decision = audit.evaluate_at(
            &PolicyRequest::new(LsmHook::TaskKill, "kill").process("curl"),
            1,
        );
        assert!(!decision.enforced);
        assert_eq!(decision.backend, "bpf-lsm-audit");

        let full = PolicyEvaluator::with_capability(policy(), EnforcementCapability::Full).unwrap();
        let decision = full.evaluate_at(
            &PolicyRequest::new(LsmHook::TaskKill, "kill").process("curl"),
            1,
        );
        assert!(decision.enforced);
        assert_eq!(decision.backend, "bpf-lsm");

        let disabled =
            PolicyEvaluator::with_capability(policy(), EnforcementCapability::Disabled).unwrap();
        let decision = disabled.evaluate_at(
            &PolicyRequest::new(LsmHook::TaskKill, "kill").process("curl"),
            1,
        );
        assert!(!decision.enforced);
        assert_eq!(decision.backend, "advisory");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn host_evaluator_on_non_linux_is_advisory_only() {
        let evaluator = PolicyEvaluator::new(policy()).expect("evaluator");
        assert_eq!(evaluator.capability(), EnforcementCapability::Unsupported);
        let decision = evaluator.evaluate_at(
            &PolicyRequest::new(LsmHook::SocketConnect, "connect")
                .process("curl")
                .binary_sha256(SHA),
            1_000,
        );
        assert!(decision.allowed);
        assert!(!decision.enforced);
        assert_eq!(decision.backend, "advisory");
    }
}
