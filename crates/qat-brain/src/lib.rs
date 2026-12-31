//! `qat-brain` — the deterministic **T0** decision core of PROJECT QAT.
//!
//! T0 is a symbolic policy engine: no model, no network, no API key, no
//! filesystem state and no clock. Given the same request it returns the same
//! decision bytes and the same BLAKE3 `decision_hash` on every host and every
//! run. The decision is a pure function of the request below.
//!
//! Higher tiers (T1 local model, T2 cloud escalation) are **not** part of this
//! crate. `tier` is always `"T0"`.
//!
//! # Request schema
//!
//! ```json
//! {
//!   "action": "recon",
//!   "target": "127.0.0.1",
//!   "scope": {
//!     "allowed_cidrs": ["127.0.0.1/32"],
//!     "allowed_domains": ["localhost"],
//!     "allowed_operations": ["recon"]
//!   },
//!   "evidence": "observed",
//!   "risk": "low",
//!   "operator_decision": true,
//!   "attributes": {"note": "optional, opaque context"},
//!   "evidence_refs": ["ledger:9f2c..."]
//! }
//! ```
//!
//! * `action` — operation name. ASCII case-insensitive, trimmed, 1..=128
//!   characters from `[a-z0-9_.:/-]` after lowercasing. Missing/empty is a
//!   deny. `recon`, `read`, `observe`, `inspect`, `list`, `query` and
//!   `status` are the only operations T0 may auto-allow. `delete`, `execute`,
//!   `write`, `exploit`, `credential_access` and similar names are
//!   *destructive*; every other name is *unclassified*. Both classes are
//!   never auto-allowed and land in `review`.
//! * `target` — an IPv4/IPv6 address, an IPv4/IPv6 CIDR, or an ASCII domain
//!   name. Domains are lowercased and a trailing dot is stripped. Targets are
//!   matched as written: T0 never performs DNS resolution, so an IP target is
//!   only covered by `allowed_cidrs` and a domain target only by
//!   `allowed_domains`.
//! * `scope` — the inline grant set: `allowed_cidrs`, `allowed_domains` and
//!   `allowed_operations`. Missing or `null` is a deny. A grant entry is a
//!   host address or CIDR (`allowed_cidrs`), an exact domain or a leading
//!   `*.` wildcard (`allowed_domains`), or an operation name or `*`
//!   (`allowed_operations`). Invalid grants fail the whole request closed.
//!   **Trust boundary:** `scope` is supplied inline; it is not signed and
//!   not verified against `qat-scope` tokens. Authenticating the scope is the
//!   caller's job.
//! * `evidence` — `"observed"`, `"inferred"`, or `null`/missing. Only
//!   `observed` satisfies the allow gate; `inferred` and absent evidence
//!   produce `review`.
//! * `risk` — `"low"`, `"medium"`, `"high"`, or `null`/missing. Only an
//!   explicit `low` or `medium` satisfies the allow gate; `high` and absent
//!   risk produce `review`.
//! * `operator_decision` — `true`, `false`, or `null`/missing. `false` is an
//!   explicit veto and always denies. `true` is recorded as approval; it
//!   never turns a destructive/unclassified operation or a high-risk action
//!   into `allow`.
//! * `attributes` — optional JSON object of advisory context. Reserved
//!   boolean flags `destructive`, `credential_access`, `privilege_escalation`,
//!   `data_exfiltration` and `requires_review` must be `true` to route the
//!   request to `review`. Other attributes are accepted and ignored by T0.
//! * `evidence_refs` — optional array of strings, echoed verbatim in the
//!   decision and covered by the hash. Empty or control-bearing entries deny.
//!
//! Unknown fields are rejected (a typo must not silently weaken a request).
//! Wrong JSON types are rejected as malformed input. Well-formed JSON that is
//! semantically invalid (bad target, bad grant, unknown evidence or risk
//! value, empty action, ...) produces a `deny` decision with an explicit
//! reason.
//!
//! # Verdicts and gate order
//!
//! Verdict precedence is `deny` > `review` > `allow`. `deny` means a blocking
//! rule fired; `review` means every blocking rule passed but a gate that T0
//! never auto-approves fired; `allow` means every gate passed. Gates, in the
//! order their reasons appear:
//!
//! 1. `evidence_refs` validity; `action` and `target` validity.
//! 2. Scope: grants are validated; the operation must match
//!    `allowed_operations` (exact or `*`); the target must be covered by the
//!    matching grant list. Missing/empty scope is an explicit default-deny.
//! 3. Operation class: only the read-only allowlist can be auto-allowed.
//! 4. `operator_decision`: `false` denies; `true` is recorded approval only.
//! 5. Evidence: only `observed` satisfies the gate.
//! 6. Risk: only `low` and `medium` satisfy the gate.
//! 7. Reserved attribute review flags.
//!
//! # Decision and hash
//!
//! The emitted object has exactly six fields: `tier`, `verdict`, `reasons`,
//! `evidence_refs`, `policy_version`, `decision_hash`.
//!
//! `decision_hash` is the lowercase hex BLAKE3-256 digest of the canonical
//! JSON of the decision object **without** `decision_hash` — i.e. the five
//! fields `tier`, `verdict`, `reasons`, `evidence_refs`, `policy_version`.
//! Canonical JSON means UTF-8, compact, object keys sorted by Unicode code
//! point at every level, arrays in order, and standard JSON string escapes
//! (see [`canonical_json`]). The hash is self-verifying from the printed
//! decision alone via [`Decision::hash_is_valid`]; the reasons narrate the
//! normalized action, target, evidence, risk and operator input on which the
//! verdict rests.
//!
//! [`policy_version`](Decision::policy_version) is `qat-brain.t0/<crate
//! version>` and is part of the hash. Any rule, matching or canonicalization
//! change must bump it.
//!
//! # CLI
//!
//! `qat brain decide --input <path|-> [--json]` prints exactly one compact
//! JSON object. Exit codes: `0` allow or review, `3` deny, `1` unreadable or
//! malformed input, `2` CLI usage error. See the crate README for the full
//! policy table and fixtures.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Decision tier emitted by this crate. Always `"T0"`; T1/T2 do not exist here.
pub const TIER: &str = "T0";

/// Version of the T0 rule set, matching and canonicalization.
///
/// It is part of every decision and every `decision_hash`; bump the crate
/// version whenever a rule, match or canonicalization semantics change.
/// Revision of the T0 rule/matching policy, **not** the crate release version.
/// The policy rules are unchanged between QAT 1.0.0 and 1.1.0, so the decision
/// hashes stay stable across the release-version bump. Bump this deliberately
/// (and regenerate the golden fixtures) whenever a rule, matching rule, reason
/// string or hash preimage changes.
pub const POLICY_VERSION: &str = "qat-brain.t0/1.0.0";

/// Operations that T0 may auto-allow when every other gate passes.
pub const READ_ONLY_OPERATIONS: &[&str] = &[
    "recon", "read", "observe", "inspect", "list", "query", "status",
];

/// Operations classified as destructive/mutating. They never auto-allow.
pub const DESTRUCTIVE_OPERATIONS: &[&str] = &[
    "write",
    "modify",
    "update",
    "delete",
    "destroy",
    "execute",
    "exec",
    "run",
    "exploit",
    "credential_access",
    "credential-access",
    "credentials",
    "exfiltrate",
    "exfiltration",
    "exfil",
    "escalate",
    "privilege_escalation",
    "privilege-escalation",
    "install",
    "deploy",
    "disable",
    "kill",
];

/// Reserved boolean attributes that route an otherwise allowable request to review.
pub const ATTRIBUTE_REVIEW_FLAGS: &[(&str, &str)] = &[
    ("destructive", "declares a destructive action"),
    ("credential_access", "declares credential access"),
    ("privilege_escalation", "declares privilege escalation"),
    ("data_exfiltration", "declares data exfiltration"),
    ("requires_review", "explicitly requests human review"),
];

/// Errors that prevent a decision from being produced.
///
/// Policy failures are **not** errors: they are `deny` decisions with reasons.
/// Only malformed request JSON (including unknown fields and wrong types)
/// fails here.
#[derive(Debug, thiserror::Error)]
pub enum BrainError {
    /// The input was not a valid decision request document.
    #[error("invalid decision request JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// The top-level JSON value was not an object (structs can otherwise be
    /// deserialized from arrays, which must not become an empty request).
    #[error("invalid decision request JSON: top-level value must be an object")]
    NotAnObject,
}

/// The three verdicts a T0 decision can carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// Every gate passed; the action is in scope and low/medium risk with
    /// observed evidence and is read-only.
    Allow,
    /// A blocking gate fired (default-deny, scope mismatch, operator veto,
    /// invalid request semantics, ...).
    Deny,
    /// No blocking gate fired, but a gate T0 never auto-approves fired
    /// (destructive/unclassified operation, high/unknown risk, non-observed
    /// evidence, reserved attribute flag).
    Review,
}

impl Verdict {
    /// All verdicts in canonical order.
    pub const ALL: [Verdict; 3] = [Verdict::Allow, Verdict::Deny, Verdict::Review];

    /// Lowercase wire name (`"allow"`, `"deny"`, `"review"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Deny => "deny",
            Verdict::Review => "review",
        }
    }

    /// Process exit code used by `qat brain decide`: 0 for allow/review, 3 for deny.
    pub fn exit_code(self) -> i32 {
        match self {
            Verdict::Allow | Verdict::Review => 0,
            Verdict::Deny => 3,
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Inline scope grants supplied with a request.
///
/// `scope` is **not** authenticated by this crate: the caller must establish
/// that these grants are the operator's. Missing lists default to empty.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeRequest {
    /// Host addresses or CIDRs that IP/CIDR targets must be covered by.
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    /// Exact domains or leading `*.` wildcards that domain targets must match.
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// Operation names (or `*`) that the action must match.
    #[serde(default)]
    pub allowed_operations: Vec<String>,
}

/// One T0 decision request.
///
/// Every field is optional at the JSON layer so missing values fail closed
/// (missing scope/action/target deny; missing evidence/risk review). Unknown
/// fields and wrong types are rejected.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionRequest {
    /// Operation to authorize, e.g. `recon`, `read`, `delete`, `execute`.
    #[serde(default)]
    pub action: Option<String>,
    /// Target: IP address, CIDR, or domain name. No DNS resolution is done.
    #[serde(default)]
    pub target: Option<String>,
    /// Inline grant set. Missing or `null` is an explicit default-deny.
    #[serde(default)]
    pub scope: Option<ScopeRequest>,
    /// `"observed"`, `"inferred"`, or `null`/missing.
    #[serde(default)]
    pub evidence: Option<String>,
    /// `"low"`, `"medium"`, `"high"`, or `null`/missing.
    #[serde(default)]
    pub risk: Option<String>,
    /// `true` records operator approval; `false` is an explicit veto.
    #[serde(default)]
    pub operator_decision: Option<bool>,
    /// Advisory context; only the reserved boolean flags affect the verdict.
    #[serde(default)]
    pub attributes: BTreeMap<String, Value>,
    /// Opaque evidence references, echoed in the decision and covered by the hash.
    #[serde(default)]
    pub evidence_refs: Vec<String>,
}

/// The decision returned by [`decide`].
///
/// Field order is the wire order: `tier`, `verdict`, `reasons`,
/// `evidence_refs`, `policy_version`, `decision_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// Always [`TIER`] (`"T0"`).
    pub tier: String,
    /// `allow`, `deny`, or `review`.
    pub verdict: Verdict,
    /// Human-readable reasons in fixed gate order. Always non-empty.
    pub reasons: Vec<String>,
    /// Evidence references echoed verbatim from the request (default empty).
    pub evidence_refs: Vec<String>,
    /// Version of the rule set, matching and canonicalization.
    pub policy_version: String,
    /// Lowercase hex BLAKE3-256 of the canonical decision preimage.
    pub decision_hash: String,
}

impl Decision {
    /// Recompute the decision hash from the five hashed fields.
    pub fn compute_hash(&self) -> String {
        let preimage = decision_preimage(
            &self.tier,
            self.verdict,
            &self.reasons,
            &self.evidence_refs,
            &self.policy_version,
        );
        blake3::hash(preimage.as_bytes()).to_hex().to_string()
    }

    /// Verify `decision_hash` against the rest of the decision.
    pub fn hash_is_valid(&self) -> bool {
        self.decision_hash == self.compute_hash()
    }
}

/// Canonical JSON used for hashing: UTF-8, compact, object keys sorted by
/// Unicode code point at every level, arrays in order, standard JSON escapes.
///
/// This is byte-for-byte the representation whose BLAKE3 digest is stored in
/// [`Decision::decision_hash`] (over the five hashed decision fields).
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(&number.to_string()),
        Value::String(text) => write_json_string(text, out),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|left, right| left.0.cmp(right.0));
            out.push('{');
            for (index, (key, item)) in entries.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_json_string(key, out);
                out.push(':');
                write_canonical(item, out);
            }
            out.push('}');
        }
    }
}

fn write_json_string(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            control if (control as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

/// Canonical JSON preimage of a decision (the five fields covered by the hash).
pub fn decision_preimage(
    tier: &str,
    verdict: Verdict,
    reasons: &[String],
    evidence_refs: &[String],
    policy_version: &str,
) -> String {
    let value = serde_json::json!({
        "tier": tier,
        "verdict": verdict.as_str(),
        "reasons": reasons,
        "evidence_refs": evidence_refs,
        "policy_version": policy_version,
    });
    canonical_json(&value)
}

/// Parse a request JSON document and decide it.
///
/// # Errors
///
/// Returns [`BrainError::Json`] when the document is not valid JSON or does
/// not match the request schema (unknown fields, wrong types). Semantic
/// problems such as a bad target, bad grant or empty action are `deny`
/// decisions, not errors.
pub fn decide_json(input: &str) -> Result<Decision, BrainError> {
    let value: Value = serde_json::from_str(input)?;
    if !value.is_object() {
        return Err(BrainError::NotAnObject);
    }
    let request: DecisionRequest = serde_json::from_value(value)?;
    Ok(decide(&request))
}

/// Decide a parsed request. Pure, deterministic and allocation-only.
pub fn decide(request: &DecisionRequest) -> Decision {
    let mut reasons: Vec<String> = Vec::new();
    let mut deny = false;
    let mut review = false;

    // 0. Evidence references are echoed verbatim; refuse empty/control entries.
    for (index, reference) in request.evidence_refs.iter().enumerate() {
        if reference.trim().is_empty() || reference.chars().any(char::is_control) {
            deny = true;
            reasons.push(format!(
                "invalid: evidence_refs[{index}] is empty or contains control characters; T0 fails closed"
            ));
        }
    }

    // 1. Normalize the action and classify the target. Errors fail closed.
    let action = match normalize_action(request.action.as_deref()) {
        Ok(Some(action)) => Some(action),
        Ok(None) => {
            deny = true;
            reasons.push(
                "invalid: action is missing or empty; T0 fails closed and never allows an unscoped or unnamed action".to_string(),
            );
            None
        }
        Err(error) => {
            deny = true;
            reasons.push(format!("invalid: {error}; T0 fails closed"));
            None
        }
    };

    let target = match classify_target(request.target.as_deref()) {
        Ok(target) => Some(target),
        Err(error) => {
            deny = true;
            reasons.push(format!("invalid: {error}; T0 fails closed"));
            None
        }
    };

    // 2. Scope: default-deny, grant validation and exact coverage.
    match &request.scope {
        None => {
            deny = true;
            reasons.push(
                "default-deny: no scope was supplied (scope is missing or null); T0 never allows an unscoped action".to_string(),
            );
        }
        Some(scope) => {
            let parsed = parse_scope(scope);
            for invalid in &parsed.invalid {
                deny = true;
                reasons.push(invalid.clone());
            }

            if parsed.raw_operation_count == 0 {
                deny = true;
                reasons.push(
                    "default-deny: scope.allowed_operations is empty, so no operation is permitted"
                        .to_string(),
                );
            } else if let Some(action) = &action {
                match parsed
                    .operations
                    .iter()
                    .find(|grant| grant.as_str() == "*" || grant.as_str() == action.as_str())
                {
                    Some(grant) => reasons.push(format!(
                        "scope: operation '{action}' matched scope.allowed_operations entry '{grant}'"
                    )),
                    None => {
                        deny = true;
                        reasons.push(format!(
                            "scope: operation '{action}' is not in scope.allowed_operations [{}]",
                            summarize(&parsed.operations)
                        ));
                    }
                }
            }

            if parsed.raw_cidr_count == 0 && parsed.raw_domain_count == 0 {
                deny = true;
                reasons.push(
                    "default-deny: scope grants no targets (allowed_cidrs and allowed_domains are both empty)".to_string(),
                );
            } else if let Some(target) = &target {
                match target {
                    Target::Ip(ip) => {
                        if parsed.raw_cidr_count == 0 {
                            deny = true;
                            reasons.push(format!(
                                "scope: target '{ip}' is an IP address, but scope.allowed_cidrs is empty; T0 performs no DNS resolution, so allowed_domains cannot authorize an IP target"
                            ));
                        } else if let Some(grant) =
                            parsed.cidrs.iter().find(|grant| grant.contains(ip))
                        {
                            reasons.push(format!(
                                "scope: target '{ip}' is covered by scope.allowed_cidrs entry '{grant}'"
                            ));
                        } else {
                            deny = true;
                            reasons.push(format!(
                                "scope: target '{ip}' is not covered by scope.allowed_cidrs [{}]",
                                summarize_cidrs(&parsed.cidrs)
                            ));
                        }
                    }
                    Target::Cidr(network) => {
                        if parsed.raw_cidr_count == 0 {
                            deny = true;
                            reasons.push(format!(
                                "scope: target '{network}' is a CIDR, but scope.allowed_cidrs is empty; T0 performs no DNS resolution, so allowed_domains cannot authorize a CIDR target"
                            ));
                        } else if let Some(grant) =
                            parsed.cidrs.iter().find(|grant| grant.contains(network))
                        {
                            reasons.push(format!(
                                "scope: target '{network}' is wholly contained in scope.allowed_cidrs entry '{grant}'"
                            ));
                        } else {
                            deny = true;
                            reasons.push(format!(
                                "scope: target '{network}' is not wholly contained in any scope.allowed_cidrs entry [{}]",
                                summarize_cidrs(&parsed.cidrs)
                            ));
                        }
                    }
                    Target::Domain(domain) => {
                        if parsed.raw_domain_count == 0 {
                            deny = true;
                            reasons.push(format!(
                                "scope: target '{domain}' is a domain, but scope.allowed_domains is empty; T0 performs no DNS resolution, so allowed_cidrs cannot authorize a domain target"
                            ));
                        } else if let Some(grant) = parsed
                            .domains
                            .iter()
                            .find(|grant| domain_matches(domain, grant))
                        {
                            reasons.push(format!(
                                "scope: target '{domain}' matched scope.allowed_domains entry '{grant}'"
                            ));
                        } else {
                            deny = true;
                            reasons.push(format!(
                                "scope: target '{domain}' is not covered by scope.allowed_domains [{}]",
                                summarize(&parsed.domains)
                            ));
                        }
                    }
                }
            }
        }
    }

    // 3. Operation class: only the explicit read-only allowlist can auto-allow.
    let mut non_read_only = false;
    if let Some(action) = &action {
        if READ_ONLY_OPERATIONS.contains(&action.as_str()) {
            reasons.push(format!(
                "operation: '{action}' is read-only (T0 class 'read_only') and may be auto-allowed when every other gate passes"
            ));
        } else if DESTRUCTIVE_OPERATIONS.contains(&action.as_str()) {
            review = true;
            non_read_only = true;
            reasons.push(format!(
                "operation: '{action}' is classified 'destructive' — destructive or mutating operations are never auto-allowed by T0 and require review"
            ));
        } else {
            review = true;
            non_read_only = true;
            reasons.push(format!(
                "operation: '{action}' is not a known read-only T0 operation (class 'unclassified') — unknown operations are never auto-allowed and require review"
            ));
        }
    }

    // 4. Operator decision: false is a veto; true is recorded approval only.
    match request.operator_decision {
        Some(false) => {
            deny = true;
            reasons.push(
                "operator: operator_decision is false — explicit operator veto blocks the action"
                    .to_string(),
            );
        }
        Some(true) => {
            reasons.push(
                "operator: operator_decision is true — explicit operator approval recorded"
                    .to_string(),
            );
            if non_read_only {
                reasons.push(
                    "operator: operator_decision=true does not change the T0 rule that destructive or unclassified operations are never auto-allowed".to_string(),
                );
            }
        }
        None => {}
    }

    // 5. Evidence class.
    match request
        .evidence
        .as_deref()
        .map(|value| value.trim().to_ascii_lowercase())
    {
        Some(value) if value == "observed" => {
            reasons.push("evidence: 'observed' satisfies the T0 evidence gate".to_string())
        }
        Some(value) if value == "inferred" => {
            review = true;
            reasons.push(
                "evidence: 'inferred' does not satisfy the T0 allow gate — inferred-only evidence requires review".to_string(),
            );
        }
        Some(value) if value.is_empty() => {
            review = true;
            reasons.push(
                "evidence: evidence class is empty — allow requires observed evidence; review"
                    .to_string(),
            );
        }
        Some(value) => {
            deny = true;
            reasons.push(format!(
                "invalid: evidence '{value}' is not one of observed|inferred|null; T0 fails closed"
            ));
        }
        None => {
            review = true;
            reasons.push(
                "evidence: evidence class is missing or null — allow requires observed evidence; review".to_string(),
            );
        }
    }

    // 6. Declared risk.
    match request
        .risk
        .as_deref()
        .map(|value| value.trim().to_ascii_lowercase())
    {
        Some(value) if value == "low" || value == "medium" => reasons.push(format!(
            "risk: declared risk '{value}' is within the T0 auto-allow ceiling (low|medium)"
        )),
        Some(value) if value == "high" => {
            review = true;
            reasons.push(
                "risk: declared risk 'high' — high-risk actions are never auto-allowed by T0 and require review".to_string(),
            );
        }
        Some(value) if value.is_empty() => {
            review = true;
            reasons.push(
                "risk: declared risk is empty — allow requires an explicit low or medium risk assessment; review".to_string(),
            );
        }
        Some(value) => {
            deny = true;
            reasons.push(format!(
                "invalid: risk '{value}' is not one of low|medium|high|null; T0 fails closed"
            ));
        }
        None => {
            review = true;
            reasons.push(
                "risk: declared risk is missing or null — allow requires an explicit low or medium risk assessment; review".to_string(),
            );
        }
    }

    // 7. Reserved attribute review flags.
    for (key, description) in ATTRIBUTE_REVIEW_FLAGS {
        if request.attributes.get(*key) == Some(&Value::Bool(true)) {
            review = true;
            reasons.push(format!(
                "attributes.{key}: request {description} — T0 routes it to review"
            ));
        }
    }

    let verdict = if deny {
        Verdict::Deny
    } else if review {
        Verdict::Review
    } else {
        Verdict::Allow
    };

    let mut decision = Decision {
        tier: TIER.to_string(),
        verdict,
        reasons,
        evidence_refs: request.evidence_refs.clone(),
        policy_version: POLICY_VERSION.to_string(),
        decision_hash: String::new(),
    };
    decision.decision_hash = decision.compute_hash();
    decision
}

/// Normalized target after parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Ip(IpAddr),
    Cidr(IpNet),
    Domain(String),
}

/// Normalized scope grants plus the original list lengths and validation errors.
struct ParsedScope {
    operations: Vec<String>,
    cidrs: Vec<IpNet>,
    domains: Vec<String>,
    raw_operation_count: usize,
    raw_cidr_count: usize,
    raw_domain_count: usize,
    invalid: Vec<String>,
}

fn parse_scope(scope: &ScopeRequest) -> ParsedScope {
    let mut operations = Vec::new();
    let mut cidrs = Vec::new();
    let mut domains = Vec::new();
    let mut invalid = Vec::new();

    for (index, raw) in scope.allowed_operations.iter().enumerate() {
        match normalize_operation(raw) {
            Ok(operation) => operations.push(operation),
            Err(error) => invalid.push(format!(
                "invalid: scope.allowed_operations[{index}] for '{raw}' is not a valid operation grant ({error}); T0 fails closed"
            )),
        }
    }
    for (index, raw) in scope.allowed_cidrs.iter().enumerate() {
        match parse_ip_net(raw) {
            Ok(grant) => cidrs.push(grant),
            Err(error) => invalid.push(format!(
                "invalid: scope.allowed_cidrs[{index}] for '{raw}' is not a valid IP or CIDR grant ({error}); T0 fails closed"
            )),
        }
    }
    for (index, raw) in scope.allowed_domains.iter().enumerate() {
        match normalize_domain(raw, true) {
            Ok(grant) => domains.push(grant),
            Err(error) => invalid.push(format!(
                "invalid: scope.allowed_domains[{index}] for '{raw}' is not a valid domain grant ({error}); T0 fails closed"
            )),
        }
    }

    ParsedScope {
        operations,
        cidrs,
        domains,
        raw_operation_count: scope.allowed_operations.len(),
        raw_cidr_count: scope.allowed_cidrs.len(),
        raw_domain_count: scope.allowed_domains.len(),
        invalid,
    }
}

fn normalize_operation(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("operation is empty".to_string());
    }
    if trimmed == "*" {
        return Ok("*".to_string());
    }
    let normalized = trimmed.to_ascii_lowercase();
    if normalized.len() > 128 {
        return Err("operation exceeds 128 characters".to_string());
    }
    if !normalized.bytes().all(|byte| {
        byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(byte, b'_' | b'-' | b'.' | b':' | b'/')
    }) {
        return Err("operation contains characters outside [a-z0-9_.:/-]".to_string());
    }
    Ok(normalized)
}

fn normalize_action(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(text) = raw else {
        return Ok(None);
    };
    if text.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(normalize_operation(text).map_err(|error| {
        format!("action '{text}' is invalid: {error}")
    })?))
}

fn classify_target(raw: Option<&str>) -> Result<Target, String> {
    let Some(value) = raw else {
        return Err("target is missing (fail closed)".to_string());
    };
    let text = value.trim();
    if text.is_empty() {
        return Err("target is empty (fail closed)".to_string());
    }
    if text
        .chars()
        .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(format!(
            "target '{text}' contains whitespace or control characters"
        ));
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(Target::Ip(ip));
    }
    if text.contains('/') {
        let network = parse_ip_net(text)
            .map_err(|error| format!("target '{text}' is not a valid CIDR ({error})"))?;
        return Ok(Target::Cidr(network));
    }
    if looks_like_numeric_ipv4(text) {
        return Err(format!(
            "target '{text}' looks like an IPv4 address but is not a valid one"
        ));
    }
    let domain = normalize_domain(text, false).map_err(|error| {
        format!("target '{text}' is not a valid IP address, CIDR, or domain ({error})")
    })?;
    Ok(Target::Domain(domain))
}

/// Parse a bare IP (host route) or `<ip>/<prefix>` into a canonical network.
///
/// Host bits are cleared, matching `qat-scope`: `10.0.0.9/24` becomes
/// `10.0.0.0/24`. Bare IPs become `/32` or `/128` host routes.
fn parse_ip_net(raw: &str) -> Result<IpNet, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("value is empty".to_string());
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    let (address_text, prefix_text) = text
        .split_once('/')
        .ok_or_else(|| "expected an IP address or <ip>/<prefix>".to_string())?;
    let address: IpAddr = address_text
        .trim()
        .parse()
        .map_err(|_| format!("'{address_text}' is not an IP address"))?;
    let prefix_text = prefix_text.trim();
    if prefix_text.is_empty() || !prefix_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!(
            "'{prefix_text}' is not a valid network prefix length"
        ));
    }
    let prefix: u8 = prefix_text
        .parse()
        .map_err(|_| format!("'{prefix_text}' is not a valid network prefix length"))?;
    let network = match address {
        IpAddr::V4(v4) => Ipv4Net::new(v4, prefix).map(IpNet::V4),
        IpAddr::V6(v6) => Ipv6Net::new(v6, prefix).map(IpNet::V6),
    }
    .map_err(|_| format!("prefix /{prefix} is out of range for {address}"))?;
    Ok(network.trunc())
}

/// True for dotted strings made only of decimal digits, e.g. `999.1.1.1`.
fn looks_like_numeric_ipv4(text: &str) -> bool {
    text.contains('.')
        && text
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Validate and canonicalize an ASCII domain; optionally accept a leading `*.` wildcard.
fn normalize_domain(raw: &str, allow_wildcard: bool) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("domain is empty".to_string());
    }
    if trimmed
        .chars()
        .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err("domain contains whitespace or control characters".to_string());
    }

    let (wildcard, body) = if let Some(rest) = trimmed.strip_prefix("*.") {
        if !allow_wildcard {
            return Err("wildcards are not valid as concrete targets".to_string());
        }
        (true, rest)
    } else if trimmed.contains('*') {
        return Err("only a leading '*.' wildcard label is supported".to_string());
    } else {
        (false, trimmed)
    };

    let lower = body.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() {
        return Err("domain has no labels".to_string());
    }
    if lower.len() > 253 {
        return Err("domain exceeds 253 characters".to_string());
    }
    if looks_like_numeric_ipv4(&lower) {
        return Err("domain looks like a numeric IPv4 address".to_string());
    }
    for label in lower.split('.') {
        if label.is_empty() {
            return Err("domain contains an empty label".to_string());
        }
        if label.len() > 63 {
            return Err("domain contains a label longer than 63 characters".to_string());
        }
        let bytes = label.as_bytes();
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
        {
            return Err(format!(
                "label '{label}' contains characters outside ASCII letters, digits, and '-'"
            ));
        }
        if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
            return Err(format!("label '{label}' starts or ends with '-'"));
        }
    }

    Ok(if wildcard {
        format!("*.{lower}")
    } else {
        lower
    })
}

/// Domain matching: exact grants match one name; `*.base` grants match strict
/// subdomains of `base` only (never the apex, never `badexample.com`).
fn domain_matches(target: &str, grant: &str) -> bool {
    match grant.strip_prefix("*.") {
        Some(base) => {
            target.len() > base.len()
                && target.ends_with(base)
                && target.as_bytes()[target.len() - base.len() - 1] == b'.'
        }
        None => target == grant,
    }
}

fn summarize(items: &[String]) -> String {
    summarize_text(items.iter().map(String::as_str))
}

fn summarize_cidrs(items: &[IpNet]) -> String {
    let rendered: Vec<String> = items.iter().map(ToString::to_string).collect();
    summarize_text(rendered.iter().map(String::as_str))
}

fn summarize_text<'a>(items: impl Iterator<Item = &'a str>) -> String {
    const LIMIT: usize = 8;
    let collected: Vec<&str> = items.collect();
    if collected.is_empty() {
        return "(none valid)".to_string();
    }
    let mut text = collected
        .iter()
        .take(LIMIT)
        .copied()
        .collect::<Vec<_>>()
        .join(", ");
    if collected.len() > LIMIT {
        text.push_str(&format!(", … (+{} more)", collected.len() - LIMIT));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn request(json: Value) -> DecisionRequest {
        serde_json::from_value(json).expect("request fixture")
    }

    fn allow_request() -> DecisionRequest {
        request(serde_json::json!({
            "action": "recon",
            "target": "127.0.0.1",
            "scope": {
                "allowed_cidrs": ["127.0.0.1/32"],
                "allowed_domains": ["localhost"],
                "allowed_operations": ["recon"]
            },
            "evidence": "observed",
            "risk": "low",
            "operator_decision": true
        }))
    }

    #[test]
    fn allow_is_deterministic_and_self_verifying() {
        let first = decide(&allow_request());
        let second = decide(&allow_request());
        assert_eq!(first.verdict, Verdict::Allow);
        assert_eq!(first.tier, "T0");
        assert_eq!(first.policy_version, POLICY_VERSION);
        assert!(first.hash_is_valid());
        assert_eq!(first.decision_hash.len(), 64);
        assert!(first.decision_hash.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(first, second);
        assert_eq!(
            serde_json::to_string(&first).expect("serialize"),
            serde_json::to_string(&second).expect("serialize")
        );
    }

    #[test]
    fn allow_requires_scope_operation_and_target_to_match() {
        let mut req = allow_request();
        req.scope = None;
        let decision = decide(&req);
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.starts_with("default-deny: no scope was supplied")));

        let mut req = allow_request();
        req.scope = Some(ScopeRequest::default());
        let decision = decide(&req);
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("scope.allowed_operations is empty")));
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("scope grants no targets")));

        let mut req = allow_request();
        req.action = Some("delete".to_string());
        let decision = decide(&req);
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("not in scope.allowed_operations")));

        let mut req = allow_request();
        req.target = Some("10.0.0.1".to_string());
        let decision = decide(&req);
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("not covered by scope.allowed_cidrs")));

        let mut req = allow_request();
        req.target = Some("evil.example".to_string());
        let decision = decide(&req);
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("not covered by scope.allowed_domains")));

        // The explicit `*` operation grant matches, but never bypasses gates.
        let mut req = allow_request();
        req.scope.as_mut().expect("scope").allowed_operations = vec!["*".to_string()];
        assert_eq!(decide(&req).verdict, Verdict::Allow);
    }

    #[test]
    fn missing_scope_is_denied_even_for_read_only_requests() {
        let mut req = allow_request();
        req.scope = None;
        let decision = decide(&req);
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(decision.reasons[0].starts_with("default-deny:"));
    }

    #[test]
    fn operator_veto_always_denies() {
        let mut req = allow_request();
        req.operator_decision = Some(false);
        let decision = decide(&req);
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("explicit operator veto")));
    }

    #[test]
    fn inferred_and_missing_evidence_review_but_do_not_allow() {
        for evidence in [Some("inferred"), None, Some("")] {
            let mut req = allow_request();
            req.evidence = evidence.map(str::to_string);
            let decision = decide(&req);
            assert_eq!(decision.verdict, Verdict::Review, "evidence={evidence:?}");
            assert!(decision
                .reasons
                .iter()
                .any(|reason| reason.starts_with("evidence:")));
        }
    }

    #[test]
    fn high_and_missing_risk_review_but_do_not_allow() {
        for risk in [Some("high"), None, Some("")] {
            let mut req = allow_request();
            req.risk = risk.map(str::to_string);
            let decision = decide(&req);
            assert_eq!(decision.verdict, Verdict::Review, "risk={risk:?}");
            assert!(decision
                .reasons
                .iter()
                .any(|reason| reason.starts_with("risk:")));
        }
        for risk in ["low", "medium"] {
            let mut req = allow_request();
            req.risk = Some(risk.to_string());
            let decision = decide(&req);
            assert_eq!(decision.verdict, Verdict::Allow, "risk={risk}");
        }
    }

    #[test]
    fn destructive_and_unclassified_operations_never_allow() {
        let mut req = allow_request();
        req.scope = Some(ScopeRequest {
            allowed_cidrs: vec!["10.0.0.0/24".to_string()],
            allowed_domains: Vec::new(),
            allowed_operations: vec!["*".to_string()],
        });
        req.target = Some("10.0.0.7".to_string());
        for action in [
            "delete",
            "execute",
            "write",
            "exploit",
            "credential_access",
            "frobnicate",
        ] {
            req.action = Some(action.to_string());
            req.operator_decision = Some(true);
            let decision = decide(&req);
            assert_eq!(decision.verdict, Verdict::Review, "action={action}");
            assert!(decision
                .reasons
                .iter()
                .any(|reason| reason.contains("never auto-allowed")));
        }
    }

    #[test]
    fn reserved_attribute_flags_route_read_only_requests_to_review() {
        for flag in [
            "destructive",
            "credential_access",
            "privilege_escalation",
            "data_exfiltration",
            "requires_review",
        ] {
            let mut req = allow_request();
            let mut attributes = BTreeMap::new();
            attributes.insert(flag.to_string(), Value::Bool(true));
            req.attributes = attributes;
            let decision = decide(&req);
            assert_eq!(decision.verdict, Verdict::Review, "flag={flag}");
            assert!(decision
                .reasons
                .iter()
                .any(|reason| reason.contains(&format!("attributes.{flag}"))));
        }
        let mut req = allow_request();
        req.attributes
            .insert("note".to_string(), Value::String("harmless".to_string()));
        assert_eq!(decide(&req).verdict, Verdict::Allow);
    }

    #[test]
    fn domain_grants_match_exact_and_strict_subdomains_only() {
        assert!(domain_matches("localhost", "localhost"));
        assert!(!domain_matches("api.localhost", "localhost"));
        assert!(domain_matches("api.example.com", "*.example.com"));
        assert!(domain_matches("a.b.example.com", "*.example.com"));
        assert!(!domain_matches("example.com", "*.example.com"));
        assert!(!domain_matches("badexample.com", "*.example.com"));
        assert!(!domain_matches("evil-example.com", "*.example.com"));
    }

    #[test]
    fn cidr_grants_are_canonicalized_and_contain_targets() {
        let net = parse_ip_net("10.0.0.9/24").expect("canonical cidr");
        assert_eq!(net.to_string(), "10.0.0.0/24");
        assert!(net.contains(&"10.0.0.200".parse::<IpAddr>().expect("ip")));
        assert!(!net.contains(&"10.0.1.0".parse::<IpAddr>().expect("ip")));
        let host = parse_ip_net("2001:db8::1").expect("host route");
        assert_eq!(host.to_string(), "2001:db8::1/128");

        let mut req = allow_request();
        req.target = Some("2001:db8::5".to_string());
        req.scope = Some(ScopeRequest {
            allowed_cidrs: vec!["2001:db8::/32".to_string()],
            allowed_domains: Vec::new(),
            allowed_operations: vec!["recon".to_string()],
        });
        assert_eq!(decide(&req).verdict, Verdict::Allow);

        req.target = Some("10.0.0.0/25".to_string());
        req.scope = Some(ScopeRequest {
            allowed_cidrs: vec!["10.0.0.0/24".to_string()],
            allowed_domains: Vec::new(),
            allowed_operations: vec!["recon".to_string()],
        });
        assert_eq!(decide(&req).verdict, Verdict::Allow);
        req.target = Some("10.0.0.0/23".to_string());
        assert_eq!(decide(&req).verdict, Verdict::Deny);
    }

    #[test]
    fn ip_and_domain_grants_do_not_cross_authorize_without_dns() {
        let mut req = allow_request();
        req.target = Some("127.0.0.1".to_string());
        req.scope = Some(ScopeRequest {
            allowed_cidrs: Vec::new(),
            allowed_domains: vec!["localhost".to_string()],
            allowed_operations: vec!["recon".to_string()],
        });
        let decision = decide(&req);
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("performs no DNS resolution")));

        req.target = Some("localhost".to_string());
        req.scope = Some(ScopeRequest {
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            allowed_domains: Vec::new(),
            allowed_operations: vec!["recon".to_string()],
        });
        let decision = decide(&req);
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("performs no DNS resolution")));
    }

    #[test]
    fn invalid_grants_and_invalid_fields_fail_closed() {
        let mut req = allow_request();
        req.scope = Some(ScopeRequest {
            allowed_cidrs: vec!["not-a-cidr".to_string()],
            allowed_domains: Vec::new(),
            allowed_operations: vec!["recon".to_string()],
        });
        let decision = decide(&req);
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("not a valid IP or CIDR grant")));

        let mut req = allow_request();
        req.scope = Some(ScopeRequest {
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            allowed_domains: vec!["*.bad*domain".to_string()],
            allowed_operations: vec!["recon".to_string()],
        });
        let decision = decide(&req);
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("not a valid domain grant")));

        let mut req = allow_request();
        req.target = Some("999.1.1.1".to_string());
        assert_eq!(decide(&req).verdict, Verdict::Deny);

        let mut req = allow_request();
        req.evidence = Some("rumoured".to_string());
        let decision = decide(&req);
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("is not one of observed|inferred|null")));

        let mut req = allow_request();
        req.risk = Some("extreme".to_string());
        assert_eq!(decide(&req).verdict, Verdict::Deny);

        let mut req = allow_request();
        req.action = Some(String::new());
        let decision = decide(&req);
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.contains("action is missing or empty")));
    }

    #[test]
    fn unknown_fields_and_wrong_types_are_malformed_errors() {
        let error = decide_json(r#"{"action":"recon","target":"127.0.0.1","scopes":{}}"#)
            .expect_err("typo must be rejected");
        assert!(error.to_string().contains("invalid decision request JSON"));

        let error = decide_json(r#"{"action":"recon","operator_decision":"yes"}"#)
            .expect_err("wrong type must be rejected");
        assert!(error.to_string().contains("invalid decision request JSON"));
    }

    #[test]
    fn evidence_refs_are_echoed_and_hashed() {
        let mut req = allow_request();
        req.evidence_refs = vec!["ledger:abc123".to_string(), "scan:def456".to_string()];
        let with_refs = decide(&req);
        assert_eq!(
            with_refs.evidence_refs,
            vec!["ledger:abc123".to_string(), "scan:def456".to_string()]
        );
        let without_refs = decide(&allow_request());
        assert!(without_refs.evidence_refs.is_empty());
        assert_ne!(with_refs.decision_hash, without_refs.decision_hash);
        assert!(with_refs.hash_is_valid());

        req.evidence_refs = vec!["   ".to_string()];
        let invalid = decide(&req);
        assert_eq!(invalid.verdict, Verdict::Deny);
        assert!(invalid
            .reasons
            .iter()
            .any(|reason| reason.contains("evidence_refs[0] is empty")));
    }

    #[test]
    fn canonical_json_sorts_keys_and_matches_hash_preimage() {
        let value = serde_json::json!({"b": [1, 2, {"z": true, "a": null}], "a": "x\ny"});
        assert_eq!(
            canonical_json(&value),
            r#"{"a":"x\ny","b":[1,2,{"a":null,"z":true}]}"#
        );

        let decision = decide(&allow_request());
        let preimage = decision_preimage(
            &decision.tier,
            decision.verdict,
            &decision.reasons,
            &decision.evidence_refs,
            &decision.policy_version,
        );
        assert_eq!(
            decision.decision_hash,
            blake3::hash(preimage.as_bytes()).to_hex().to_string()
        );
        assert!(decision.hash_is_valid());

        let mut tampered = decision.clone();
        tampered.reasons.push("injected".to_string());
        assert!(!tampered.hash_is_valid());
        let mut tampered = decision.clone();
        tampered.decision_hash = "0".repeat(64);
        assert!(!tampered.hash_is_valid());
    }

    #[test]
    fn decision_hash_is_stable_for_the_allow_fixture() {
        let decision = decide_json(include_str!("../fixtures/allow.json"))
            .expect("allow fixture is a valid request");
        // Golden hash for `fixtures/allow.json`; the committed
        // `fixtures/expected/allow.json` carries the same value.
        assert_eq!(
            decision.decision_hash,
            "258a5e22e196b6f658eb5d4bf6094d7f1c1a5a40dfe60ef7d7126fcae5d43fd8"
        );
        assert_eq!(decision.verdict, Verdict::Allow);
    }

    #[test]
    fn changing_policy_relevant_input_changes_the_hash() {
        let baseline = decide(&allow_request());
        let mut different_target = allow_request();
        different_target.target = Some("127.0.0.2".to_string());
        different_target
            .scope
            .as_mut()
            .expect("scope")
            .allowed_cidrs = vec!["127.0.0.2/32".to_string()];
        let other = decide(&different_target);
        assert_eq!(other.verdict, Verdict::Allow);
        assert_ne!(baseline.decision_hash, other.decision_hash);
    }

    #[test]
    fn latency_harness_logs_real_elapsed_time() {
        let req = allow_request();
        for _ in 0..200 {
            let _ = decide(&req);
        }
        let iterations = 2_000u32;
        let started = Instant::now();
        for _ in 0..iterations {
            let _ = decide(&req);
        }
        let elapsed = started.elapsed();
        let per_decision_ns = elapsed.as_nanos() / u128::from(iterations);
        eprintln!(
            "qat-brain T0 latency: {iterations} decisions in {elapsed:?} ({per_decision_ns} ns/decision; generous test allowance 5 ms/decision)"
        );
        // Generous guard against pathological regressions only. The measured
        // release-mode harness is `examples/measure_latency.rs`.
        assert!(
            elapsed.as_millis() < u128::from(iterations) * 5,
            "T0 decision unexpectedly slow: {elapsed:?} for {iterations} decisions"
        );
    }
}
