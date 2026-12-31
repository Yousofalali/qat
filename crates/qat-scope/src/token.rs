//! Capability tokens, grants, requests, and grant matching semantics.

use serde::{Deserialize, Serialize};

use crate::error::ScopeError;
use crate::target::{
    normalize_domain_value, normalize_process_value, normalize_sha256_value, parse_cidr_value,
    ScopeTarget,
};

/// Domain-separation label prepended to every signed token preimage.
pub(crate) const TOKEN_SIGNING_DOMAIN: &[u8] = b"qat-scope.token.v1\0";

/// A request to perform one operation against one concrete target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRequest {
    /// Operation name, matched exactly against a grant or its `*` wildcard.
    pub operation: String,
    /// Concrete target of the operation.
    pub target: ScopeTarget,
}

impl ActionRequest {
    /// Construct an action request.
    pub fn new(operation: impl Into<String>, target: ScopeTarget) -> Self {
        Self {
            operation: operation.into(),
            target,
        }
    }
}

/// The scope granted by a capability token.
///
/// Every list is default-deny:
///
/// * `cidrs` authorizes IP targets contained in a listed network and CIDR
///   targets wholly contained in a listed network;
/// * `domains` authorizes exact lowercase matches, plus strict subdomains of
///   entries written as `*.example.com` (the apex itself is not included);
/// * `processes` authorizes exact process names (ASCII case-insensitive on
///   Windows, case-sensitive elsewhere);
/// * `binary_sha256` authorizes exact 64-character lowercase hex digests;
/// * `operations` authorizes exact names, or every operation when it contains
///   the special entry `*`. An empty list authorizes no operation at all.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityGrant {
    /// CIDR networks (or bare IPs, treated as host routes) that may be targeted.
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// Exact domains and `*.suffix` wildcard patterns that may be targeted.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Exact process names that may be targeted.
    #[serde(default)]
    pub processes: Vec<String>,
    /// Lowercase SHA-256 digests of binaries that may be targeted.
    #[serde(default)]
    pub binary_sha256: Vec<String>,
    /// Allowed operation names, or `*` for all operations.
    #[serde(default)]
    pub operations: Vec<String>,
}

impl CapabilityGrant {
    /// True when this grant authorizes no target of any kind.
    pub fn is_empty(&self) -> bool {
        self.cidrs.is_empty()
            && self.domains.is_empty()
            && self.processes.is_empty()
            && self.binary_sha256.is_empty()
            && self.operations.is_empty()
    }

    /// True when the grant's operation list covers `operation`.
    ///
    /// The `*` entry covers every non-empty operation. An empty operation name
    /// is never authorized; an empty operation list authorizes nothing.
    pub fn permits_operation(&self, operation: &str) -> bool {
        if operation.trim().is_empty() {
            return false;
        }
        self.operations
            .iter()
            .any(|granted| granted == "*" || granted == operation)
    }

    /// True when this grant covers `target` according to its target kind.
    ///
    /// Malformed grant entries are ignored (fail closed) rather than causing a
    /// panic, so a hand-edited token file can never widen its capability.
    pub fn permits_target(&self, target: &ScopeTarget) -> bool {
        match target {
            ScopeTarget::Ip(ip) => self.cidrs.iter().any(|raw| match parse_cidr_value(raw) {
                Ok(network) => network.contains(ip),
                Err(_) => false,
            }),
            ScopeTarget::Cidr(requested) => {
                let requested = requested.trunc();
                self.cidrs.iter().any(|raw| match parse_cidr_value(raw) {
                    Ok(network) => network.contains(&requested),
                    Err(_) => false,
                })
            }
            ScopeTarget::Domain(domain) => {
                let Some(domain) = crate::target::normalize_domain_for_match(domain) else {
                    return false;
                };
                self.domains
                    .iter()
                    .any(|pattern| domain_pattern_matches(pattern, &domain))
            }
            ScopeTarget::Process(process) => {
                let process = process.trim();
                if process.is_empty() {
                    return false;
                }
                self.processes
                    .iter()
                    .any(|granted| process_matches(granted.trim(), process))
            }
            ScopeTarget::BinarySha256(hash) => {
                let hash = hash.trim();
                if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return false;
                }
                self.binary_sha256
                    .iter()
                    .any(|granted| granted.trim().eq_ignore_ascii_case(hash))
            }
        }
    }

    /// True when both the operation and the target are covered by this grant.
    pub fn permits(&self, operation: &str, target: &ScopeTarget) -> bool {
        self.permits_operation(operation) && self.permits_target(target)
    }
}

/// Exact or `*.wildcard` domain match against an already-normalized target.
///
/// `*.example.com` matches `api.example.com` and `a.b.example.com`, but never
/// the apex `example.com` and never a look-alike such as `evil-example.com`.
fn domain_pattern_matches(pattern: &str, domain: &str) -> bool {
    let pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if pattern.is_empty() {
        return false;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if suffix.is_empty() {
            return false;
        }
        match domain.strip_suffix(suffix) {
            Some(prefix) => prefix.len() > 1 && prefix.ends_with('.'),
            None => false,
        }
    } else {
        pattern == domain
    }
}

/// Exact process-name comparison: ASCII case-insensitive on Windows, exact on
/// every other platform.
fn process_matches(granted: &str, requested: &str) -> bool {
    #[cfg(windows)]
    {
        granted.eq_ignore_ascii_case(requested)
    }
    #[cfg(not(windows))]
    {
        granted == requested
    }
}

/// An operator's request to mint a signed capability token.
///
/// `ttl_secs` is relative to the mint timestamp; see [`crate::parse_ttl`] for
/// converting human-readable expressions such as `30m` into seconds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintRequest {
    /// Principal the token is issued to.
    pub subject: String,
    /// CIDR networks (or bare IPs) to authorize.
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// Exact domains and `*.suffix` wildcard patterns to authorize.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Exact process names to authorize.
    #[serde(default)]
    pub processes: Vec<String>,
    /// SHA-256 digests of binaries to authorize.
    #[serde(default)]
    pub binary_sha256: Vec<String>,
    /// Operation names to authorize, or `*` for every operation.
    #[serde(default)]
    pub operations: Vec<String>,
    /// Lifetime of the token in seconds; must be positive.
    pub ttl_secs: i64,
}

/// A signed capability token persisted as `<scopes_dir>/<id>.qat-scope`.
///
/// The Ed25519 signature covers a domain-separated canonical JSON object
/// containing every field except `signature` itself. Timestamps are
/// microseconds since the Unix epoch, and the validity window is half-open:
/// `not_before_us <= now_us < expires_at_us`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityToken {
    /// Unique token identifier (also the token file stem).
    pub id: String,
    /// Principal the capability was issued to.
    pub subject: String,
    /// Lowercase hex-encoded Ed25519 public key of the issuing engine.
    pub issuer_public_key: String,
    /// Default-deny scope granted by this token.
    pub grants: CapabilityGrant,
    /// First instant (inclusive) at which the token may be used.
    pub not_before_us: i64,
    /// Instant (exclusive) at which the token expires.
    pub expires_at_us: i64,
    /// Lowercase hex-encoded Ed25519 signature over the canonical preimage.
    pub signature: String,
}

impl CapabilityToken {
    /// Deterministic, domain-separated byte preimage covered by `signature`.
    ///
    /// The preimage is `b"qat-scope.token.v1\0"` followed by the JSON encoding
    /// of the token fields in declaration order (`id`, `subject`,
    /// `issuer_public_key`, `grants`, `not_before_us`, `expires_at_us`) with
    /// `signature` excluded.
    pub fn signing_payload(&self) -> Result<Vec<u8>, ScopeError> {
        canonical_token_signing_bytes(self)
    }
}

/// Successful authorization decision returned by the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authorization {
    /// Identifier of the token that granted the action.
    pub token_id: String,
    /// Operation that was authorized (the requested operation name).
    pub operation: String,
    /// Concrete target that was authorized.
    pub target: ScopeTarget,
    /// Expiry instant (exclusive) of the authorizing token, in microseconds.
    pub expires_at_us: i64,
}

/// The fields committed to by a token signature, in canonical order.
#[derive(Serialize)]
struct TokenSigningBody<'a> {
    id: &'a str,
    subject: &'a str,
    issuer_public_key: &'a str,
    grants: &'a CapabilityGrant,
    not_before_us: i64,
    expires_at_us: i64,
}

/// Produce the canonical signing preimage for a token.
pub(crate) fn canonical_token_signing_bytes(
    token: &CapabilityToken,
) -> Result<Vec<u8>, ScopeError> {
    let body = TokenSigningBody {
        id: &token.id,
        subject: &token.subject,
        issuer_public_key: &token.issuer_public_key,
        grants: &token.grants,
        not_before_us: token.not_before_us,
        expires_at_us: token.expires_at_us,
    };
    let json = serde_json::to_vec(&body)?;
    let mut payload = Vec::with_capacity(TOKEN_SIGNING_DOMAIN.len() + json.len());
    payload.extend_from_slice(TOKEN_SIGNING_DOMAIN);
    payload.extend_from_slice(&json);
    Ok(payload)
}

/// Validate and canonicalize the subject of a mint request.
pub(crate) fn normalize_subject(raw: &str) -> Result<String, ScopeError> {
    let subject = raw.trim();
    if subject.is_empty() {
        return Err(ScopeError::InvalidMintRequest(
            "subject must not be empty".to_string(),
        ));
    }
    if subject.len() > 512 {
        return Err(ScopeError::InvalidMintRequest(
            "subject exceeds 512 bytes".to_string(),
        ));
    }
    if subject.chars().any(|ch| ch.is_control()) {
        return Err(ScopeError::InvalidMintRequest(
            "subject contains control characters".to_string(),
        ));
    }
    Ok(subject.to_string())
}

/// Validate and canonicalize one operation entry.
pub(crate) fn normalize_operation_value(raw: &str) -> Result<String, ScopeError> {
    let operation = raw.trim();
    if operation.is_empty() {
        return Err(ScopeError::InvalidGrant(
            "operation entries must not be empty".to_string(),
        ));
    }
    if operation.len() > 512 {
        return Err(ScopeError::InvalidGrant(
            "operation entries must not exceed 512 bytes".to_string(),
        ));
    }
    if operation.chars().any(|ch| ch.is_control()) {
        return Err(ScopeError::InvalidGrant(
            "operation entries must not contain control characters".to_string(),
        ));
    }
    Ok(operation.to_string())
}

/// Validate and canonicalize every grant list of a mint request.
///
/// Order is preserved; duplicate entries (after normalization) are removed.
/// The returned grant is exactly what gets persisted and signed.
pub(crate) fn normalize_mint_grants(input: &MintRequest) -> Result<CapabilityGrant, ScopeError> {
    let mut cidrs: Vec<String> = Vec::with_capacity(input.cidrs.len());
    for raw in &input.cidrs {
        let network = parse_cidr_value(raw).map_err(|reason| {
            ScopeError::InvalidGrant(format!("CIDR entry {raw:?} is invalid: {reason}"))
        })?;
        let normalized = network.to_string();
        if !cidrs.contains(&normalized) {
            cidrs.push(normalized);
        }
    }

    let mut domains: Vec<String> = Vec::with_capacity(input.domains.len());
    for raw in &input.domains {
        let domain = normalize_domain_value(raw, true).map_err(|reason| {
            ScopeError::InvalidGrant(format!("domain entry {raw:?} is invalid: {reason}"))
        })?;
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }

    let mut processes: Vec<String> = Vec::with_capacity(input.processes.len());
    for raw in &input.processes {
        let process = normalize_process_value(raw).map_err(|reason| {
            ScopeError::InvalidGrant(format!("process entry {raw:?} is invalid: {reason}"))
        })?;
        if !processes.iter().any(|existing| existing == &process) {
            processes.push(process);
        }
    }

    let mut binary_sha256: Vec<String> = Vec::with_capacity(input.binary_sha256.len());
    for raw in &input.binary_sha256 {
        let digest = normalize_sha256_value(raw).map_err(|reason| {
            ScopeError::InvalidGrant(format!("binary_sha256 entry {raw:?} is invalid: {reason}"))
        })?;
        if !binary_sha256.contains(&digest) {
            binary_sha256.push(digest);
        }
    }

    let mut operations: Vec<String> = Vec::with_capacity(input.operations.len());
    for raw in &input.operations {
        let operation = normalize_operation_value(raw)?;
        if !operations.contains(&operation) {
            operations.push(operation);
        }
    }

    Ok(CapabilityGrant {
        cidrs,
        domains,
        processes,
        binary_sha256,
        operations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant_with_domains(domains: &[&str]) -> CapabilityGrant {
        CapabilityGrant {
            domains: domains.iter().map(|value| value.to_string()).collect(),
            operations: vec!["*".to_string()],
            ..CapabilityGrant::default()
        }
    }

    #[test]
    fn domain_wildcards_do_not_match_apex_or_lookalikes() {
        let grant = grant_with_domains(&["*.example.com", "exact.test"]);
        for allowed in ["api.example.com", "deep.api.example.com", "exact.test"] {
            assert!(
                grant.permits_target(&ScopeTarget::Domain(allowed.to_string())),
                "{allowed} should match"
            );
        }
        for denied in [
            "example.com",
            "evil-example.com",
            "notexample.com",
            "example.com.evil.test",
        ] {
            assert!(
                !grant.permits_target(&ScopeTarget::Domain(denied.to_string())),
                "{denied} should not match"
            );
        }
    }

    #[test]
    fn malformed_domain_targets_never_match_wildcard_grants() {
        // `ScopeTarget::Domain` can be built without going through
        // parse_scope_target; the match path must not accept malformed labels.
        let grant = grant_with_domains(&["*.example.com", "example.com"]);
        let mut malformed = vec![
            "..example.com".to_string(),
            "api..example.com".to_string(),
            ".example.com".to_string(),
            "-api.example.com".to_string(),
            "api-.example.com".to_string(),
        ];
        malformed.push(format!("{}.example.com", "a".repeat(64)));
        for denied in &malformed {
            assert!(
                !grant.permits_target(&ScopeTarget::Domain(denied.clone())),
                "{denied:?} must not match a wildcard grant"
            );
        }
    }

    #[test]
    fn empty_operation_list_authorizes_nothing() {
        let grant = CapabilityGrant {
            domains: vec!["example.com".to_string()],
            ..CapabilityGrant::default()
        };
        assert!(!grant.permits_operation("anything"));
        assert!(!grant.permits("anything", &ScopeTarget::Domain("example.com".into())));
        assert!(grant.permits_target(&ScopeTarget::Domain("example.com".into())));
    }

    #[test]
    fn wildcard_operation_matches_non_empty_names_only() {
        let grant = CapabilityGrant {
            operations: vec!["*".to_string()],
            ..CapabilityGrant::default()
        };
        assert!(grant.permits_operation("recon"));
        assert!(grant.permits_operation("recon:deep"));
        assert!(!grant.permits_operation(""));
        assert!(!grant.permits_operation("   "));
    }
}
