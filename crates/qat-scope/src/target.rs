//! Concrete scope targets and the canonical target parser.
//!
//! A [`ScopeTarget`] is the *thing* an operation acts on. Grants are stored on
//! capability tokens as strings; [`parse_scope_target`] converts an operator
//! supplied target expression into the strongly typed form evaluated by the
//! engine.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::error::ScopeError;

/// A concrete object of an authorized operation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScopeTarget {
    /// A single IPv4 or IPv6 address.
    Ip(IpAddr),
    /// An IPv4 or IPv6 network (host bits are always cleared).
    Cidr(IpNet),
    /// A concrete (non-wildcard) DNS name; stored lowercase.
    Domain(String),
    /// A process name, e.g. `powershell.exe`.
    Process(String),
    /// A lowercase, 64-character hexadecimal SHA-256 digest of a binary.
    BinarySha256(String),
}

impl fmt::Display for ScopeTarget {
    /// Renders a target in exactly the syntax accepted by [`parse_scope_target`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScopeTarget::Ip(ip) => write!(f, "{ip}"),
            ScopeTarget::Cidr(net) => write!(f, "{net}"),
            ScopeTarget::Domain(domain) => write!(f, "domain:{domain}"),
            ScopeTarget::Process(process) => write!(f, "process:{process}"),
            ScopeTarget::BinarySha256(hash) => write!(f, "sha256:{hash}"),
        }
    }
}

impl FromStr for ScopeTarget {
    type Err = ScopeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_scope_target(value)
    }
}

/// Parse an operator target expression.
///
/// Accepted forms:
///
/// * an IPv4 or IPv6 address (`10.0.0.5`, `2001:db8::1`);
/// * an IPv4 or IPv6 CIDR (`10.0.0.0/24`, `2001:db8::/32`; host bits are
///   truncated to the network address);
/// * `domain:<name>` or a bare domain name, e.g. `example.com`;
/// * `process:<name>`;
/// * `sha256:<64 hex digits>` or a bare 64-character hex digest.
///
/// The three textual prefixes are matched case-insensitively. Bare tokens are
/// inferred in this order: IP address, CIDR, SHA-256 digest, domain. An
/// all-numeric dotted string that is not a valid IPv4 address is rejected
/// instead of being silently interpreted as a domain name.
///
/// Wildcards are a grant-side concept only: `domain:*.example.com` is rejected
/// as a target because a target must name one concrete object.
pub fn parse_scope_target(raw: &str) -> Result<ScopeTarget, ScopeError> {
    let input = raw.trim();
    let invalid = |reason: String| ScopeError::InvalidTarget {
        input: raw.to_string(),
        reason,
    };

    if input.is_empty() {
        return Err(invalid("scope target is empty".to_string()));
    }

    if let Some((prefix, rest)) = input.split_once(':') {
        if prefix.eq_ignore_ascii_case("domain") {
            let domain = normalize_domain_value(rest, false).map_err(invalid)?;
            return Ok(ScopeTarget::Domain(domain));
        }
        if prefix.eq_ignore_ascii_case("process") {
            let process = normalize_process_value(rest).map_err(invalid)?;
            return Ok(ScopeTarget::Process(process));
        }
        if prefix.eq_ignore_ascii_case("sha256") {
            let hash = normalize_sha256_value(rest).map_err(invalid)?;
            return Ok(ScopeTarget::BinarySha256(hash));
        }
        // Any other colon-bearing text may still be a bare IPv6 literal; fall
        // through to the inference steps below.
    }

    if let Ok(ip) = input.parse::<IpAddr>() {
        return Ok(ScopeTarget::Ip(ip));
    }

    if input.contains('/') {
        let network = parse_cidr_value(input).map_err(invalid)?;
        return Ok(ScopeTarget::Cidr(network));
    }

    if input.len() == 64 && input.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(ScopeTarget::BinarySha256(input.to_ascii_lowercase()));
    }

    if looks_like_numeric_ipv4(input) {
        return Err(invalid(format!(
            "'{input}' looks like an IPv4 address but is not a valid one"
        )));
    }

    let domain = normalize_domain_value(input, false).map_err(invalid)?;
    Ok(ScopeTarget::Domain(domain))
}

/// True for dotted strings made only of decimal digits (e.g. `999.1.1.1`).
fn looks_like_numeric_ipv4(value: &str) -> bool {
    value.contains('.')
        && value
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Parse an IP address or CIDR, accepting host bits and truncating them.
///
/// A bare IP becomes a host route (`/32` or `/128`). The returned network is
/// always canonical (host bits cleared), so `10.0.0.9/24` becomes
/// `10.0.0.0/24`.
pub(crate) fn parse_cidr_value(raw: &str) -> Result<IpNet, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("CIDR is empty".to_string());
    }

    if let Some((address_part, prefix_part)) = value.split_once('/') {
        let address: IpAddr = address_part
            .trim()
            .parse()
            .map_err(|_| format!("'{address_part}' is not an IP address"))?;
        let prefix_part = prefix_part.trim();
        if prefix_part.is_empty() || !prefix_part.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!(
                "'{prefix_part}' is not a valid network prefix length"
            ));
        }
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| format!("'{prefix_part}' is not a valid network prefix length"))?;
        let network = match address {
            IpAddr::V4(v4) => Ipv4Net::new(v4, prefix).map(IpNet::V4),
            IpAddr::V6(v6) => Ipv6Net::new(v6, prefix).map(IpNet::V6),
        }
        .map_err(|_| format!("prefix /{prefix} is out of range for {address}"))?;
        Ok(network.trunc())
    } else {
        let address: IpAddr = value
            .parse()
            .map_err(|_| format!("'{value}' is not an IP address or CIDR"))?;
        Ok(IpNet::from(address).trunc())
    }
}

/// Validate and canonicalize a domain name or (when `allow_wildcard` is set)
/// a leading-label wildcard pattern such as `*.example.com`.
///
/// Domains are ASCII, lowercased, and stripped of a single trailing dot. The
/// wildcard syntax is deliberately narrow: `*` must be the whole first label
/// and must be followed by a dot and at least one valid label.
pub(crate) fn normalize_domain_value(raw: &str, allow_wildcard: bool) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("domain is empty".to_string());
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(format!(
            "domain {raw:?} contains whitespace or control characters"
        ));
    }

    let (wildcard, body) = if let Some(rest) = trimmed.strip_prefix("*.") {
        if !allow_wildcard {
            return Err("wildcard domains are not valid as concrete targets".to_string());
        }
        (true, rest)
    } else if trimmed.contains('*') {
        return Err(format!(
            "domain {raw:?} contains '*'; only a leading '*.' wildcard label is supported"
        ));
    } else {
        (false, trimmed)
    };

    let lower = body.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() {
        return Err("domain has no labels".to_string());
    }
    if lower.len() > 253 {
        return Err(format!("domain {raw:?} exceeds 253 characters"));
    }
    for label in lower.split('.') {
        if label.is_empty() {
            return Err(format!("domain {raw:?} contains an empty label"));
        }
        if label.len() > 63 {
            return Err(format!(
                "domain {raw:?} contains a label longer than 63 characters"
            ));
        }
        let bytes = label.as_bytes();
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        {
            return Err(format!(
                "domain {raw:?} contains characters outside ASCII letters, digits, and '-'"
            ));
        }
        if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
            return Err(format!(
                "domain {raw:?} has a label starting or ending with '-'"
            ));
        }
    }

    if wildcard {
        Ok(format!("*.{lower}"))
    } else {
        Ok(lower)
    }
}

/// Normalize a domain used on the matching hot path. Invalid or wildcard
/// target strings simply fail to match (grants remain authoritative).
pub(crate) fn normalize_domain_for_match(raw: &str) -> Option<String> {
    // Reuse the same label validation as `parse_scope_target`. `ScopeTarget::Domain`
    // is a public enum variant, so an API caller can bypass the parser and hand us
    // a malformed string; matching must still fail closed (e.g. `..example.com`
    // must never satisfy a `*.example.com` grant).
    normalize_domain_value(raw, false).ok()
}

/// Validate and trim a process name. Exact matching is performed separately.
pub(crate) fn normalize_process_value(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("process name is empty".to_string());
    }
    if trimmed.len() > 1024 {
        return Err("process name exceeds 1024 bytes".to_string());
    }
    if trimmed.chars().any(|ch| ch == '\0' || ch.is_control()) {
        return Err("process name contains control characters".to_string());
    }
    if trimmed.contains('*') {
        return Err(
            "wildcards are not supported for process names; a process grant is an exact name"
                .to_string(),
        );
    }
    Ok(trimmed.to_string())
}

/// Strip an optional case-insensitive `sha256:` prefix.
fn strip_sha256_prefix(raw: &str) -> &str {
    if raw.len() >= 7 && raw.as_bytes()[..7].eq_ignore_ascii_case(b"sha256:") {
        &raw[7..]
    } else {
        raw
    }
}

/// Validate a SHA-256 digest and return it lowercase.
///
/// An optional `sha256:` prefix is accepted for operator convenience; the
/// stored and compared representation is always 64 lowercase hex characters.
pub(crate) fn normalize_sha256_value(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let digest = strip_sha256_prefix(trimmed).trim();
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(
            "SHA-256 digest must be exactly 64 hexadecimal characters (with optional 'sha256:' prefix)"
                .to_string(),
        );
    }
    Ok(digest.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parser_truncates_host_bits() {
        assert_eq!(
            parse_cidr_value("10.1.2.3/8").expect("cidr"),
            "10.0.0.0/8".parse().expect("net")
        );
        assert_eq!(
            parse_cidr_value("2001:db8::dead:beef/32").expect("cidr"),
            "2001:db8::/32".parse().expect("net")
        );
        assert_eq!(
            parse_cidr_value("192.0.2.7").expect("host"),
            "192.0.2.7/32".parse().expect("net")
        );
    }

    #[test]
    fn cidr_parser_rejects_out_of_range_prefixes() {
        assert!(parse_cidr_value("10.0.0.0/33").is_err());
        assert!(parse_cidr_value("2001:db8::/129").is_err());
        assert!(parse_cidr_value("10.0.0.0/-1").is_err());
        assert!(parse_cidr_value("10.0.0.0/").is_err());
        assert!(parse_cidr_value("").is_err());
    }

    #[test]
    fn wildcard_normalization_rejects_ambiguous_patterns() {
        assert_eq!(
            normalize_domain_value("*.Example.COM.", true).expect("wildcard"),
            "*.example.com"
        );
        assert!(normalize_domain_value("a.*.example.com", true).is_err());
        assert!(normalize_domain_value("*", true).is_err());
        assert!(normalize_domain_value("*.", true).is_err());
        assert!(normalize_domain_value("*.example.com", false).is_err());
    }
}
