//! Deterministic DNS sinkhole policy: suffix tables, lexical features and
//! verdicts.
//!
//! The policy is deliberately rule-based: explicit allowlist first, explicit
//! blocked suffixes next, then deterministic label/entropy heuristics. No ML
//! model can block a name on its own. The feature names mirror the eight
//! lexical signals identified in the DNSObelisk triage (clean-room
//! reimplementation, no code copied from the AGPL project):
//!
//! `total_chars`, `subdomain_chars`, `digit_count`, `uppercase_count`,
//! `entropy`, `subdomain_periods`, `longest_label`, `average_label_len`.
//!
//! The default response for a blocked name is an explicit NXDOMAIN (with an
//! SOA carrying the TTL), not a forged address. A policy may opt into an
//! `A 127.0.0.1` sinkhole response or a silent drop instead.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::dns::wire::{parse_query, qtype_name, DnsQuery};
use crate::error::DnsError;

/// Default label length above which a label is suspicious.
pub const DEFAULT_LONG_LABEL_THRESHOLD: usize = 40;
/// Default per-label Shannon entropy threshold (bits per character).
pub const DEFAULT_HIGH_ENTROPY_THRESHOLD: f32 = 3.6;
/// Entropy is only considered for labels at least this long.
pub const DEFAULT_MIN_ENTROPY_LABEL_LEN: usize = 16;
/// Default maximum label count before a name is suspicious.
pub const DEFAULT_MAX_LABELS: usize = 9;
/// Default NXDOMAIN negative-cache TTL in seconds.
pub const DEFAULT_NXDOMAIN_TTL: u32 = 60;
/// Default bound on retained hits.
pub const DEFAULT_MAX_HITS: usize = 1024;
/// Default maximum accepted UDP packet size.
pub const DEFAULT_MAX_PACKET_BYTES: usize = 4096;

/// Verdict for one DNS query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsVerdict {
    /// Explicitly allowed (or no heuristic fired).
    Allow,
    /// Blocked with an NXDOMAIN response carrying an SOA TTL.
    #[serde(rename = "nxdomain")]
    NxDomain,
    /// Blocked with a forged `A` answer pointing at the sinkhole address.
    Sinkhole,
    /// Blocked silently (no response is sent).
    Drop,
    /// Observe-only: would have been blocked, but the query is allowed and
    /// only recorded (audit-only mode).
    Audit,
}

impl DnsVerdict {
    /// All verdicts in declaration order.
    pub const ALL: [DnsVerdict; 5] = [
        DnsVerdict::Allow,
        DnsVerdict::NxDomain,
        DnsVerdict::Sinkhole,
        DnsVerdict::Drop,
        DnsVerdict::Audit,
    ];

    /// Stable lowercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            DnsVerdict::Allow => "allow",
            DnsVerdict::NxDomain => "nxdomain",
            DnsVerdict::Sinkhole => "sinkhole",
            DnsVerdict::Drop => "drop",
            DnsVerdict::Audit => "audit",
        }
    }

    /// True when the verdict suppresses the query (NXDOMAIN, sinkhole or drop).
    pub const fn is_blocking(self) -> bool {
        matches!(
            self,
            DnsVerdict::NxDomain | DnsVerdict::Sinkhole | DnsVerdict::Drop
        )
    }
}

impl fmt::Display for DnsVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the server does when a name is blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum BlockResponse {
    /// Reply NXDOMAIN with an SOA whose TTL/negative-cache minimum is `ttl`.
    #[serde(rename = "nxdomain")]
    NxDomain {
        /// TTL in seconds.
        ttl: u32,
    },
    /// Reply with an `A` answer equal to `ipv4` and TTL `ttl` (NODATA for
    /// non-A queries).
    Sinkhole {
        /// Sinkhole IPv4 address (default loopback when built by helpers).
        ipv4: Ipv4Addr,
        /// TTL in seconds.
        ttl: u32,
    },
    /// Send no response at all.
    Drop,
}

impl Default for BlockResponse {
    fn default() -> Self {
        BlockResponse::NxDomain {
            ttl: DEFAULT_NXDOMAIN_TTL,
        }
    }
}

impl BlockResponse {
    /// Verdict this response mode produces for a blocked query.
    pub const fn verdict(self) -> DnsVerdict {
        match self {
            BlockResponse::NxDomain { .. } => DnsVerdict::NxDomain,
            BlockResponse::Sinkhole { .. } => DnsVerdict::Sinkhole,
            BlockResponse::Drop => DnsVerdict::Drop,
        }
    }

    /// TTL carried by the response (`0` for drop).
    pub const fn ttl(self) -> u32 {
        match self {
            BlockResponse::NxDomain { ttl } | BlockResponse::Sinkhole { ttl, .. } => ttl,
            BlockResponse::Drop => 0,
        }
    }
}

/// Complete configuration for the DNS sinkhole policy and server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsSinkPolicy {
    /// Monotonic policy revision copied into every hit and ledger event.
    pub revision: u64,
    /// Names that are always blocked, at the apex or any subdomain. A `*.`
    /// prefix restricts the match to strict subdomains.
    pub blocked_suffixes: Vec<String>,
    /// Names that are always allowed (checked before blocked entries and
    /// heuristics); same suffix semantics as `blocked_suffixes`.
    pub allow_suffixes: Vec<String>,
    /// A label longer than this is suspicious.
    pub long_label_threshold: usize,
    /// Per-label Shannon entropy (bits/char) at or above which a label of at
    /// least `min_entropy_label_len` characters is suspicious.
    pub high_entropy_threshold: f32,
    /// Minimum label length before entropy is considered.
    pub min_entropy_label_len: usize,
    /// More labels than this is suspicious.
    pub max_labels: usize,
    /// Response mode for blocked names (NXDOMAIN by default).
    pub block_response: BlockResponse,
    /// When true, suspicious/blocked names produce the `Audit` verdict and are
    /// allowed through instead of being blocked.
    pub audit_only: bool,
    /// Optional recursive upstream. When `None`, an `Allow` verdict is answered
    /// with REFUSED (the sinkhole is not an open resolver).
    pub upstream: Option<SocketAddr>,
    /// Maximum number of hits retained in memory (oldest are dropped).
    pub max_hits: usize,
    /// Maximum UDP packet size accepted by the server.
    pub max_packet_bytes: usize,
}

impl Default for DnsSinkPolicy {
    fn default() -> Self {
        Self {
            revision: 1,
            blocked_suffixes: Vec::new(),
            allow_suffixes: Vec::new(),
            long_label_threshold: DEFAULT_LONG_LABEL_THRESHOLD,
            high_entropy_threshold: DEFAULT_HIGH_ENTROPY_THRESHOLD,
            min_entropy_label_len: DEFAULT_MIN_ENTROPY_LABEL_LEN,
            max_labels: DEFAULT_MAX_LABELS,
            block_response: BlockResponse::default(),
            audit_only: false,
            upstream: None,
            max_hits: DEFAULT_MAX_HITS,
            max_packet_bytes: DEFAULT_MAX_PACKET_BYTES,
        }
    }
}

impl DnsSinkPolicy {
    /// Start from the default policy.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an explicitly blocked suffix (builder form).
    pub fn block_suffix(mut self, suffix: impl Into<String>) -> Self {
        self.blocked_suffixes.push(suffix.into());
        self
    }

    /// Add an explicitly allowed suffix (builder form).
    pub fn allow_suffix(mut self, suffix: impl Into<String>) -> Self {
        self.allow_suffixes.push(suffix.into());
        self
    }

    /// Use a loopback `A` sinkhole response instead of NXDOMAIN.
    pub fn sinkhole(mut self, ipv4: Ipv4Addr, ttl: u32) -> Self {
        self.block_response = BlockResponse::Sinkhole { ipv4, ttl };
        self
    }

    /// Switch to audit-only (record but do not block) or back.
    pub fn audit_only(mut self, audit_only: bool) -> Self {
        self.audit_only = audit_only;
        self
    }

    /// Validate fields and suffix tables.
    pub fn validate(&self) -> Result<(), DnsError> {
        if self.long_label_threshold == 0 || self.long_label_threshold > 253 {
            return Err(DnsError::InvalidPolicy(format!(
                "long_label_threshold {} must be in 1..=253",
                self.long_label_threshold
            )));
        }
        if !self.high_entropy_threshold.is_finite()
            || self.high_entropy_threshold < 0.0
            || self.high_entropy_threshold > 16.0
        {
            return Err(DnsError::InvalidPolicy(format!(
                "high_entropy_threshold {} must be finite and in 0..=16",
                self.high_entropy_threshold
            )));
        }
        if self.min_entropy_label_len == 0 || self.min_entropy_label_len > 63 {
            return Err(DnsError::InvalidPolicy(format!(
                "min_entropy_label_len {} must be in 1..=63",
                self.min_entropy_label_len
            )));
        }
        if self.max_labels == 0 || self.max_labels > 128 {
            return Err(DnsError::InvalidPolicy(format!(
                "max_labels {} must be in 1..=128",
                self.max_labels
            )));
        }
        if self.max_hits == 0 {
            return Err(DnsError::InvalidPolicy(
                "max_hits must be at least 1".to_string(),
            ));
        }
        if self.max_packet_bytes < 512 || self.max_packet_bytes > 65_535 {
            return Err(DnsError::InvalidPolicy(format!(
                "max_packet_bytes {} must be in 512..=65535",
                self.max_packet_bytes
            )));
        }
        if let Some(upstream) = self.upstream {
            if upstream.port() == 0 {
                return Err(DnsError::InvalidPolicy(
                    "upstream must have a non-zero port".to_string(),
                ));
            }
        }
        // Validate suffix tables without constructing them twice.
        SuffixTable::from_entries(&self.blocked_suffixes)?;
        SuffixTable::from_entries(&self.allow_suffixes)?;
        Ok(())
    }

    /// Compile suffix tables once; use this for repeated evaluation.
    pub fn compile(self) -> Result<CompiledDnsPolicy, DnsError> {
        CompiledDnsPolicy::compile(self)
    }

    /// Convenience: compile and evaluate a single query. For hot paths compile
    /// once with [`DnsSinkPolicy::compile`].
    pub fn evaluate(&self, qname: &str, qtype: u16) -> DnsDecision {
        match CompiledDnsPolicy::compile(self.clone()) {
            Ok(compiled) => compiled.evaluate(qname, qtype),
            Err(error) => DnsDecision {
                verdict: DnsVerdict::Drop,
                reason: format!("invalid_policy: {error}"),
                matched: None,
                features: DnsFeatures::extract(qname),
            },
        }
    }
}

/// A compiled suffix table: exact suffixes match the apex and subdomains,
/// `*.` wildcard suffixes match strict subdomains only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SuffixTable {
    exact: BTreeSet<String>,
    wildcard: BTreeSet<String>,
}

fn normalise_suffix(entry: &str) -> Result<(String, bool), DnsError> {
    let trimmed = entry.trim();
    let (rest, wildcard) = match trimmed.strip_prefix("*.") {
        Some(rest) => (rest, true),
        None => (trimmed, false),
    };
    let rest = rest.strip_prefix('.').unwrap_or(rest);
    let domain = rest.trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return Err(DnsError::InvalidPolicy(format!(
            "empty suffix entry `{entry}`"
        )));
    }
    if domain.len() > 253 {
        return Err(DnsError::InvalidPolicy(format!(
            "suffix `{entry}` exceeds 253 characters"
        )));
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DnsError::InvalidPolicy(format!(
                "suffix `{entry}` has an invalid label"
            )));
        }
        if !label
            .bytes()
            .all(|byte| (0x21..=0x7E).contains(&byte) && byte != b'.')
        {
            return Err(DnsError::InvalidPolicy(format!(
                "suffix `{entry}` contains non-printable characters"
            )));
        }
    }
    Ok((domain, wildcard))
}

impl SuffixTable {
    /// Build a table from textual suffix entries.
    pub fn from_entries(entries: &[String]) -> Result<Self, DnsError> {
        let mut table = Self::default();
        for entry in entries {
            let (domain, wildcard) = normalise_suffix(entry)?;
            if wildcard {
                table.wildcard.insert(domain);
            } else {
                table.exact.insert(domain);
            }
        }
        Ok(table)
    }

    /// Return the matched suffix when `qname` matches, else `None`.
    ///
    /// Matching is at label boundaries and ASCII case-insensitive. Exact
    /// entries match the apex or any subdomain; wildcard entries match strict
    /// subdomains only.
    pub fn matches(&self, qname: &str) -> Option<String> {
        let q = qname.trim().trim_end_matches('.').to_ascii_lowercase();
        if q.is_empty() {
            return None;
        }
        if self.exact.contains(&q) {
            return Some(q);
        }
        let mut rest = q.as_str();
        while let Some(position) = rest.find('.') {
            rest = &rest[position + 1..];
            if rest.is_empty() {
                break;
            }
            if self.exact.contains(rest) || self.wildcard.contains(rest) {
                return Some(rest.to_string());
            }
        }
        None
    }

    /// Number of entries in the table.
    pub fn len(&self) -> usize {
        self.exact.len() + self.wildcard.len()
    }

    /// True when the table has no entries.
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.wildcard.is_empty()
    }
}

/// Lexical features extracted from a query name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsFeatures {
    /// Query name, trimmed, without a trailing dot, original case preserved.
    pub qname: String,
    /// Sum of label lengths (characters excluding dots).
    pub total_chars: usize,
    /// Characters left of the last two labels (the subdomain portion).
    pub subdomain_chars: usize,
    /// ASCII digit count in the name (excluding dots).
    pub digit_count: usize,
    /// ASCII uppercase count in the name (excluding dots).
    pub uppercase_count: usize,
    /// Shannon entropy (bits per character) over all label characters.
    pub entropy: f32,
    /// Dots inside the subdomain portion (`labels - 3`, saturating).
    pub subdomain_periods: usize,
    /// Length of the longest label.
    pub longest_label: usize,
    /// Mean label length.
    pub average_label_len: f32,
    /// Shannon entropy of the highest-entropy label (bits per character).
    pub max_label_entropy: f32,
    /// Number of labels.
    pub label_count: usize,
    /// True when a long label looks like a hex-encoded payload.
    pub hex_label: bool,
    /// True when a long label looks like a base32-encoded payload.
    pub base32_label: bool,
}

fn shannon_entropy(bytes: &[u8]) -> f32 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for byte in bytes {
        counts[usize::from(*byte)] += 1;
    }
    let len = bytes.len() as f32;
    let mut entropy = 0.0f32;
    for count in counts {
        if count == 0 {
            continue;
        }
        let probability = count as f32 / len;
        entropy -= probability * probability.log2();
    }
    entropy
}

fn looks_hex(label: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    lower.len() >= 20
        && lower.bytes().all(|byte| byte.is_ascii_hexdigit())
        && lower.bytes().any(|byte| byte.is_ascii_digit())
        && lower.bytes().any(|byte| byte.is_ascii_alphabetic())
}

fn looks_base32(label: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    let alphabet_ok = lower
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte));
    lower.len() >= 24
        && alphabet_ok
        && lower.bytes().any(|byte| byte.is_ascii_digit())
        && lower.bytes().any(|byte| byte.is_ascii_alphabetic())
        && shannon_entropy(lower.as_bytes()) >= 3.0
}

impl DnsFeatures {
    /// Extract lexical features from `qname`. Never panics; invalid-looking
    /// names simply produce features that the heuristics can judge.
    pub fn extract(qname: &str) -> Self {
        let trimmed = qname.trim().trim_end_matches('.').trim_start_matches('.');
        let labels: Vec<&str> = if trimmed.is_empty() {
            Vec::new()
        } else {
            trimmed.split('.').collect()
        };
        let label_count = labels.len();
        let total_chars: usize = labels.iter().map(|label| label.len()).sum();
        let subdomain_chars: usize = if label_count > 2 {
            labels[..label_count - 2]
                .iter()
                .map(|label| label.len())
                .sum()
        } else {
            0
        };
        let digit_count = trimmed.bytes().filter(|byte| byte.is_ascii_digit()).count();
        let uppercase_count = trimmed
            .bytes()
            .filter(|byte| byte.is_ascii_uppercase())
            .count();
        let concatenated: Vec<u8> = labels.iter().flat_map(|label| label.bytes()).collect();
        let entropy = shannon_entropy(&concatenated);
        let max_label_entropy = labels
            .iter()
            .map(|label| shannon_entropy(label.as_bytes()))
            .fold(0.0f32, f32::max);
        let longest_label = labels.iter().map(|label| label.len()).max().unwrap_or(0);
        let average_label_len = if label_count == 0 {
            0.0
        } else {
            total_chars as f32 / label_count as f32
        };
        let hex_label = labels.iter().any(|label| looks_hex(label));
        let base32_label = labels.iter().any(|label| looks_base32(label));

        Self {
            qname: trimmed.to_string(),
            total_chars,
            subdomain_chars,
            digit_count,
            uppercase_count,
            entropy,
            subdomain_periods: label_count.saturating_sub(3),
            longest_label,
            average_label_len,
            max_label_entropy,
            label_count,
            hex_label,
            base32_label,
        }
    }
}

/// Policy verdict plus the evidence that produced it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsDecision {
    /// Final verdict.
    pub verdict: DnsVerdict,
    /// Deterministic explanation, e.g. `explicit_allow`, `blocked_suffix`,
    /// `heuristic: long_label(43>40); hex_label`, `default_allow`.
    pub reason: String,
    /// Suffix entry that matched, when the verdict came from the suffix tables.
    pub matched: Option<String>,
    /// Lexical features extracted from the query name.
    pub features: DnsFeatures,
}

/// Records one handled DNS query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsHit {
    /// UDP source address of the query.
    pub source: SocketAddr,
    /// Query name (original case, no trailing dot).
    pub qname: String,
    /// Query type mnemonic (`A`, `AAAA`, `TXT`, …).
    pub qtype: String,
    /// Numeric query type code.
    pub qtype_code: u16,
    /// Policy verdict.
    pub verdict: DnsVerdict,
    /// Unix timestamp in microseconds when the query was handled.
    pub ts: i64,
    /// Maximum per-label Shannon entropy (bits/character).
    pub entropy: f32,
    /// Policy revision that produced the verdict.
    pub policy_revision: u64,
    /// Decision reason (for ledgers and operator review).
    pub reason: String,
}

impl DnsHit {
    /// Build a hit from a parsed query and its decision.
    pub fn from_query(
        source: SocketAddr,
        query: &DnsQuery,
        decision: &DnsDecision,
        policy_revision: u64,
        ts: i64,
    ) -> Self {
        Self {
            source,
            qname: query.qname.clone(),
            qtype: qtype_name(query.qtype),
            qtype_code: query.qtype,
            verdict: decision.verdict,
            ts,
            entropy: decision.features.max_label_entropy,
            policy_revision,
            reason: decision.reason.clone(),
        }
    }
}

/// A DNS policy with its suffix tables precompiled for hot-path evaluation.
#[derive(Debug, Clone)]
pub struct CompiledDnsPolicy {
    policy: DnsSinkPolicy,
    allowed: SuffixTable,
    blocked: SuffixTable,
}

impl CompiledDnsPolicy {
    /// Validate `policy` and build the suffix tables.
    pub fn compile(policy: DnsSinkPolicy) -> Result<Self, DnsError> {
        policy.validate()?;
        let allowed = SuffixTable::from_entries(&policy.allow_suffixes)?;
        let blocked = SuffixTable::from_entries(&policy.blocked_suffixes)?;
        Ok(Self {
            policy,
            allowed,
            blocked,
        })
    }

    /// The underlying policy.
    pub fn policy(&self) -> &DnsSinkPolicy {
        &self.policy
    }

    /// Evaluate a query name (and numeric qtype) deterministically.
    ///
    /// Order: explicit allow → explicit block → lexical heuristics → allow.
    /// When `audit_only` is set, blocked/suspicious names receive the `Audit`
    /// verdict instead of the blocking verdict.
    pub fn evaluate(&self, qname: &str, _qtype: u16) -> DnsDecision {
        let features = DnsFeatures::extract(qname);
        let lower = features.qname.to_ascii_lowercase();
        let block_verdict = if self.policy.audit_only {
            DnsVerdict::Audit
        } else {
            self.policy.block_response.verdict()
        };

        if lower.is_empty() {
            return DnsDecision {
                verdict: DnsVerdict::Allow,
                reason: "empty_qname".to_string(),
                matched: None,
                features,
            };
        }

        if let Some(matched) = self.allowed.matches(&lower) {
            return DnsDecision {
                verdict: DnsVerdict::Allow,
                reason: "explicit_allow".to_string(),
                matched: Some(matched),
                features,
            };
        }

        if let Some(matched) = self.blocked.matches(&lower) {
            return DnsDecision {
                verdict: block_verdict,
                reason: "blocked_suffix".to_string(),
                matched: Some(matched),
                features,
            };
        }

        let mut reasons: Vec<String> = Vec::new();
        if features.label_count > self.policy.max_labels {
            reasons.push(format!(
                "label_count({}>{})",
                features.label_count, self.policy.max_labels
            ));
        }
        if features.longest_label > self.policy.long_label_threshold {
            reasons.push(format!(
                "long_label({}>{})",
                features.longest_label, self.policy.long_label_threshold
            ));
        }
        if features.longest_label >= self.policy.min_entropy_label_len
            && features.max_label_entropy >= self.policy.high_entropy_threshold
        {
            reasons.push(format!(
                "high_entropy({:.2}>={:.2})",
                features.max_label_entropy, self.policy.high_entropy_threshold
            ));
        }
        if features.hex_label {
            reasons.push("hex_label".to_string());
        }
        if features.base32_label {
            reasons.push("base32_label".to_string());
        }

        if reasons.is_empty() {
            DnsDecision {
                verdict: DnsVerdict::Allow,
                reason: "default_allow".to_string(),
                matched: None,
                features,
            }
        } else {
            DnsDecision {
                verdict: block_verdict,
                reason: format!("heuristic: {}", reasons.join("; ")),
                matched: None,
                features,
            }
        }
    }
}

/// Build a hit for a decision without going through a full server (tests,
/// replay tools). `query` must be a parsed query.
pub fn hit_for_query(
    source: SocketAddr,
    query: &DnsQuery,
    decision: &DnsDecision,
    policy_revision: u64,
    ts: i64,
) -> DnsHit {
    DnsHit::from_query(source, query, decision, policy_revision, ts)
}

/// Parse a query from raw UDP bytes and evaluate it (helper for unit tests and
/// replay).
pub fn evaluate_packet(
    packet: &[u8],
    compiled: &CompiledDnsPolicy,
) -> Result<(DnsQuery, DnsDecision), DnsError> {
    let query = parse_query(packet)?;
    let decision = compiled.evaluate(&query.qname, query.qtype);
    Ok((query, decision))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::wire::{build_query, TYPE_A};

    #[test]
    fn suffix_table_exact_matches_apex_and_subdomains() {
        let table = SuffixTable::from_entries(&["example.com".to_string()]).unwrap();
        assert_eq!(table.matches("example.com").as_deref(), Some("example.com"));
        assert_eq!(
            table.matches("a.b.example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(table.matches("notexample.com"), None);
        assert_eq!(table.matches("example.com.evil.net"), None);
        assert_eq!(
            table.matches("EXAMPLE.COM.").as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn suffix_table_wildcard_requires_a_subdomain() {
        let table = SuffixTable::from_entries(&["*.example.com".to_string()]).unwrap();
        assert_eq!(table.matches("example.com"), None);
        assert_eq!(
            table.matches("api.example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            table.matches("deep.api.example.com").as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn features_are_deterministic_and_meaningful() {
        let benign = DnsFeatures::extract("api.example.com");
        assert_eq!(benign.qname, "api.example.com");
        assert_eq!(benign.label_count, 3);
        assert_eq!(benign.longest_label, 7);
        assert_eq!(benign.subdomain_chars, 3);
        assert_eq!(benign.subdomain_periods, 0);
        assert_eq!(benign.digit_count, 0);
        assert_eq!(benign.uppercase_count, 0);
        assert!(!benign.hex_label);
        assert!(!benign.base32_label);

        let hex = DnsFeatures::extract("a3f9c2b8e1d047a6c9f2b8e1d047a6c9.evil.com");
        assert!(hex.hex_label, "hex payload label detected");
        assert!(hex.longest_label >= 20);
        assert!(
            hex.max_label_entropy > 3.6,
            "entropy {}",
            hex.max_label_entropy
        );

        let base32 = DnsFeatures::extract("mfrggzdfmztwq2lknnwg23tpobyxe43u.c2.example");
        assert!(base32.base32_label, "base32 payload label detected");
        assert!(base32.max_label_entropy >= 3.0);

        let mixed = DnsFeatures::extract("AbC123.example.com");
        assert_eq!(mixed.uppercase_count, 2);
        assert_eq!(mixed.digit_count, 3);
        let deep = DnsFeatures::extract("a.b.c.d.e.example.com");
        assert_eq!(deep.subdomain_periods, 4);
        assert_eq!(deep.subdomain_chars, 5);

        // Deterministic across calls.
        assert_eq!(DnsFeatures::extract("api.example.com"), benign);
        assert_eq!(
            DnsFeatures::extract("a.example.com.").qname,
            "a.example.com"
        );
    }

    #[test]
    fn entropy_extremes() {
        let flat = DnsFeatures::extract("aaaa.aaaa");
        assert_eq!(flat.max_label_entropy, 0.0);
        let distinct = DnsFeatures::extract("abcdefghijklmnop.example.com");
        assert!((distinct.max_label_entropy - 4.0).abs() < 0.01);
        assert_eq!(DnsFeatures::extract("").entropy, 0.0);
    }

    #[test]
    fn allowlist_wins_over_blocklist_and_heuristics() {
        let policy = DnsSinkPolicy::new()
            .block_suffix("example.com")
            .allow_suffix("api.example.com")
            .allow_suffix("*.trusted.example");
        let compiled = policy.compile().unwrap();
        let allowed = compiled.evaluate("api.example.com", TYPE_A);
        assert_eq!(allowed.verdict, DnsVerdict::Allow);
        assert_eq!(allowed.reason, "explicit_allow");
        assert_eq!(allowed.matched.as_deref(), Some("api.example.com"));

        let blocked = compiled.evaluate("www.example.com", TYPE_A);
        assert_eq!(blocked.verdict, DnsVerdict::NxDomain);
        assert_eq!(blocked.reason, "blocked_suffix");
        assert_eq!(blocked.matched.as_deref(), Some("example.com"));

        let wildcard = compiled.evaluate("x.trusted.example", TYPE_A);
        assert_eq!(wildcard.verdict, DnsVerdict::Allow);
        let apex = compiled.evaluate("trusted.example", TYPE_A);
        assert_eq!(apex.verdict, DnsVerdict::Allow, "apex allowed by default");
    }

    #[test]
    fn heuristics_block_long_entropy_and_encoded_labels() {
        let compiled = DnsSinkPolicy::default().compile().unwrap();

        let long = format!("{}.example.com", "a".repeat(41));
        let decision = compiled.evaluate(&long, TYPE_A);
        assert_eq!(decision.verdict, DnsVerdict::NxDomain);
        assert!(
            decision.reason.contains("long_label"),
            "{}",
            decision.reason
        );

        let hex = compiled.evaluate("a3f9c2b8e1d047a6c9f2b8e1d047a6c9.evil.com", TYPE_A);
        assert_eq!(hex.verdict, DnsVerdict::NxDomain);
        assert!(hex.reason.contains("hex_label"), "{}", hex.reason);

        let base32 = compiled.evaluate("mfrggzdfmztwq2lknnwg23tpobyxe43u.evil.com", TYPE_A);
        assert_eq!(base32.verdict, DnsVerdict::NxDomain);
        assert!(base32.reason.contains("base32_label"), "{}", base32.reason);

        let many_labels = compiled.evaluate("a.b.c.d.e.f.g.h.i.j.example.com", TYPE_A);
        assert_eq!(many_labels.verdict, DnsVerdict::NxDomain);
        assert!(
            many_labels.reason.contains("label_count"),
            "{}",
            many_labels.reason
        );

        let benign = compiled.evaluate("api.example.com", TYPE_A);
        assert_eq!(benign.verdict, DnsVerdict::Allow);
        assert_eq!(benign.reason, "default_allow");
    }

    #[test]
    fn audit_only_records_but_allows() {
        let compiled = DnsSinkPolicy::new()
            .block_suffix("example.com")
            .audit_only(true)
            .compile()
            .unwrap();
        let decision = compiled.evaluate("evil.example.com", TYPE_A);
        assert_eq!(decision.verdict, DnsVerdict::Audit);
        assert!(!decision.verdict.is_blocking());

        let hex = compiled.evaluate("a3f9c2b8e1d047a6c9f2b8e1d047a6c9.evil.net", TYPE_A);
        assert_eq!(hex.verdict, DnsVerdict::Audit);
    }

    #[test]
    fn sinkhole_and_drop_modes_map_to_verdicts() {
        let sinkhole = DnsSinkPolicy::new()
            .block_suffix("evil.example")
            .sinkhole(Ipv4Addr::LOCALHOST, 30)
            .compile()
            .unwrap();
        let decision = sinkhole.evaluate("x.evil.example", TYPE_A);
        assert_eq!(decision.verdict, DnsVerdict::Sinkhole);
        assert_eq!(sinkhole.policy().block_response.ttl(), 30);

        let drop = DnsSinkPolicy::new()
            .block_suffix("evil.example")
            .compile()
            .unwrap();
        let mut policy = drop.policy().clone();
        policy.block_response = BlockResponse::Drop;
        let compiled = policy.compile().unwrap();
        assert_eq!(
            compiled.evaluate("x.evil.example", TYPE_A).verdict,
            DnsVerdict::Drop
        );
        assert!(compiled
            .evaluate("x.evil.example", TYPE_A)
            .verdict
            .is_blocking());
    }

    #[test]
    fn invalid_policies_are_rejected() {
        let mut policy = DnsSinkPolicy::default();
        policy.blocked_suffixes.push(String::new());
        assert!(matches!(policy.compile(), Err(DnsError::InvalidPolicy(_))));

        let mut policy = DnsSinkPolicy::default();
        policy.blocked_suffixes.push("bad suffix".to_string());
        assert!(matches!(policy.compile(), Err(DnsError::InvalidPolicy(_))));

        let mut policy = DnsSinkPolicy::default();
        policy.max_hits = 0;
        assert!(matches!(policy.compile(), Err(DnsError::InvalidPolicy(_))));

        let mut policy = DnsSinkPolicy::default();
        policy.high_entropy_threshold = f32::NAN;
        assert!(matches!(policy.compile(), Err(DnsError::InvalidPolicy(_))));

        let mut policy = DnsSinkPolicy::default();
        policy.upstream = Some("127.0.0.1:0".parse().unwrap());
        assert!(matches!(policy.compile(), Err(DnsError::InvalidPolicy(_))));

        let mut policy = DnsSinkPolicy::default();
        policy.min_entropy_label_len = 64;
        assert!(matches!(policy.compile(), Err(DnsError::InvalidPolicy(_))));
    }

    #[test]
    fn packet_evaluation_produces_a_hit() {
        let packet =
            build_query(0x4242, "a3f9c2b8e1d047a6c9f2b8e1d047a6c9.evil.com", TYPE_A).unwrap();
        let compiled = DnsSinkPolicy::default().compile().unwrap();
        let (query, decision) = evaluate_packet(&packet, &compiled).unwrap();
        let hit = hit_for_query(
            "127.0.0.1:5555".parse().unwrap(),
            &query,
            &decision,
            compiled.policy().revision,
            1_700_000_000_000_000,
        );
        assert_eq!(hit.qname, query.qname);
        assert_eq!(hit.qtype, "A");
        assert_eq!(hit.qtype_code, TYPE_A);
        assert_eq!(hit.verdict, DnsVerdict::NxDomain);
        assert_eq!(hit.policy_revision, 1);
        let expected_source: SocketAddr = "127.0.0.1:5555".parse().unwrap();
        assert_eq!(hit.source, expected_source);
        assert!(hit.entropy > 3.0);
        let json = serde_json::to_string(&hit).unwrap();
        assert!(json.contains("\"verdict\":\"nxdomain\""));
        let back: DnsHit = serde_json::from_str(&json).unwrap();
        assert_eq!(back, hit);
    }
}
