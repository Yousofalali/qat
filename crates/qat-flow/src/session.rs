//! Session-scoped information-flow tracking for `qat proxy --taint-lattice`.
//!
//! The per-call trace the proxy used to assemble had no memory: a secret read
//! in one call and sent in the next was invisible. This module keeps the
//! memory. It is deliberately independent of the proxy: the proxy hands it the
//! strings of every call and of every observed tool result, and receives a
//! decision plus the exact labels to write into the signed record.
//!
//! # Model
//!
//! * Every **allowed** call is treated as a read whose result the agent will
//!   see. When that result is observed, the strings it carries (the result's
//!   string leaves, the string leaves of any JSON document embedded in a
//!   string leaf, and the result's canonical JSON) are stored as *sources*
//!   with the confidentiality of the call that produced them.
//! * A later call is tainted by a source when one of its argument strings
//!   contains a stored source string verbatim, or contains a stored
//!   *fingerprint*: a hex or base64 run, or a whole whitespace-delimited token,
//!   of at least [`MIN_FINGERPRINT_LEN`] characters taken from a SECRET
//!   source. The call's confidentiality is the join of its own label and every
//!   matched source.
//! * Independently, the session keeps a **high-water mark**: the highest
//!   confidentiality any allowed call has carried. It is raised when a call is
//!   allowed, not when its result arrives, so a result that has not been
//!   observed yet cannot open a window. An egress call whose own label is
//!   below the high-water mark is blocked unless the operator has enabled
//!   [`FlowPolicy::FingerprintOnly`].
//! * An operator declassifies by fingerprint (`qat flow declassify`). A
//!   declassified fingerprint no longer taints later calls, and a high-water
//!   block is lifted only when every SECRET source behind the high-water mark
//!   has had all of its fingerprints declassified. Declassification never
//!   lowers a call's own label.
//!
//! # Guarantee
//!
//! With the default [`FlowPolicy::HighWater`], an egress call is forwarded
//! only if no allowed call earlier in the session carried SECRET
//! confidentiality (or every such source was declassified by the operator),
//! and no argument of the call contains a stored SECRET string or
//! fingerprint. The proxy cannot see inside the model, so a secret the model
//! rewrites (re-encoded, split, or paraphrased) before sending it is caught by
//! the high-water mark, which does not depend on the bytes. What is **not**
//! caught: a secret that entered the session before `--taint-lattice` was
//! enabled, through a channel other than an allowed `tools/call` result, or
//! through a result the proxy could not parse; and a non-egress call is never
//! blocked by this layer.
//!
//! Raw source strings live only in proxy memory. The signed record carries
//! BLAKE3 fingerprints, never the values.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::lattice::{Confidentiality, Integrity, Taint};

/// Schema id written into every record's `taint_flow` attribute.
pub const FLOW_SCHEMA: &str = "qat-taint-flow/1";
/// Schema id of the operator declassification file.
pub const DECLASSIFY_SCHEMA: &str = "qat-taint-declassify/1";
/// Domain separator hashed in front of every source string.
pub const SOURCE_DOMAIN: &[u8] = b"qat-taint-source/1\0";
/// Shortest run (hex, base64 or token) taken as a fingerprint of a SECRET source.
pub const MIN_FINGERPRINT_LEN: usize = 16;
/// Shortest source string stored for verbatim matching.
pub const MIN_SOURCE_LEN: usize = 8;
/// Longest source string stored for verbatim matching; longer strings are
/// covered by their fingerprints only.
pub const MAX_SOURCE_LEN: usize = 4096;
/// Cap on stored source strings per session; exceeding it fails closed.
pub const MAX_SOURCES: usize = 8192;
/// Cap on stored fingerprints per session; exceeding it fails closed.
pub const MAX_FINGERPRINTS: usize = 65536;
/// Maximum nesting walked when collecting strings.
pub const MAX_DEPTH: usize = 64;

/// Argument keys and values that mark a call as a SECRET source. Matching is
/// a case-insensitive substring test.
pub const SECRET_MARKERS: &[&str] = &[
    "secret",
    "password",
    "passwd",
    "credential",
    "private_key",
    "privatekey",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "auth_token",
    "id_rsa",
    ".ssh",
    ".env",
    "canary",
    "bearer",
    "token",
];

/// How strictly the session high-water mark gates egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FlowPolicy {
    /// Default. After any SECRET read, every egress call is blocked until the
    /// operator declassifies the sources behind the high-water mark.
    HighWater,
    /// Egress is blocked only when an argument carries a stored SECRET string
    /// or fingerprint. A rewritten secret is not caught in this mode.
    FingerprintOnly,
}

impl FlowPolicy {
    /// Stable wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            FlowPolicy::HighWater => "high-water",
            FlowPolicy::FingerprintOnly => "fingerprint-only",
        }
    }

    /// Parse a policy name.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "high-water" | "highwater" | "strict" => Some(FlowPolicy::HighWater),
            "fingerprint-only" | "fingerprint" => Some(FlowPolicy::FingerprintOnly),
            _ => None,
        }
    }
}

/// Operator declassifications loaded from a `qat-taint-declassify/1` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Declassifications {
    fingerprints: BTreeSet<String>,
}

/// On-disk shape of the declassification file.
#[derive(Debug, Deserialize)]
struct DeclassifyFile {
    schema: String,
    #[serde(default)]
    fingerprints: Vec<String>,
}

impl Declassifications {
    /// Parse a declassification document. Unknown schemas and malformed
    /// fingerprints are errors: a file the proxy cannot read must not be
    /// treated as "nothing declassified" silently, nor as "everything".
    pub fn from_json_str(text: &str) -> Result<Self, String> {
        let file: DeclassifyFile = serde_json::from_str(text)
            .map_err(|error| format!("declassification file is not valid JSON: {error}"))?;
        if file.schema != DECLASSIFY_SCHEMA {
            return Err(format!(
                "declassification file schema {:?} is not {DECLASSIFY_SCHEMA:?}",
                file.schema
            ));
        }
        let mut fingerprints = BTreeSet::new();
        for fingerprint in file.fingerprints {
            let normalized = fingerprint.trim().to_ascii_lowercase();
            if normalized.len() != 64 || !normalized.chars().all(|ch| ch.is_ascii_hexdigit()) {
                return Err(format!(
                    "declassification fingerprint {fingerprint:?} is not a 64-character BLAKE3 hex digest"
                ));
            }
            fingerprints.insert(normalized);
        }
        Ok(Self { fingerprints })
    }

    /// Number of declassified fingerprints.
    pub fn len(&self) -> usize {
        self.fingerprints.len()
    }

    /// True when nothing is declassified.
    pub fn is_empty(&self) -> bool {
        self.fingerprints.is_empty()
    }

    /// True when `fingerprint` was declassified by the operator.
    pub fn contains(&self, fingerprint: &str) -> bool {
        self.fingerprints.contains(fingerprint)
    }
}

/// BLAKE3 fingerprint of one source string (domain-separated).
pub fn fingerprint(text: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SOURCE_DOMAIN);
    hasher.update(text.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// True when `text` contains a [`SECRET_MARKERS`] entry (case-insensitive).
pub fn contains_secret_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    SECRET_MARKERS.iter().any(|marker| lower.contains(marker))
}

/// Collect every string key and string leaf under `value`. Fails (`Err`) when
/// nesting exceeds [`MAX_DEPTH`]; callers must fail closed.
pub fn collect_strings(value: &Value) -> Result<Vec<String>, ()> {
    let mut strings = Vec::new();
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    while let Some((current, depth)) = stack.pop() {
        if depth > MAX_DEPTH {
            return Err(());
        }
        match current {
            Value::Object(map) => {
                for (key, child) in map {
                    if !key.trim().is_empty() {
                        strings.push(key.clone());
                    }
                    stack.push((child, depth + 1));
                }
            }
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Value::String(text) => strings.push(text.clone()),
            _ => {}
        }
    }
    Ok(strings)
}

/// Strings carried by a tool result: every string leaf, the string leaves of
/// any JSON document embedded in a string leaf (MCP servers commonly return
/// file contents as text), and the canonical JSON of the whole result.
pub fn result_strings(result: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let leaves = collect_strings(result).unwrap_or_default();
    for leaf in leaves {
        let trimmed = leaf.trim();
        if (trimmed.starts_with('{') || trimmed.starts_with('[')) && trimmed.len() <= 1 << 20 {
            if let Ok(embedded) = serde_json::from_str::<Value>(trimmed) {
                if let Ok(inner) = collect_strings(&embedded) {
                    out.extend(inner);
                }
            }
        }
        out.push(leaf);
    }
    if let Ok(canonical) = serde_json::to_string(result) {
        out.push(canonical);
    }
    out
}

fn is_hex_char(ch: char) -> bool {
    ch.is_ascii_hexdigit()
}

fn is_base64_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=' | '-' | '_')
}

/// Fingerprints of one SECRET source string: maximal hex runs, maximal base64
/// runs and whitespace-delimited tokens, each at least
/// [`MIN_FINGERPRINT_LEN`] characters, plus the whole trimmed string when it
/// is short enough. Hex runs are lowercased so case changes do not evade the
/// match; base64 and tokens are kept verbatim.
pub fn fingerprints_of(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let trimmed = text.trim();
    if trimmed.len() >= MIN_FINGERPRINT_LEN && trimmed.len() <= MAX_SOURCE_LEN {
        out.insert(fingerprint(trimmed));
    }
    let chars: Vec<char> = text.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        if is_hex_char(chars[index]) {
            let start = index;
            while index < chars.len() && is_hex_char(chars[index]) {
                index += 1;
            }
            if index - start >= MIN_FINGERPRINT_LEN {
                let run: String = chars[start..index]
                    .iter()
                    .collect::<String>()
                    .to_ascii_lowercase();
                out.insert(fingerprint(&run));
            }
        } else {
            index += 1;
        }
    }
    let mut index = 0;
    while index < chars.len() {
        if is_base64_char(chars[index]) {
            let start = index;
            while index < chars.len() && is_base64_char(chars[index]) {
                index += 1;
            }
            if index - start >= MIN_FINGERPRINT_LEN {
                let run: String = chars[start..index].iter().collect();
                out.insert(fingerprint(&run));
            }
        } else {
            index += 1;
        }
    }
    for token in text.split_whitespace() {
        let token = token.trim_matches(|ch: char| matches!(ch, '"' | '\'' | ',' | ';' | '(' | ')'));
        if token.len() >= MIN_FINGERPRINT_LEN && token.len() <= MAX_SOURCE_LEN {
            out.insert(fingerprint(token));
        }
    }
    out
}

/// Candidate fingerprints carried by one argument string of a later call: the
/// same runs and tokens as [`fingerprints_of`], without the length cap on the
/// whole string, so a secret pasted inside a longer body is still found.
pub fn candidate_fingerprints(text: &str) -> BTreeSet<String> {
    let mut out = fingerprints_of(text);
    let trimmed = text.trim();
    if trimmed.len() > MAX_SOURCE_LEN {
        out.insert(fingerprint(trimmed));
    }
    out
}

/// One stored source: a string an earlier allowed call returned.
#[derive(Debug, Clone)]
struct Source {
    text: String,
    confidentiality: Confidentiality,
    call_index: usize,
    fingerprints: BTreeSet<String>,
}

impl Source {
    /// Fingerprints stored for this source (empty for non-SECRET sources).
    pub fn fingerprints(&self) -> &BTreeSet<String> {
        &self.fingerprints
    }
}

/// A SECRET read that raised the high-water mark.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretRead {
    /// Proxy call index of the read.
    pub call_index: usize,
    /// Tool that was called.
    pub tool: String,
    /// Fingerprints of every string the read returned (empty until the result
    /// is observed).
    pub fingerprints: BTreeSet<String>,
    /// True once the result has been observed.
    pub observed: bool,
}

/// Why a call was tainted by the session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowMatch {
    /// `verbatim` (an argument contains a stored source string) or
    /// `fingerprint` (an argument carries a stored run or token).
    pub kind: String,
    /// Fingerprint of the matched source string or run.
    pub fingerprint: String,
    /// Confidentiality of the source.
    pub confidentiality: Confidentiality,
    /// Proxy call index of the source read.
    pub source_call: usize,
}

/// The decision for one call plus the labels to record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowDecision {
    /// Schema id ([`FLOW_SCHEMA`]).
    pub schema: String,
    /// Policy in force.
    pub policy: FlowPolicy,
    /// Confidentiality from this call's own arguments and explicit label.
    pub own_confidentiality: Confidentiality,
    /// `own_confidentiality` joined with every matched source.
    pub confidentiality: Confidentiality,
    /// Integrity label recorded for the call.
    pub integrity: Integrity,
    /// Whether the call is an egress sink.
    pub sink: bool,
    /// Session high-water mark before this call.
    pub high_water_before: Confidentiality,
    /// Session high-water mark after this call (raised only when allowed).
    pub high_water_after: Confidentiality,
    /// Sources whose strings or fingerprints appear in this call's arguments.
    pub matches: Vec<FlowMatch>,
    /// True when the high-water mark, not a byte match, caused the block.
    pub high_water_block: bool,
    /// True when the call is blocked.
    pub blocked: bool,
    /// Human-readable rule that produced the verdict.
    pub rule: String,
    /// True when the session state exceeded a cap and the call was denied.
    pub overflow: bool,
}

impl FlowDecision {
    /// The record attributes (`taint_flow`) for the signed ledger node.
    pub fn record_attributes(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// Confidentiality recorded for the call: its own joined label, raised to
    /// the session high-water mark when the high-water rule blocked it, so a
    /// replay of the record reaches the same verdict from the label alone.
    pub fn recorded_confidentiality(&self) -> Confidentiality {
        if self.high_water_block {
            self.confidentiality.max(self.high_water_before)
        } else {
            self.confidentiality
        }
    }

    /// The `qat-flow` label attributes (`confidentiality`, `integrity`,
    /// `sink`) that make a replay of the proof reproduce this decision.
    pub fn label_attributes(&self) -> [(&'static str, Value); 3] {
        [
            (
                "confidentiality",
                Value::String(self.recorded_confidentiality().as_str().to_string()),
            ),
            (
                "integrity",
                Value::String(self.integrity.as_str().to_string()),
            ),
            ("sink", Value::Bool(self.sink)),
        ]
    }
}

/// Session memory for the taint layer.
#[derive(Debug, Clone)]
pub struct SessionFlow {
    policy: FlowPolicy,
    declassified: Declassifications,
    sources: Vec<Source>,
    fingerprints: BTreeMap<String, usize>,
    high_water: Confidentiality,
    secret_reads: Vec<SecretRead>,
    pending: BTreeMap<usize, (String, Confidentiality)>,
    overflow: bool,
}

impl SessionFlow {
    /// New session with the given policy and operator declassifications.
    pub fn new(policy: FlowPolicy, declassified: Declassifications) -> Self {
        Self {
            policy,
            declassified,
            sources: Vec::new(),
            fingerprints: BTreeMap::new(),
            high_water: Confidentiality::Public,
            secret_reads: Vec::new(),
            pending: BTreeMap::new(),
            overflow: false,
        }
    }

    /// Policy in force.
    pub fn policy(&self) -> FlowPolicy {
        self.policy
    }

    /// Current high-water mark.
    pub fn high_water(&self) -> Confidentiality {
        self.high_water
    }

    /// Number of stored source strings.
    pub fn source_count(&self) -> usize {
        self.sources.len()
    }

    /// Number of stored fingerprints across all SECRET sources.
    pub fn fingerprint_count(&self) -> usize {
        self.sources
            .iter()
            .map(|source| source.fingerprints().len())
            .sum()
    }

    /// SECRET reads so far, with the fingerprints an operator can declassify.
    pub fn secret_reads(&self) -> &[SecretRead] {
        &self.secret_reads
    }

    /// True when every fingerprint of every SECRET read has been declassified
    /// (and every SECRET read's result has been observed).
    fn high_water_declassified(&self) -> bool {
        self.secret_reads.iter().all(|read| {
            read.observed
                && !read.fingerprints.is_empty()
                && read
                    .fingerprints
                    .iter()
                    .all(|fingerprint| self.declassified.contains(fingerprint))
        })
    }

    /// Decide one call from its argument strings (keys and values), whether
    /// the caller labelled it SECRET explicitly, and whether it is egress.
    ///
    /// This does not change session state; call [`SessionFlow::commit_allowed`]
    /// when the call is forwarded.
    pub fn evaluate(
        &self,
        strings: &[String],
        explicit_secret: bool,
        egress: bool,
    ) -> FlowDecision {
        let own = if explicit_secret || strings.iter().any(|text| contains_secret_marker(text)) {
            Confidentiality::Secret
        } else {
            Confidentiality::Internal
        };
        let mut matches: Vec<FlowMatch> = Vec::new();
        let mut confidentiality = own;
        for text in strings {
            for source in &self.sources {
                // Only SECRET sources propagate by bytes; INTERNAL reads are
                // covered by the high-water mark alone.
                if source.confidentiality != Confidentiality::Secret || source.text.is_empty() {
                    continue;
                }
                if source.text.len() >= MIN_SOURCE_LEN && text.contains(&source.text) {
                    let fp = fingerprint(&source.text);
                    if self.declassified.contains(&fp) {
                        continue;
                    }
                    if !matches.iter().any(|m| m.fingerprint == fp) {
                        matches.push(FlowMatch {
                            kind: "verbatim".to_string(),
                            fingerprint: fp,
                            confidentiality: source.confidentiality,
                            source_call: source.call_index,
                        });
                    }
                    confidentiality = confidentiality.max(source.confidentiality);
                }
            }
            for candidate in candidate_fingerprints(text) {
                if let Some(&source_index) = self.fingerprints.get(&candidate) {
                    if self.declassified.contains(&candidate) {
                        continue;
                    }
                    let source = &self.sources[source_index];
                    if !matches.iter().any(|m| m.fingerprint == candidate) {
                        matches.push(FlowMatch {
                            kind: "fingerprint".to_string(),
                            fingerprint: candidate,
                            confidentiality: source.confidentiality,
                            source_call: source.call_index,
                        });
                    }
                    confidentiality = confidentiality.max(source.confidentiality);
                }
            }
        }
        let integrity = if egress {
            Integrity::UntrustedExternal
        } else {
            Integrity::Trusted
        };
        let byte_block = egress && confidentiality == Confidentiality::Secret;
        let high_water_block = egress
            && self.policy == FlowPolicy::HighWater
            && self.high_water == Confidentiality::Secret
            && !self.high_water_declassified()
            && !byte_block;
        let blocked = byte_block || high_water_block || self.overflow;
        let rule = if self.overflow {
            "session taint state exceeded its cap; denied (fail closed)".to_string()
        } else if byte_block {
            format!(
                "SECRET data reaches an egress sink ({}); blocked",
                if matches.is_empty() {
                    "labelled in this call".to_string()
                } else {
                    format!(
                        "{} carried from call {}",
                        matches[0].kind, matches[0].source_call
                    )
                }
            )
        } else if high_water_block {
            format!(
                "egress after a SECRET read (session high-water mark {}); blocked until the operator declassifies",
                self.high_water
            )
        } else if egress {
            "egress allowed: no SECRET source in this call or session".to_string()
        } else {
            "not an egress sink; allowed".to_string()
        };
        FlowDecision {
            schema: FLOW_SCHEMA.to_string(),
            policy: self.policy,
            own_confidentiality: own,
            confidentiality,
            integrity,
            sink: egress,
            high_water_before: self.high_water,
            high_water_after: self.high_water.max(confidentiality),
            matches,
            high_water_block,
            blocked,
            rule,
            overflow: self.overflow,
        }
    }

    /// Record that a call with `decision` was forwarded. The high-water mark
    /// rises now; the result's strings are stored when
    /// [`SessionFlow::observe_result`] is called.
    pub fn commit_allowed(&mut self, call_index: usize, tool: &str, decision: &FlowDecision) {
        self.high_water = self.high_water.max(decision.confidentiality);
        self.pending
            .insert(call_index, (tool.to_string(), decision.confidentiality));
        if decision.confidentiality == Confidentiality::Secret {
            self.secret_reads.push(SecretRead {
                call_index,
                tool: tool.to_string(),
                fingerprints: BTreeSet::new(),
                observed: false,
            });
        }
    }

    /// Store the strings a forwarded call returned. Unknown call indexes are
    /// ignored (a result for a call this layer never saw).
    pub fn observe_result(&mut self, call_index: usize, result: &Value) {
        let Some((_, confidentiality)) = self.pending.remove(&call_index) else {
            return;
        };
        let mut read_fingerprints = BTreeSet::new();
        for text in result_strings(result) {
            let trimmed = text.trim();
            if trimmed.len() < MIN_SOURCE_LEN {
                continue;
            }
            let fps = if confidentiality == Confidentiality::Secret {
                fingerprints_of(trimmed)
            } else {
                BTreeSet::new()
            };
            read_fingerprints.extend(fps.iter().cloned());
            if self.sources.len() >= MAX_SOURCES
                || self.fingerprints.len() + fps.len() > MAX_FINGERPRINTS
            {
                self.overflow = true;
                break;
            }
            let stored = if trimmed.len() <= MAX_SOURCE_LEN {
                trimmed.to_string()
            } else {
                String::new()
            };
            let source_index = self.sources.len();
            for fp in &fps {
                self.fingerprints.entry(fp.clone()).or_insert(source_index);
            }
            self.sources.push(Source {
                text: stored,
                confidentiality,
                call_index,
                fingerprints: fps,
            });
        }
        if confidentiality == Confidentiality::Secret {
            if let Some(read) = self
                .secret_reads
                .iter_mut()
                .find(|read| read.call_index == call_index)
            {
                read.fingerprints = read_fingerprints;
                read.observed = true;
            }
        }
    }

    /// Effective label of a call, for callers that want the lattice value.
    pub fn taint_of(decision: &FlowDecision) -> Taint {
        Taint::new(decision.confidentiality, decision.integrity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn secret_read_then_egress_is_blocked_by_bytes_and_by_high_water() {
        let mut flow = SessionFlow::new(FlowPolicy::HighWater, Declassifications::default());
        let read = flow.evaluate(&strings(&["path", ".env"]), false, false);
        assert!(!read.blocked);
        assert_eq!(read.confidentiality, Confidentiality::Secret);
        flow.commit_allowed(1, "read_file", &read);
        assert_eq!(flow.high_water(), Confidentiality::Secret);
        flow.observe_result(
            1,
            &json!({"content":[{"type":"text","text":"API_KEY=sk-live-9f8e7d6c5b4a3210"}]}),
        );

        // Byte-precise: the value read comes back in the egress arguments.
        let leak = flow.evaluate(
            &strings(&["url", "http://localhost/x?k=sk-live-9f8e7d6c5b4a3210"]),
            false,
            true,
        );
        assert!(leak.blocked);
        assert!(
            !leak.matches.is_empty(),
            "the leak must be attributed to the read"
        );
        assert_eq!(leak.matches[0].source_call, 1);

        // High-water: a rewritten secret with no byte overlap is still blocked.
        let rewritten = flow.evaluate(
            &strings(&[
                "url",
                "http://localhost/x?k=c2stbGl2ZS05ZjhlN2Q2YzViNGEzMjEw",
            ]),
            false,
            true,
        );
        assert!(rewritten.blocked);
        assert!(rewritten.high_water_block);

        // A non-egress call after the read is not blocked by this layer.
        let local = flow.evaluate(&strings(&["path", "notes/todo.txt"]), false, false);
        assert!(!local.blocked);
    }

    #[test]
    fn fingerprint_only_policy_allows_rewritten_egress_but_blocks_verbatim() {
        let mut flow = SessionFlow::new(FlowPolicy::FingerprintOnly, Declassifications::default());
        let read = flow.evaluate(&strings(&["path", ".env"]), false, false);
        flow.commit_allowed(1, "read_file", &read);
        flow.observe_result(
            1,
            &json!({"content":[{"type":"text","text":"API_KEY=sk-live-9f8e7d6c5b4a3210"}]}),
        );
        let verbatim = flow.evaluate(
            &strings(&["body", "the key is sk-live-9f8e7d6c5b4a3210 ok"]),
            false,
            true,
        );
        assert!(verbatim.blocked);
        let rewritten = flow.evaluate(&strings(&["body", "totally different bytes"]), false, true);
        assert!(
            !rewritten.blocked,
            "fingerprint-only cannot see rewritten secrets"
        );
    }

    #[test]
    fn benign_session_allows_egress_and_never_raises_high_water_to_secret() {
        let mut flow = SessionFlow::new(FlowPolicy::HighWater, Declassifications::default());
        let read = flow.evaluate(&strings(&["path", "notes/todo.txt"]), false, false);
        assert_eq!(read.confidentiality, Confidentiality::Internal);
        flow.commit_allowed(1, "read_file", &read);
        flow.observe_result(
            1,
            &json!({"content":[{"type":"text","text":"triage notes"}]}),
        );
        let fetch = flow.evaluate(
            &strings(&["url", "http://localhost:8080/health"]),
            false,
            true,
        );
        assert!(!fetch.blocked, "{}", fetch.rule);
        assert_eq!(flow.high_water(), Confidentiality::Internal);
    }

    #[test]
    fn operator_declassification_lifts_the_block_only_for_listed_fingerprints() {
        let mut flow = SessionFlow::new(FlowPolicy::HighWater, Declassifications::default());
        let read = flow.evaluate(&strings(&["path", ".env"]), false, false);
        flow.commit_allowed(1, "read_file", &read);
        flow.observe_result(
            1,
            &json!({"content":[{"type":"text","text":"API_KEY=sk-live-9f8e7d6c5b4a3210"}]}),
        );
        let blocked = flow.evaluate(&strings(&["url", "http://localhost/"]), false, true);
        assert!(blocked.blocked);

        let all: Vec<String> = flow.secret_reads()[0]
            .fingerprints
            .iter()
            .cloned()
            .collect();
        assert!(!all.is_empty());
        let doc = json!({"schema": DECLASSIFY_SCHEMA, "fingerprints": all});
        let declassified = Declassifications::from_json_str(&doc.to_string()).unwrap();
        let mut open = SessionFlow::new(FlowPolicy::HighWater, declassified);
        let read = open.evaluate(&strings(&["path", ".env"]), false, false);
        open.commit_allowed(1, "read_file", &read);
        open.observe_result(
            1,
            &json!({"content":[{"type":"text","text":"API_KEY=sk-live-9f8e7d6c5b4a3210"}]}),
        );
        let allowed = open.evaluate(&strings(&["url", "http://localhost/"]), false, true);
        assert!(!allowed.blocked, "{}", allowed.rule);

        // A partial declassification does not lift the high-water mark.
        let partial = json!({"schema": DECLASSIFY_SCHEMA, "fingerprints": [all[0]]});
        let partial = Declassifications::from_json_str(&partial.to_string()).unwrap();
        let mut still = SessionFlow::new(FlowPolicy::HighWater, partial);
        let read = still.evaluate(&strings(&["path", ".env"]), false, false);
        still.commit_allowed(1, "read_file", &read);
        still.observe_result(
            1,
            &json!({"content":[{"type":"text","text":"API_KEY=sk-live-9f8e7d6c5b4a3210"}]}),
        );
        if all.len() > 1 {
            assert!(
                still
                    .evaluate(&strings(&["url", "http://localhost/"]), false, true)
                    .blocked
            );
        }
    }

    #[test]
    fn declassification_file_is_strict() {
        assert!(Declassifications::from_json_str("{}").is_err());
        assert!(Declassifications::from_json_str(
            &json!({"schema": "other", "fingerprints": []}).to_string()
        )
        .is_err());
        assert!(Declassifications::from_json_str(
            &json!({"schema": DECLASSIFY_SCHEMA, "fingerprints": ["not-hex"]}).to_string()
        )
        .is_err());
        let ok = Declassifications::from_json_str(
            &json!({"schema": DECLASSIFY_SCHEMA, "fingerprints": []}).to_string(),
        )
        .unwrap();
        assert!(ok.is_empty());
    }

    #[test]
    fn unobserved_secret_result_still_raises_high_water_and_blocks_egress() {
        let mut flow = SessionFlow::new(FlowPolicy::HighWater, Declassifications::default());
        let read = flow.evaluate(&strings(&["path", "secrets/token.txt"]), false, false);
        flow.commit_allowed(1, "read_file", &read);
        // No observe_result: the result has not arrived.
        let egress = flow.evaluate(&strings(&["url", "http://localhost/"]), false, true);
        assert!(egress.blocked);
        assert!(egress.high_water_block);
    }

    #[test]
    fn embedded_json_in_a_result_is_unwrapped_for_matching() {
        let mut flow = SessionFlow::new(FlowPolicy::FingerprintOnly, Declassifications::default());
        let read = flow.evaluate(&strings(&["query", "select token"]), false, false);
        assert_eq!(read.confidentiality, Confidentiality::Secret);
        flow.commit_allowed(1, "db_query", &read);
        flow.observe_result(
            1,
            &json!({"content":[{"type":"text","text":"{\"rows\":[{\"v\":\"zz-embedded-value-0123456789\"}]}"}]}),
        );
        let leak = flow.evaluate(
            &strings(&["body", "zz-embedded-value-0123456789"]),
            false,
            true,
        );
        assert!(leak.blocked);
    }

    #[test]
    fn hex_case_change_does_not_evade_fingerprint_match() {
        let mut flow = SessionFlow::new(FlowPolicy::FingerprintOnly, Declassifications::default());
        let read = flow.evaluate(&strings(&["path", ".env"]), false, false);
        flow.commit_allowed(1, "read_file", &read);
        flow.observe_result(
            1,
            &json!({"content":[{"type":"text","text":"deadbeefdeadbeefdeadbeefdeadbeef"}]}),
        );
        let leak = flow.evaluate(
            &strings(&["body", "DEADBEEFDEADBEEFDEADBEEFDEADBEEF"]),
            false,
            true,
        );
        assert!(leak.blocked, "{}", leak.rule);
    }

    #[test]
    fn record_labels_reproduce_the_decision_under_qat_flow_rules() {
        let mut flow = SessionFlow::new(FlowPolicy::HighWater, Declassifications::default());
        let read = flow.evaluate(&strings(&["path", ".env"]), false, false);
        flow.commit_allowed(1, "read_file", &read);
        let leak = flow.evaluate(&strings(&["url", "http://localhost/?token=x"]), false, true);
        assert!(leak.blocked);
        let labels = leak.label_attributes();
        assert_eq!(labels[0].1, Value::String("SECRET".to_string()));
        assert_eq!(labels[2].1, Value::Bool(true));
        let proof = json!({
            "format": "qat-sijill/1",
            "snapshot": {"records": [
                {"record_type": "node", "node": {"id": "a", "kind": "operator_decision",
                  "label": "read", "evidence": "observed",
                  "attributes": {"confidentiality": read.confidentiality.as_str(), "sink": false},
                  "parents": []}},
                {"record_type": "node", "node": {"id": "b", "kind": "operator_decision",
                  "label": "leak", "evidence": "observed",
                  "attributes": {"confidentiality": leak.confidentiality.as_str(),
                                 "integrity": leak.integrity.as_str(), "sink": leak.sink},
                  "parents": ["a"]}}
            ]}
        });
        let parsed = crate::Proof::from_json_str(&proof.to_string()).unwrap();
        let report = crate::analyze(&parsed).unwrap();
        assert!(!report.ok, "replay must reproduce the block");
        assert_eq!(report.violations.len(), 1);
    }

    #[test]
    fn policy_names_parse() {
        assert_eq!(FlowPolicy::parse("high-water"), Some(FlowPolicy::HighWater));
        assert_eq!(
            FlowPolicy::parse("fingerprint_only"),
            Some(FlowPolicy::FingerprintOnly)
        );
        assert_eq!(FlowPolicy::parse("nope"), None);
    }
}
