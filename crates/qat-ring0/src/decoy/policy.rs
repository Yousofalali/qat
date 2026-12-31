//! Decoy mesh policy, honeytokens, lure table and hit records.
//!
//! The decoy mesh is a **user-space HTTP listener**. It never claims kernel
//! enforcement; its job is to present believable admin/env/actuator lures on a
//! deduplicated loopback socket, hand out per-deployment honeytokens and record
//! every request as a [`TrapHit`].
//!
//! Honeytokens are minted from OS entropy with [`rand::rngs::OsRng`]. They are
//! synthetic canary values: no real credential is ever generated or stored.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;

use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::error::DecoyError;

/// Default `Server` header value: an ordinary-looking web server banner.
pub const DEFAULT_SERVER_NAME: &str = "nginx/1.24.0";
/// Default maximum hits retained.
pub const DEFAULT_MAX_HITS: usize = 1024;
/// Default maximum HTTP header block size.
pub const DEFAULT_MAX_HEADER_BYTES: usize = 16_384;
/// Default maximum HTTP request body size.
pub const DEFAULT_MAX_BODY_BYTES: usize = 65_536;
/// Default per-connection read timeout in milliseconds.
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 5_000;
/// Default cloud persona-selection timeout in milliseconds.
pub const DEFAULT_CLOUD_TIMEOUT_MS: u64 = 2_500;
/// Default concurrent connection limit.
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 64;
/// Default number of requests from one source before adaptive escalation.
pub const DEFAULT_REPEAT_ESCALATION_THRESHOLD: usize = 3;

/// Persona labels the optional cloud router may select for a decoy response.
/// The model output is matched against this fixed allowlist only; response
/// bodies are always rendered locally.
pub const DECOY_PERSONAS: [&str; 4] = [
    "legacy-admin",
    "staging-env",
    "ci-runner",
    "internal-portal",
];

/// Severity assigned to a trap hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrapSeverity {
    /// Unknown path or low-value probe.
    Low,
    /// Generic actuator or health endpoint probe.
    Medium,
    /// Admin login/config or sensitive actuator probe.
    High,
    /// Honeytoken observed, or a secret-bearing lure served.
    Critical,
}

impl TrapSeverity {
    /// All severities from lowest to highest.
    pub const ALL: [TrapSeverity; 4] = [
        TrapSeverity::Low,
        TrapSeverity::Medium,
        TrapSeverity::High,
        TrapSeverity::Critical,
    ];

    /// Stable lowercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            TrapSeverity::Low => "low",
            TrapSeverity::Medium => "medium",
            TrapSeverity::High => "high",
            TrapSeverity::Critical => "critical",
        }
    }

    /// One step more severe (saturates at `Critical`).
    pub const fn escalate(self) -> Self {
        match self {
            TrapSeverity::Low => TrapSeverity::Medium,
            TrapSeverity::Medium => TrapSeverity::High,
            TrapSeverity::High | TrapSeverity::Critical => TrapSeverity::Critical,
        }
    }
}

impl fmt::Display for TrapSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which response body a lure or error path serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecoyTemplate {
    /// Administrator sign-in HTML page (sets a decoy session cookie).
    AdminLogin,
    /// JSON admin configuration document carrying honeytokens.
    AdminConfig,
    /// `.env`-style text document carrying honeytokens.
    EnvFile,
    /// Spring-Boot-style actuator index JSON.
    ActuatorInfo,
    /// Spring-Boot-style actuator env JSON carrying honeytokens.
    ActuatorEnv,
    /// Ordinary 404 page for unknown paths.
    NotFound,
    /// 405 response for unsupported methods.
    MethodNotAllowed,
    /// 400 response for unparseable requests.
    BadRequest,
}

impl DecoyTemplate {
    /// Stable lowercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            DecoyTemplate::AdminLogin => "admin_login",
            DecoyTemplate::AdminConfig => "admin_config",
            DecoyTemplate::EnvFile => "env_file",
            DecoyTemplate::ActuatorInfo => "actuator_info",
            DecoyTemplate::ActuatorEnv => "actuator_env",
            DecoyTemplate::NotFound => "not_found",
            DecoyTemplate::MethodNotAllowed => "method_not_allowed",
            DecoyTemplate::BadRequest => "bad_request",
        }
    }

    /// JSON content-type flag.
    pub const fn is_json(self) -> bool {
        matches!(
            self,
            DecoyTemplate::AdminConfig | DecoyTemplate::ActuatorInfo | DecoyTemplate::ActuatorEnv
        )
    }

    /// True when this template is a lure and may be placed in the lure table.
    pub const fn is_lure(self) -> bool {
        matches!(
            self,
            DecoyTemplate::AdminLogin
                | DecoyTemplate::AdminConfig
                | DecoyTemplate::EnvFile
                | DecoyTemplate::ActuatorInfo
                | DecoyTemplate::ActuatorEnv
        )
    }
}

/// One lure-table entry: the template served and the baseline severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LureSpec {
    /// Response template for this path.
    pub template: DecoyTemplate,
    /// Baseline severity for hits on this path.
    pub severity: TrapSeverity,
}

/// Adaptive decoy policy.
///
/// `lures` maps normalised (lowercase, no trailing slash) paths to a
/// [`LureSpec`]. Lookup uses the longest matching path prefix at label
/// boundaries. `adaptive` enables two behaviours: (1) repeated requests from
/// the same source IP escalate severity and turn 404s into a login lure, and
/// (2) when the [`qat_core_lib::router::HybridRouter`] reports a usable cloud
/// route, it may pick a persona label from [`DECOY_PERSONAS`]; bodies are
/// always rendered by local templates and the response source is recorded in
/// [`TrapHit::response_source`]. No model text is ever echoed into a response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecoyPolicy {
    /// Monotonic policy revision copied into every hit.
    pub revision: u64,
    /// HTTP `Server` header value.
    pub server_name: String,
    /// Lure table: normalised path → template/severity.
    pub lures: BTreeMap<String, LureSpec>,
    /// Enable adaptive escalation and optional cloud persona selection.
    pub adaptive: bool,
    /// Requests from one source IP needed before escalation.
    pub repeat_escalation_threshold: usize,
    /// Maximum retained hits (oldest evicted).
    pub max_hits: usize,
    /// Maximum HTTP header block size accepted.
    pub max_header_bytes: usize,
    /// Maximum HTTP request body size accepted.
    pub max_body_bytes: usize,
    /// Per-connection request read timeout in milliseconds.
    pub request_timeout_ms: u64,
    /// Timeout for the optional cloud persona-selection call.
    pub cloud_timeout_ms: u64,
    /// Allow binding a non-loopback address (off by default: no external exposure).
    pub allow_non_loopback: bool,
    /// Maximum concurrent HTTP connections.
    pub max_concurrent_connections: usize,
}

impl Default for DecoyPolicy {
    fn default() -> Self {
        let mut lures = BTreeMap::new();
        let mut insert = |path: &str, template: DecoyTemplate, severity: TrapSeverity| {
            lures.insert(path.to_string(), LureSpec { template, severity });
        };
        insert("/admin", DecoyTemplate::AdminLogin, TrapSeverity::High);
        insert(
            "/admin/login",
            DecoyTemplate::AdminLogin,
            TrapSeverity::High,
        );
        insert(
            "/admin/config",
            DecoyTemplate::AdminConfig,
            TrapSeverity::Critical,
        );
        insert("/env", DecoyTemplate::EnvFile, TrapSeverity::Critical);
        insert("/.env", DecoyTemplate::EnvFile, TrapSeverity::Critical);
        insert(
            "/actuator",
            DecoyTemplate::ActuatorInfo,
            TrapSeverity::Medium,
        );
        insert(
            "/actuator/health",
            DecoyTemplate::ActuatorInfo,
            TrapSeverity::Medium,
        );
        insert(
            "/actuator/env",
            DecoyTemplate::ActuatorEnv,
            TrapSeverity::Critical,
        );
        insert(
            "/actuator/configprops",
            DecoyTemplate::ActuatorEnv,
            TrapSeverity::High,
        );
        Self {
            revision: 1,
            server_name: DEFAULT_SERVER_NAME.to_string(),
            lures,
            adaptive: true,
            repeat_escalation_threshold: DEFAULT_REPEAT_ESCALATION_THRESHOLD,
            max_hits: DEFAULT_MAX_HITS,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            request_timeout_ms: DEFAULT_REQUEST_TIMEOUT_MS,
            cloud_timeout_ms: DEFAULT_CLOUD_TIMEOUT_MS,
            allow_non_loopback: false,
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        }
    }
}

fn normalise_lure_key(raw: &str) -> Result<String, DecoyError> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') {
        return Err(DecoyError::InvalidPolicy(format!(
            "lure path `{raw}` must start with /"
        )));
    }
    if trimmed.len() > 512 {
        return Err(DecoyError::InvalidPolicy(format!(
            "lure path `{raw}` is too long"
        )));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '?' || ch == '#')
    {
        return Err(DecoyError::InvalidPolicy(format!(
            "lure path `{raw}` contains whitespace, control or query characters"
        )));
    }
    let mut key = trimmed.to_ascii_lowercase();
    while key.len() > 1 && key.ends_with('/') {
        key.pop();
    }
    Ok(key)
}

impl DecoyPolicy {
    /// Start from the default lure set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add or replace a lure (builder form).
    pub fn lure(
        mut self,
        path: impl Into<String>,
        template: DecoyTemplate,
        severity: TrapSeverity,
    ) -> Self {
        self.lures
            .insert(path.into(), LureSpec { template, severity });
        self
    }

    /// Toggle adaptive behaviour (builder form).
    pub fn adaptive(mut self, adaptive: bool) -> Self {
        self.adaptive = adaptive;
        self
    }

    /// Normalise and validate the policy, returning the canonical value.
    pub fn normalise(mut self) -> Result<Self, DecoyError> {
        self.server_name = self.server_name.trim().to_string();
        if self.server_name.is_empty()
            || self.server_name.len() > 80
            || !self
                .server_name
                .bytes()
                .all(|byte| (0x20..=0x7E).contains(&byte))
        {
            return Err(DecoyError::InvalidPolicy(
                "server_name must be 1..=80 printable ASCII characters".to_string(),
            ));
        }
        let mut lures = BTreeMap::new();
        for (raw_path, spec) in std::mem::take(&mut self.lures) {
            let key = normalise_lure_key(&raw_path)?;
            if !spec.template.is_lure() {
                return Err(DecoyError::InvalidPolicy(format!(
                    "lure `{raw_path}` uses non-lure template {}",
                    spec.template.as_str()
                )));
            }
            if lures.insert(key.clone(), spec).is_some() {
                return Err(DecoyError::InvalidPolicy(format!(
                    "duplicate lure path `{key}`"
                )));
            }
        }
        if lures.is_empty() {
            return Err(DecoyError::InvalidPolicy(
                "at least one lure path is required".to_string(),
            ));
        }
        self.lures = lures;

        if self.max_hits == 0 {
            return Err(DecoyError::InvalidPolicy(
                "max_hits must be >= 1".to_string(),
            ));
        }
        if self.max_header_bytes < 512 || self.max_header_bytes > 65_536 {
            return Err(DecoyError::InvalidPolicy(
                "max_header_bytes must be in 512..=65536".to_string(),
            ));
        }
        if self.max_body_bytes > 1_048_576 {
            return Err(DecoyError::InvalidPolicy(
                "max_body_bytes must be <= 1048576".to_string(),
            ));
        }
        if self.request_timeout_ms < 100 || self.request_timeout_ms > 60_000 {
            return Err(DecoyError::InvalidPolicy(
                "request_timeout_ms must be in 100..=60000".to_string(),
            ));
        }
        if self.cloud_timeout_ms < 100 || self.cloud_timeout_ms > 30_000 {
            return Err(DecoyError::InvalidPolicy(
                "cloud_timeout_ms must be in 100..=30000".to_string(),
            ));
        }
        if self.max_concurrent_connections == 0 || self.max_concurrent_connections > 4096 {
            return Err(DecoyError::InvalidPolicy(
                "max_concurrent_connections must be in 1..=4096".to_string(),
            ));
        }
        if self.repeat_escalation_threshold == 0 {
            return Err(DecoyError::InvalidPolicy(
                "repeat_escalation_threshold must be >= 1".to_string(),
            ));
        }
        Ok(self)
    }

    /// Validate without consuming `self`.
    pub fn validate(&self) -> Result<(), DecoyError> {
        self.clone().normalise().map(|_| ())
    }

    /// Longest lure prefix for a normalised lowercase path.
    ///
    /// A lure matches when the path equals the key or continues with `/`.
    /// The root key `/` matches only the root path.
    pub fn lure_for(&self, normalized_path: &str) -> Option<(&str, &LureSpec)> {
        // Accept the path in any case for direct callers; the mesh already
        // lowercases normalised request paths.
        let normalised = normalized_path.to_ascii_lowercase();
        let normalized_lower_path = normalised.as_str();
        let mut best: Option<(&str, &LureSpec)> = None;
        for (key, spec) in &self.lures {
            let matches = if key == "/" {
                normalized_lower_path == "/"
            } else {
                normalized_lower_path == key.as_str()
                    || (normalized_lower_path.starts_with(key.as_str())
                        && normalized_lower_path.as_bytes().get(key.len()) == Some(&b'/'))
            };
            if matches
                && best
                    .map(|(best_key, _)| key.len() > best_key.len())
                    .unwrap_or(true)
            {
                best = Some((key.as_str(), spec));
            }
        }
        best
    }
}

/// Kind of synthetic honeytoken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoneytokenKind {
    /// `qat_live_<48 hex>` API key.
    ApiKey,
    /// `AKIA<16 base36>` access key id.
    AwsAccessKey,
    /// `qat_sess_<40 hex>` session cookie value.
    SessionCookie,
}

impl HoneytokenKind {
    /// All token kinds in generation order.
    pub const ALL: [HoneytokenKind; 3] = [
        HoneytokenKind::ApiKey,
        HoneytokenKind::AwsAccessKey,
        HoneytokenKind::SessionCookie,
    ];

    /// Stable lowercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            HoneytokenKind::ApiKey => "api_key",
            HoneytokenKind::AwsAccessKey => "aws_access_key",
            HoneytokenKind::SessionCookie => "session_cookie",
        }
    }
}

impl fmt::Display for HoneytokenKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One freshly minted canary credential.
///
/// The value is deliberately synthetic; it is safe to serve to an attacker
/// and its appearance in a request is the trap signal. The stable `id` is what
/// gets recorded in [`TrapHit::token`] and the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Honeytoken {
    /// Stable token identifier (`ht-<16 hex>`).
    pub id: String,
    /// Kind of credential this token imitates.
    pub kind: HoneytokenKind,
    /// Synthetic credential value served in the decoy responses.
    pub value: String,
    /// Unix microseconds of creation.
    pub created_at_us: i64,
}

fn os_random(bytes: &mut [u8]) -> Result<(), DecoyError> {
    rand::rngs::OsRng
        .try_fill_bytes(bytes)
        .map_err(|error| DecoyError::Token(error.to_string()))
}

impl Honeytoken {
    /// Mint one honeytoken of `kind` from OS entropy.
    pub fn generate(kind: HoneytokenKind, created_at_us: i64) -> Result<Self, DecoyError> {
        let mut id_bytes = [0u8; 8];
        os_random(&mut id_bytes)?;
        let id = format!("ht-{}", hex::encode(id_bytes));

        let value = match kind {
            HoneytokenKind::ApiKey => {
                let mut secret = [0u8; 24];
                os_random(&mut secret)?;
                format!("qat_live_{}", hex::encode(secret))
            }
            HoneytokenKind::AwsAccessKey => {
                let mut secret = [0u8; 16];
                os_random(&mut secret)?;
                const ALPHABET: &[u8; 36] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
                let body: String = secret
                    .iter()
                    .map(|byte| ALPHABET[usize::from(*byte) % ALPHABET.len()] as char)
                    .collect();
                format!("AKIA{body}")
            }
            HoneytokenKind::SessionCookie => {
                let mut secret = [0u8; 20];
                os_random(&mut secret)?;
                format!("qat_sess_{}", hex::encode(secret))
            }
        };

        Ok(Self {
            id,
            kind,
            value,
            created_at_us,
        })
    }

    /// Mint the default set: API key, AWS access key id and session cookie.
    pub fn generate_set(created_at_us: i64) -> Result<Vec<Self>, DecoyError> {
        HoneytokenKind::ALL
            .iter()
            .copied()
            .map(|kind| Self::generate(kind, created_at_us))
            .collect()
    }
}

/// Placeholder stored in place of a credential-bearing header value.
pub const REDACTED_HEADER_VALUE: &str = "[redacted by qat: credential header]";

/// Request headers whose values are credentials or session material. The decoy
/// records that such a header was sent, never its value: hits are copied into
/// the signed ledger and exported proofs, which must not become a store of
/// captured secrets.
pub const CREDENTIAL_HEADERS: [&str; 12] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "cookie2",
    "set-cookie",
    "x-api-key",
    "api-key",
    "apikey",
    "x-auth-token",
    "x-access-token",
    "x-amz-security-token",
    "x-csrf-token",
];

/// True when `name` (any case) is a credential-bearing header.
pub fn is_credential_header(name: &str) -> bool {
    let lowered = name.trim().to_ascii_lowercase();
    CREDENTIAL_HEADERS.contains(&lowered.as_str())
}

/// Placeholder stored in place of a credential-bearing query value.
pub const REDACTED_QUERY_VALUE: &str = "[redacted by qat: credential query]";

/// Query parameter names whose values are credentials or session material.
/// Matching is case-insensitive and treats `-` and `_` as the same separator,
/// so `api_key`, `api-key` and `API_KEY` are all covered.
pub const CREDENTIAL_QUERY_PARAMS: [&str; 28] = [
    "access_token",
    "api_key",
    "apikey",
    "auth",
    "auth_token",
    "authorization",
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
    "client_secret",
    "cookie",
    "csrf",
    "csrf_token",
    "id_token",
    "passwd",
    "password",
    "pwd",
    "refresh_token",
    "secret",
    "secret_key",
    "session",
    "session_id",
    "sessionid",
    "sid",
    "token",
    "x_amz_security_token",
    "x_api_key",
    "x_auth_token",
];

fn normalize_query_name(name: &str) -> String {
    let mut decoded = String::with_capacity(name.len());
    let bytes = name.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                decoded.push(' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hex = |byte: u8| match byte {
                    b'0'..=b'9' => Some(byte - b'0'),
                    b'a'..=b'f' => Some(byte - b'a' + 10),
                    b'A'..=b'F' => Some(byte - b'A' + 10),
                    _ => None,
                };
                match (hex(bytes[index + 1]), hex(bytes[index + 2])) {
                    (Some(high), Some(low)) => {
                        decoded.push(char::from((high << 4) | low));
                        index += 3;
                    }
                    _ => {
                        decoded.push('%');
                        index += 1;
                    }
                }
            }
            byte => {
                decoded.push(char::from(byte));
                index += 1;
            }
        }
    }
    decoded.trim().to_ascii_lowercase().replace('-', "_")
}

/// True when `name` is a credential-bearing query parameter.
pub fn is_credential_query_param(name: &str) -> bool {
    let normalized = normalize_query_name(name);
    CREDENTIAL_QUERY_PARAMS.contains(&normalized.as_str())
}

/// Copy of a raw query string with every credential-bearing value replaced by
/// [`REDACTED_QUERY_VALUE`]. Parameter names and non-credential pairs are kept
/// so the hit still shows *that* a credential was presented in the query.
pub fn redact_credential_query(query: &str) -> String {
    query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((name, _)) if is_credential_query_param(name) => {
                format!("{name}={REDACTED_QUERY_VALUE}")
            }
            _ => pair.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Copy of `headers` with every credential-bearing value replaced by
/// [`REDACTED_HEADER_VALUE`]. Keys are kept so the hit still shows *that* a
/// credential header was presented.
pub fn redact_credential_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    headers
        .iter()
        .map(|(name, value)| {
            if is_credential_header(name) {
                (name.clone(), REDACTED_HEADER_VALUE.to_string())
            } else {
                (name.clone(), value.clone())
            }
        })
        .collect()
}

/// One observed HTTP request against the decoy mesh.
///
/// `headers` keys are lowercased, duplicate values joined with `", "`, and
/// credential-bearing values (see [`CREDENTIAL_HEADERS`]) replaced with
/// [`REDACTED_HEADER_VALUE`] before the hit is stored or recorded.
/// `query` keeps parameter names; credential-bearing values (see
/// [`CREDENTIAL_QUERY_PARAMS`]) are replaced with [`REDACTED_QUERY_VALUE`].
/// `token` is the identifier of the honeytoken whose value appeared anywhere
/// in the request (path, query, headers or body), if any. `severity` is the
/// policy baseline, escalated for repeat sources and forced to `Critical` when
/// a honeytoken is observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrapHit {
    /// Peer address of the HTTP client.
    pub source: SocketAddr,
    /// Normalised, percent-decoded request path (no query string).
    pub path: String,
    /// HTTP method (uppercase as parsed).
    pub method: String,
    /// Lowercased request headers; credential values are redacted.
    pub headers: BTreeMap<String, String>,
    /// Unix timestamp in microseconds when the request was handled.
    pub ts: i64,
    /// Identifier of the honeytoken seen in the request, if any.
    pub token: Option<String>,
    /// Hit severity.
    pub severity: TrapSeverity,
    /// Query string (without `?`), if present. Credential values are redacted.
    pub query: Option<String>,
    /// Template that produced the response (`admin_login`, `env_file`, …).
    pub template: String,
    /// Where the adaptation decision came from: `local-template`,
    /// `local-template+repeat-escalation`, or `cloud-router:<model>` when the
    /// router actually served a persona choice. If a cloud call fails or the
    /// reply names no recognised persona, the hit keeps `local-template`; a
    /// cloud model is never claimed for a locally rendered response.
    pub response_source: String,
    /// Policy revision that handled the request.
    pub policy_revision: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_headers_are_redacted_and_others_kept() {
        let mut headers = BTreeMap::new();
        headers.insert("authorization".to_string(), "Bearer hunter2".to_string());
        headers.insert("Cookie".to_string(), "sid=abc".to_string());
        headers.insert("x-api-key".to_string(), "k-123".to_string());
        headers.insert("user-agent".to_string(), "probe/1.0".to_string());
        headers.insert("host".to_string(), "127.0.0.1".to_string());
        let redacted = redact_credential_headers(&headers);
        assert_eq!(redacted["authorization"], REDACTED_HEADER_VALUE);
        assert_eq!(redacted["Cookie"], REDACTED_HEADER_VALUE);
        assert_eq!(redacted["x-api-key"], REDACTED_HEADER_VALUE);
        assert_eq!(redacted["user-agent"], "probe/1.0");
        assert_eq!(redacted["host"], "127.0.0.1");
        let json = serde_json::to_string(&redacted).unwrap();
        assert!(!json.contains("hunter2"));
        assert!(!json.contains("sid=abc"));
        assert!(!json.contains("k-123"));
        // Negative cases: ordinary headers are not treated as credentials.
        assert!(!is_credential_header("user-agent"));
        assert!(!is_credential_header("authorization-note"));
        assert!(is_credential_header("AUTHORIZATION"));
        assert!(is_credential_header(" cookie "));
    }

    #[test]
    fn credential_query_values_are_redacted_and_others_kept() {
        let redacted = redact_credential_query(
            "page=2&api_key=query-secret-55&API-KEY=other-secret&user=alice&token=tok-99",
        );
        assert_eq!(
            redacted,
            format!(
                "page=2&api_key={REDACTED_QUERY_VALUE}&API-KEY={REDACTED_QUERY_VALUE}&user=alice&token={REDACTED_QUERY_VALUE}"
            )
        );
        assert!(!redacted.contains("query-secret-55"));
        assert!(!redacted.contains("other-secret"));
        assert!(!redacted.contains("tok-99"));
        assert!(redacted.contains("page=2"));
        assert!(redacted.contains("user=alice"));
        // Percent-encoded names still match; ordinary names do not.
        let encoded = redact_credential_query("api%5Fkey=hidden-1&page=3");
        assert!(!encoded.contains("hidden-1"));
        assert!(encoded.contains("page=3"));
        assert!(!is_credential_query_param("page"));
        assert!(!is_credential_query_param("api_key_note"));
        assert!(is_credential_query_param("Password"));
        assert!(is_credential_query_param("access-token"));
    }

    #[test]
    fn default_policy_has_expected_lures() {
        let policy = DecoyPolicy::default();
        assert!(policy.validate().is_ok());
        assert!(policy.lure_for("/admin").is_some());
        assert_eq!(
            policy.lure_for("/admin").unwrap().1.template,
            DecoyTemplate::AdminLogin
        );
        assert_eq!(
            policy.lure_for("/admin/config").unwrap().1.template,
            DecoyTemplate::AdminConfig
        );
        assert_eq!(
            policy.lure_for("/ENV").unwrap().1.template,
            DecoyTemplate::EnvFile
        );
        assert_eq!(
            policy.lure_for("/actuator/env").unwrap().1.template,
            DecoyTemplate::ActuatorEnv
        );
        assert!(policy.lure_for("/does-not-exist").is_none());
        assert!(policy.lure_for("/adminextra").is_none());
        assert!(!policy.allow_non_loopback);
        assert!(policy.adaptive);
    }

    #[test]
    fn policy_normalisation_and_validation() {
        let policy = DecoyPolicy::new().lure(
            "/Admin/Tools/",
            DecoyTemplate::AdminConfig,
            TrapSeverity::High,
        );
        let normalised = policy.clone().normalise().expect("normalises");
        assert!(normalised.lures.contains_key("/admin/tools"));
        assert_eq!(
            normalised
                .lure_for("/admin/tools/panel")
                .unwrap()
                .1
                .template,
            DecoyTemplate::AdminConfig
        );

        let bad = DecoyPolicy::new().lure("no-slash", DecoyTemplate::EnvFile, TrapSeverity::High);
        assert!(matches!(bad.normalise(), Err(DecoyError::InvalidPolicy(_))));

        let bad = DecoyPolicy::new().lure("/x", DecoyTemplate::NotFound, TrapSeverity::Low);
        assert!(matches!(bad.normalise(), Err(DecoyError::InvalidPolicy(_))));

        let mut empty = DecoyPolicy::default();
        empty.lures.clear();
        assert!(matches!(
            empty.normalise(),
            Err(DecoyError::InvalidPolicy(_))
        ));

        let mut bad = DecoyPolicy::default();
        bad.max_hits = 0;
        assert!(matches!(bad.normalise(), Err(DecoyError::InvalidPolicy(_))));

        let mut bad = DecoyPolicy::default();
        bad.server_name = "bad\nname".to_string();
        assert!(matches!(bad.normalise(), Err(DecoyError::InvalidPolicy(_))));
    }

    #[test]
    fn honeytokens_are_synthetic_unique_and_well_formed() {
        let set = Honeytoken::generate_set(1_700_000_000_000_000).expect("tokens");
        assert_eq!(set.len(), 3);
        assert_eq!(set[0].kind, HoneytokenKind::ApiKey);
        assert_eq!(set[1].kind, HoneytokenKind::AwsAccessKey);
        assert_eq!(set[2].kind, HoneytokenKind::SessionCookie);

        assert!(set[0].value.starts_with("qat_live_"));
        assert_eq!(set[0].value.len(), "qat_live_".len() + 48);
        assert!(set[1].value.starts_with("AKIA"));
        assert_eq!(set[1].value.len(), 20);
        assert!(set[2].value.starts_with("qat_sess_"));
        assert!(set[2].value.len() > 20);

        for token in &set {
            assert!(token.id.starts_with("ht-"));
            assert_eq!(token.id.len(), 19);
            assert_eq!(token.created_at_us, 1_700_000_000_000_000);
        }
        let ids: std::collections::BTreeSet<_> = set.iter().map(|t| &t.id).collect();
        let values: std::collections::BTreeSet<_> = set.iter().map(|t| &t.value).collect();
        assert_eq!(ids.len(), 3);
        assert_eq!(values.len(), 3);

        let other = Honeytoken::generate_set(1).expect("tokens");
        assert_ne!(other[0].value, set[0].value);
        assert_ne!(other[0].id, set[0].id);
    }

    #[test]
    fn severity_escalation_saturates() {
        assert_eq!(TrapSeverity::Low.escalate(), TrapSeverity::Medium);
        assert_eq!(TrapSeverity::Medium.escalate(), TrapSeverity::High);
        assert_eq!(TrapSeverity::High.escalate(), TrapSeverity::Critical);
        assert_eq!(TrapSeverity::Critical.escalate(), TrapSeverity::Critical);
        assert!(TrapSeverity::Low < TrapSeverity::Critical);
    }

    #[test]
    fn trap_hit_serializes_lowercase_verdict_fields() {
        let hit = TrapHit {
            source: "127.0.0.1:40000".parse().unwrap(),
            path: "/env".to_string(),
            method: "GET".to_string(),
            headers: BTreeMap::new(),
            ts: 42,
            token: Some("ht-0123456789abcdef".to_string()),
            severity: TrapSeverity::Critical,
            query: None,
            template: "env_file".to_string(),
            response_source: "local-template".to_string(),
            policy_revision: 1,
        };
        let json = serde_json::to_string(&hit).unwrap();
        assert!(json.contains("\"severity\":\"critical\""));
        assert!(json.contains("\"template\":\"env_file\""));
        let back: TrapHit = serde_json::from_str(&json).unwrap();
        assert_eq!(back, hit);
    }
}
