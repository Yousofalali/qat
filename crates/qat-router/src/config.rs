//! Router configuration and environment loading.

use std::net::IpAddr;
use std::path::PathBuf;

use std::fmt;

use serde::{Deserialize, Serialize, Serializer};

/// Default DeepSeek model used when `QAT_DEEPSEEK_MODEL` is not set.
pub const DEFAULT_MODEL: &str = "DeepSeek-V4.1-Flash-1214";
/// Default OpenAI-compatible Chat Completions endpoint.
pub const DEFAULT_ENDPOINT: &str = "https://api.deepseek.com/v1/chat/completions";
/// Default per-request timeout for the cloud leg.
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
/// Fallback local model directory used by [`crate::HybridRouter::new`] when
/// `RouterConfig::local_model_dir` is empty (relative to the process working
/// directory). `RouterConfig::default()` and `RouterConfig::from_env()` leave
/// the field empty when no directory was configured, allowing an embedding
/// application (e.g. `qat-core`) to substitute `<data_dir>/models`.
pub const DEFAULT_LOCAL_MODEL_DIR: &str = "models";
/// Default TCP connectivity probe target (host:port).
pub const DEFAULT_PROBE_ADDR: &str = "api.deepseek.com:443";

/// Configuration for [`crate::HybridRouter`].
///
/// `endpoint` may be either a full Chat Completions URL or a base URL; see
/// [`RouterConfig::chat_completions_url`]. `probe_addr` is a `host:port` TCP
/// target (an `http(s)://` URL is also accepted and reduced to host:port).
#[derive(Clone, PartialEq, Deserialize)]
pub struct RouterConfig {
    /// Cloud OpenAI-compatible endpoint (full URL or base URL).
    pub endpoint: String,
    /// Bearer token for the cloud endpoint. Remote endpoints require it.
    /// Debug and Serialize never emit this value.
    pub api_key: Option<String>,
    /// Cloud model name.
    pub model: String,
    /// Directory holding optional local ONNX artifacts
    /// (`embedding.onnx`, `anomaly.onnx`, `whisper_encoder.onnx`,
    /// `whisper_decoder.onnx`).
    pub local_model_dir: PathBuf,
    /// When true the router never attempts cloud egress.
    pub force_local: bool,
    /// Cloud request timeout, seconds (also bounds the connectivity probe).
    pub timeout_secs: u64,
    /// TCP target used by [`crate::HybridRouter::refresh_connectivity`].
    pub probe_addr: String,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            endpoint: DEFAULT_ENDPOINT.to_string(),
            api_key: None,
            model: DEFAULT_MODEL.to_string(),
            local_model_dir: PathBuf::new(),
            force_local: false,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            probe_addr: DEFAULT_PROBE_ADDR.to_string(),
        }
    }
}

impl RouterConfig {
    /// Load configuration from the process environment.
    ///
    /// Recognised variables:
    /// - `QAT_DEEPSEEK_ENDPOINT`
    /// - `QAT_DEEPSEEK_API_KEY`, falling back to `DEEPSEEK_API_KEY`
    /// - `QAT_DEEPSEEK_MODEL`
    /// - `QAT_LOCAL_MODEL_DIR`
    /// - `QAT_FORCE_LOCAL` (`1/true/yes/on`)
    /// - `QAT_NET_PROBE`
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Purely functional variant of [`RouterConfig::from_env`], used by tests
    /// and embedding applications that manage configuration themselves.
    pub fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let get = |key: &str| {
            lookup(key)
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        };

        let endpoint = get("QAT_DEEPSEEK_ENDPOINT").unwrap_or_else(|| DEFAULT_ENDPOINT.to_string());
        let api_key = get("QAT_DEEPSEEK_API_KEY").or_else(|| get("DEEPSEEK_API_KEY"));
        let model = get("QAT_DEEPSEEK_MODEL").unwrap_or_else(|| DEFAULT_MODEL.to_string());
        let local_model_dir = get("QAT_LOCAL_MODEL_DIR")
            .map(PathBuf::from)
            .unwrap_or_default();
        let force_local = get("QAT_FORCE_LOCAL")
            .map(|value| parse_env_bool(&value))
            .unwrap_or(false);
        let probe_addr = get("QAT_NET_PROBE").unwrap_or_else(|| default_probe_addr(&endpoint));

        Self {
            endpoint,
            api_key,
            model,
            local_model_dir,
            force_local,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            probe_addr,
        }
    }

    /// Resolve the URL that cloud requests are POSTed to.
    ///
    /// A full `.../chat/completions` endpoint is used verbatim. A base URL is
    /// extended with `/v1/chat/completions` (or `/chat/completions` when the
    /// base already ends in `/v1`).
    pub fn chat_completions_url(&self) -> String {
        let endpoint = self.endpoint.trim().trim_end_matches('/');
        if endpoint.ends_with("/chat/completions") {
            endpoint.to_string()
        } else if endpoint.ends_with("/v1") {
            format!("{endpoint}/chat/completions")
        } else {
            format!("{endpoint}/v1/chat/completions")
        }
    }

    /// The effective TCP probe target (`host:port`).
    pub fn probe_target(&self) -> String {
        let raw = self.probe_addr.trim();
        if raw.is_empty() {
            return default_probe_addr(&self.endpoint);
        }
        if let Ok(url) = reqwest::Url::parse(raw) {
            if let Some(host) = url.host_str() {
                let port = url.port_or_known_default().unwrap_or(443);
                return format!("{host}:{port}");
            }
        }
        raw.trim_start_matches("tcp://")
            .split('/')
            .next()
            .unwrap_or(raw)
            .to_string()
    }

    /// True when the configured endpoint points at loopback.
    ///
    /// Loopback OpenAI-compatible servers commonly run without authentication,
    /// so a missing API key does not force the local route for them.
    pub fn endpoint_is_loopback(&self) -> bool {
        endpoint_is_loopback(&self.endpoint)
    }

    /// True when a cloud attempt is allowed to carry a credential. When this
    /// is false for a remote endpoint, [`crate::HybridRouter::route`] selects
    /// [`crate::LocalReason::NoApiKey`].
    pub fn has_usable_credentials(&self) -> bool {
        match &self.api_key {
            Some(key) if !key.trim().is_empty() => true,
            _ => self.endpoint_is_loopback(),
        }
    }

    /// Set the endpoint and derive the probe target from it.
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self.probe_addr = default_probe_addr(&self.endpoint);
        self
    }

    /// Set the API key.
    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }

    /// True when a non-empty API key is configured. The key itself is not returned.
    pub fn api_key_configured(&self) -> bool {
        self.api_key
            .as_deref()
            .map(str::trim)
            .is_some_and(|key| !key.is_empty())
    }

    /// Clear the API key.
    pub fn without_api_key(mut self) -> Self {
        self.api_key = None;
        self
    }

    /// Set the cloud model.
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = model.into();
        self
    }

    /// Set the local model directory.
    pub fn with_local_model_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.local_model_dir = dir.into();
        self
    }

    /// Set the forced-local flag.
    pub fn with_force_local(mut self, force_local: bool) -> Self {
        self.force_local = force_local;
        self
    }

    /// Set the cloud request timeout in seconds.
    pub fn with_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.timeout_secs = timeout_secs;
        self
    }

    /// Set the connectivity probe target.
    pub fn with_probe_addr(mut self, probe_addr: impl Into<String>) -> Self {
        self.probe_addr = probe_addr.into();
        self
    }
}

impl fmt::Debug for RouterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouterConfig")
            .field("endpoint", &self.endpoint)
            .field(
                "api_key",
                &if self.api_key_configured() {
                    Some("<redacted>")
                } else {
                    None
                },
            )
            .field("model", &self.model)
            .field("local_model_dir", &self.local_model_dir)
            .field("force_local", &self.force_local)
            .field("timeout_secs", &self.timeout_secs)
            .field("probe_addr", &self.probe_addr)
            .finish()
    }
}

impl Serialize for RouterConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct Redacted<'a> {
            endpoint: &'a str,
            api_key: Option<&'static str>,
            model: &'a str,
            local_model_dir: &'a PathBuf,
            force_local: bool,
            timeout_secs: u64,
            probe_addr: &'a str,
        }
        Redacted {
            endpoint: &self.endpoint,
            api_key: None,
            model: &self.model,
            local_model_dir: &self.local_model_dir,
            force_local: self.force_local,
            timeout_secs: self.timeout_secs,
            probe_addr: &self.probe_addr,
        }
        .serialize(serializer)
    }
}

/// Derive a TCP probe target from an endpoint URL.
///
/// Falls back to [`DEFAULT_PROBE_ADDR`] when the endpoint cannot be parsed or
/// has no host.
pub fn default_probe_addr(endpoint: &str) -> String {
    if let Ok(url) = reqwest::Url::parse(endpoint.trim()) {
        if let Some(host) = url.host_str() {
            let port = url.port_or_known_default().unwrap_or(443);
            return format!("{host}:{port}");
        }
    }
    DEFAULT_PROBE_ADDR.to_string()
}

/// True when the endpoint host is `localhost` or a loopback IP literal.
pub fn endpoint_is_loopback(endpoint: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(endpoint.trim()) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    host.parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn parse_env_bool(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map_lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |key: &str| map.get(key).cloned()
    }

    #[test]
    fn default_config_uses_contract_defaults() {
        let config = RouterConfig::default();
        assert_eq!(config.model, "DeepSeek-V4.1-Flash-1214");
        assert_eq!(
            config.endpoint,
            "https://api.deepseek.com/v1/chat/completions"
        );
        assert_eq!(config.timeout_secs, 60);
        assert_eq!(config.probe_addr, "api.deepseek.com:443");
        assert!(!config.force_local);
        assert!(config.api_key.is_none());
        // Empty means "not configured"; HybridRouter::new resolves it to
        // DEFAULT_LOCAL_MODEL_DIR, while qat-core can substitute <data_dir>/models.
        assert!(config.local_model_dir.as_os_str().is_empty());
    }

    #[test]
    fn from_lookup_reads_all_documented_variables() {
        let config = RouterConfig::from_lookup(map_lookup(&[
            ("QAT_DEEPSEEK_ENDPOINT", "http://127.0.0.1:11434"),
            ("DEEPSEEK_API_KEY", "fallback-key"),
            ("QAT_DEEPSEEK_MODEL", "custom-model"),
            ("QAT_LOCAL_MODEL_DIR", "local-models"),
            ("QAT_FORCE_LOCAL", "YES"),
            ("QAT_NET_PROBE", "127.0.0.1:9"),
        ]));
        assert_eq!(config.endpoint, "http://127.0.0.1:11434");
        assert_eq!(config.api_key.as_deref(), Some("fallback-key"));
        assert_eq!(config.model, "custom-model");
        assert_eq!(config.local_model_dir, PathBuf::from("local-models"));
        assert!(config.force_local);
        assert_eq!(config.probe_addr, "127.0.0.1:9");
    }

    #[test]
    fn qat_key_takes_precedence_over_generic_key() {
        let config = RouterConfig::from_lookup(map_lookup(&[
            ("QAT_DEEPSEEK_API_KEY", "primary"),
            ("DEEPSEEK_API_KEY", "secondary"),
        ]));
        assert_eq!(config.api_key.as_deref(), Some("primary"));
    }

    #[test]
    fn probe_addr_is_derived_from_endpoint_when_unset() {
        let config = RouterConfig::from_lookup(map_lookup(&[(
            "QAT_DEEPSEEK_ENDPOINT",
            "http://127.0.0.1:8081/v1/chat/completions",
        )]));
        assert_eq!(config.probe_addr, "127.0.0.1:8081");
    }

    #[test]
    fn completions_url_accepts_base_and_full_forms() {
        let base = RouterConfig::default().with_endpoint("https://api.deepseek.com");
        assert_eq!(
            base.chat_completions_url(),
            "https://api.deepseek.com/v1/chat/completions"
        );
        let v1 = RouterConfig::default().with_endpoint("https://api.deepseek.com/v1/");
        assert_eq!(
            v1.chat_completions_url(),
            "https://api.deepseek.com/v1/chat/completions"
        );
        let full =
            RouterConfig::default().with_endpoint("http://127.0.0.1:9/custom/chat/completions");
        assert_eq!(
            full.chat_completions_url(),
            "http://127.0.0.1:9/custom/chat/completions"
        );
    }

    #[test]
    fn loopback_detection_and_credentials() {
        let local = RouterConfig::default().with_endpoint("http://127.0.0.1:8080");
        assert!(local.endpoint_is_loopback());
        assert!(local.has_usable_credentials());
        let localhost =
            RouterConfig::default().with_endpoint("http://localhost:8080/v1/chat/completions");
        assert!(localhost.endpoint_is_loopback());
        let remote = RouterConfig::default();
        assert!(!remote.endpoint_is_loopback());
        assert!(!remote.has_usable_credentials());
        assert!(remote.with_api_key("k").has_usable_credentials());
    }

    #[test]
    fn probe_target_accepts_url_form() {
        let config = RouterConfig::default().with_probe_addr("http://127.0.0.1:7777/health");
        assert_eq!(config.probe_target(), "127.0.0.1:7777");
        let host_port = RouterConfig::default().with_probe_addr("127.0.0.1:7778");
        assert_eq!(host_port.probe_target(), "127.0.0.1:7778");
    }

    #[test]
    fn api_key_is_redacted_from_debug_and_serialize() {
        let secret = "super-secret-router-key";
        let config = RouterConfig::default().with_api_key(secret);
        let debug = format!("{config:?}");
        assert!(
            !debug.contains(secret),
            "Debug must not print the API key: {debug}"
        );
        assert!(debug.contains("<redacted>"));
        let json = serde_json::to_string(&config).expect("serialize config");
        assert!(
            !json.contains(secret),
            "Serialize must not emit the API key: {json}"
        );
        let loaded: RouterConfig =
            serde_json::from_str(&json).expect("redacted JSON still deserializes");
        assert!(loaded.api_key.is_none());
        let restored: RouterConfig = serde_json::from_str(&format!(
            r#"{{"endpoint":"https://api.deepseek.com/v1/chat/completions","api_key":"{secret}","model":"m","local_model_dir":"","force_local":false,"timeout_secs":60,"probe_addr":"api.deepseek.com:443"}}"#
        ))
        .expect("deserialize still accepts a key from a private config file");
        assert_eq!(restored.api_key.as_deref(), Some(secret));
    }
}
