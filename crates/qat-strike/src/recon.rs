//! Bounded, scope-gated network recon.
//!
//! [`ReconEngine::scan_target`] performs three things, in this order:
//!
//! 1. authorizes the `recon` operation against the declared target through the
//!    default-deny capability engine;
//! 2. derives the concrete probe addresses (expanding a CIDR, or resolving a
//!    domain and re-authorizing **every** resolved address as an
//!    [`ScopeTarget::Ip`] — an address without its own grant is never dialed);
//! 3. runs bounded TCP connect probes, a passive banner read and a bounded
//!    HTTP GET (title, status and server header) against those addresses only.
//!
//! DNS is resolved once, the HTTP client dials the pinned IP literal instead of
//! re-resolving, redirects are disabled and environment proxies are ignored, so
//! a redirect or a DNS change cannot move traffic outside the authorized set.
//! Nothing is sent before the capability check succeeds.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use qat_core_lib::scope::{Authorization, ScopeTarget};
use qat_core_lib::QatRuntime;
use reqwest::header::{HeaderMap, ACCEPT, CONTENT_TYPE, HOST, LOCATION, SERVER};
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::error::StrikeError;
use crate::util::{canonical_sha256, one_line, truncate_chars};

/// A compact default port set for operators who do not have an explicit list.
pub const COMMON_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 2049, 2375,
    3000, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 8888, 9200, 11211, 27017,
];

/// How a probe address was derived from the declared target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostSource {
    /// The target was already an IP literal.
    Literal,
    /// The address was expanded from a CIDR target.
    Cidr,
    /// The address was returned by DNS for a domain target.
    Dns,
}

/// One concrete address derived from the declared target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostObservation {
    /// Resolved or literal address that is actually dialed.
    pub address: IpAddr,
    /// Domain that resolved to this address, when the target was a domain.
    pub hostname: Option<String>,
    /// Derivation of the address from the declared target.
    pub source: HostSource,
}

/// Result of a TCP connect probe for one address/port pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceObservation {
    /// Address that was probed.
    pub address: IpAddr,
    /// TCP port that was probed.
    pub port: u16,
    /// True when the TCP handshake completed inside the connect deadline.
    pub open: bool,
    /// Passive banner read from the service, or an HTTP-derived summary.
    pub banner: Option<String>,
    /// Time spent obtaining the observation, in milliseconds.
    pub latency_ms: u64,
}

/// Result of a bounded HTTP GET against an open TCP port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpObservation {
    /// URL that was requested (always the pinned IP literal).
    pub url: String,
    /// Address that was dialed.
    pub address: IpAddr,
    /// Port that was dialed.
    pub port: u16,
    /// `http` or `https`.
    pub scheme: String,
    /// HTTP status code, when a response was received.
    pub status: Option<u16>,
    /// Value of the `Server` response header.
    pub server: Option<String>,
    /// Value of the `Content-Type` response header.
    pub content_type: Option<String>,
    /// Value of the `Location` response header; redirects are never followed.
    pub location: Option<String>,
    /// Extracted `<title>` text (HTML entities decoded).
    pub title: Option<String>,
    /// Number of response body bytes read (capped by `body_limit`).
    pub body_bytes: usize,
    /// Transport or deadline error, when the probe did not complete.
    pub error: Option<String>,
}

/// Complete, serializable observation of one authorized recon scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconReport {
    /// Declared scope target that was scanned.
    pub target: ScopeTarget,
    /// UTC timestamp (RFC 3339, microseconds) at which the report was closed.
    pub observed_utc: String,
    /// Capability decision that authorized the declared target.
    pub authorization: Authorization,
    /// Concrete addresses that were authorized and probed for this target.
    pub hosts: Vec<HostObservation>,
    /// One entry per probed address/port pair.
    pub services: Vec<ServiceObservation>,
    /// HTTP observations for open ports (empty when HTTP probing is disabled).
    pub http: Vec<HttpObservation>,
    /// Non-fatal diagnostics: skipped resolved addresses, HTTP failures, ...
    pub errors: Vec<String>,
}

impl ReconReport {
    /// SHA-256 of the canonical JSON encoding of this report. Attach this
    /// digest to ledger nodes and bus events so the raw observation can be
    /// referenced and checked later.
    pub fn report_sha256(&self) -> Result<String, StrikeError> {
        canonical_sha256(self)
    }

    /// Iterator over services whose TCP handshake completed.
    pub fn open_services(&self) -> impl Iterator<Item = &ServiceObservation> {
        self.services.iter().filter(|service| service.open)
    }

    /// All open ports in probe order.
    pub fn open_ports(&self) -> Vec<u16> {
        self.open_services().map(|service| service.port).collect()
    }

    /// Number of addresses that were actually probed.
    pub fn host_count(&self) -> usize {
        self.hosts.len()
    }

    /// Number of open TCP services in this report.
    pub fn open_service_count(&self) -> usize {
        self.open_services().count()
    }
}

/// Deadline and bound configuration for [`ReconEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconConfig {
    /// Per-port TCP connect deadline.
    pub connect_timeout: Duration,
    /// How long to wait for a passive banner after a successful connect.
    pub banner_timeout: Duration,
    /// Whole-request deadline for the bounded HTTP GET probe.
    pub http_timeout: Duration,
    /// Deadline for the DNS lookup of a domain target.
    pub dns_timeout: Duration,
    /// Maximum number of concrete addresses a single target may expand to.
    pub max_hosts: usize,
    /// Maximum number of (distinct) ports accepted for a single scan.
    pub max_ports: usize,
    /// Upper bound on concurrent probe tasks.
    pub concurrency: usize,
    /// Maximum number of HTTP response body bytes inspected per probe.
    pub body_limit: usize,
    /// Maximum number of bytes read for a passive TCP banner.
    pub max_banner_bytes: usize,
    /// Whether an HTTP GET probe is attempted for every open port.
    pub http_probe: bool,
}

impl Default for ReconConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_millis(750),
            banner_timeout: Duration::from_millis(500),
            http_timeout: Duration::from_millis(2_500),
            dns_timeout: Duration::from_millis(3_000),
            max_hosts: 64,
            max_ports: 1_024,
            concurrency: 32,
            body_limit: 65_536,
            max_banner_bytes: 1_024,
            http_probe: true,
        }
    }
}

impl ReconConfig {
    /// Clamp configuration values into safe operational bounds. A zero
    /// concurrency becomes one, and zero limits are raised so that every scan
    /// remains bounded but functional.
    fn normalized(mut self) -> Self {
        self.max_hosts = self.max_hosts.clamp(1, 4_096);
        self.max_ports = self.max_ports.clamp(1, 65_535);
        self.concurrency = self.concurrency.clamp(1, 256);
        self.body_limit = self.body_limit.clamp(1_024, 1_048_576);
        self.max_banner_bytes = self.max_banner_bytes.clamp(64, 65_536);
        self
    }
}

/// Scope-gated recon engine. Clone-shareable through an `Arc`.
pub struct ReconEngine {
    runtime: Arc<QatRuntime>,
    config: ReconConfig,
}

impl ReconEngine {
    /// Create an engine with the default bounded configuration.
    pub fn new(runtime: Arc<QatRuntime>) -> Self {
        Self::with_config(runtime, ReconConfig::default())
    }

    /// Create an engine with an explicit bounded configuration.
    pub fn with_config(runtime: Arc<QatRuntime>, config: ReconConfig) -> Self {
        Self {
            runtime,
            config: config.normalized(),
        }
    }

    /// Effective configuration after clamping.
    pub fn config(&self) -> &ReconConfig {
        &self.config
    }

    /// Scan `target` on `ports`. Authorization of `recon` is the first action;
    /// the function fails with a scope denial before any DNS or socket activity
    /// when no capability covers the target.
    pub async fn scan_target(
        &self,
        target: ScopeTarget,
        ports: &[u16],
    ) -> Result<ReconReport, StrikeError> {
        if ports.is_empty() {
            return Err(StrikeError::InvalidInput(
                "at least one TCP port is required".to_string(),
            ));
        }
        let unique_ports: Vec<u16> = ports
            .iter()
            .copied()
            .collect::<BTreeSet<u16>>()
            .into_iter()
            .collect();
        if unique_ports.len() > self.config.max_ports {
            return Err(StrikeError::TooManyPorts {
                requested: unique_ports.len(),
                limit: self.config.max_ports,
            });
        }

        let mut errors: Vec<String> = Vec::new();

        let (hosts, authorization): (Vec<HostObservation>, Authorization) = match &target {
            ScopeTarget::Ip(_) => {
                let authorization = self.runtime.authorize("recon", target.clone())?;
                let ScopeTarget::Ip(address) = target else {
                    return Err(StrikeError::UnsupportedTarget(target.to_string()));
                };
                let hosts = vec![HostObservation {
                    address,
                    hostname: None,
                    source: HostSource::Literal,
                }];
                (hosts, authorization)
            }
            ScopeTarget::Cidr(network) => {
                let authorization = self.runtime.authorize("recon", target.clone())?;
                let cap = self.config.max_hosts.saturating_add(1);
                let expanded: Vec<IpAddr> = network.hosts().take(cap).collect();
                if expanded.len() > self.config.max_hosts {
                    return Err(StrikeError::TargetTooLarge {
                        limit: self.config.max_hosts,
                    });
                }
                if expanded.is_empty() {
                    return Err(StrikeError::InvalidInput(format!(
                        "CIDR {network} contains no usable host addresses"
                    )));
                }
                for address in &expanded {
                    self.runtime.authorize("recon", ScopeTarget::Ip(*address))?;
                }
                let hosts = expanded
                    .into_iter()
                    .map(|address| HostObservation {
                        address,
                        hostname: None,
                        source: HostSource::Cidr,
                    })
                    .collect();
                (hosts, authorization)
            }
            ScopeTarget::Domain(domain) => {
                let authorization = self.runtime.authorize("recon", target.clone())?;
                let resolved = tokio::time::timeout(
                    self.config.dns_timeout,
                    tokio::net::lookup_host((domain.as_str(), 0)),
                )
                .await
                .map_err(|_| StrikeError::DnsResolution {
                    host: domain.clone(),
                    reason: format!(
                        "lookup timed out after {} ms",
                        self.config.dns_timeout.as_millis()
                    ),
                })?
                .map_err(|error| StrikeError::DnsResolution {
                    host: domain.clone(),
                    reason: error.to_string(),
                })?;
                let mut addresses: Vec<IpAddr> = resolved.map(|socket| socket.ip()).collect();
                addresses.sort();
                addresses.dedup();
                if addresses.is_empty() {
                    return Err(StrikeError::DnsResolution {
                        host: domain.clone(),
                        reason: "resolver returned no addresses".to_string(),
                    });
                }
                if addresses.len() > self.config.max_hosts {
                    return Err(StrikeError::TargetTooLarge {
                        limit: self.config.max_hosts,
                    });
                }
                let mut authorized_hosts = Vec::new();
                let mut first_denial = None;
                for address in addresses {
                    match self.runtime.authorize("recon", ScopeTarget::Ip(address)) {
                        Ok(_) => authorized_hosts.push(HostObservation {
                            address,
                            hostname: Some(domain.clone()),
                            source: HostSource::Dns,
                        }),
                        Err(denied) => {
                            errors.push(format!(
                                "skipped resolved address {address} for domain {domain}: {}",
                                denied.reason
                            ));
                            if first_denial.is_none() {
                                first_denial = Some(denied);
                            }
                        }
                    }
                }
                if authorized_hosts.is_empty() {
                    let denied = first_denial.ok_or_else(|| {
                        StrikeError::InvalidInput(format!(
                            "domain {domain} did not resolve to an authorized address"
                        ))
                    })?;
                    return Err(StrikeError::ResolvedAddressDenied {
                        host: domain.clone(),
                        address: denied.target,
                        reason: denied.reason,
                    });
                }
                (authorized_hosts, authorization)
            }
            other => return Err(StrikeError::UnsupportedTarget(other.to_string())),
        };

        let http_client = if self.config.http_probe {
            Some(self.build_http_client()?)
        } else {
            None
        };
        let config = Arc::new(self.config.clone());
        let semaphore = Arc::new(tokio::sync::Semaphore::new(config.concurrency));
        let mut join_set = JoinSet::new();

        for host in &hosts {
            for port in &unique_ports {
                let permit = semaphore
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|error| StrikeError::ReconSetup(error.to_string()))?;
                let config = Arc::clone(&config);
                let client = http_client.clone();
                let address = host.address;
                let hostname = host.hostname.clone();
                let port = *port;
                join_set.spawn(async move {
                    let _permit = permit;
                    probe_endpoint(config, client, address, port, hostname).await
                });
            }
        }

        let mut services: Vec<ServiceObservation> = Vec::new();
        let mut http: Vec<HttpObservation> = Vec::new();
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(outcome) => {
                    services.push(outcome.service);
                    if let Some(observation) = outcome.http {
                        if let Some(error) = &observation.error {
                            errors.push(format!("{}: {error}", observation.url));
                        }
                        http.push(observation);
                    }
                    if let Some(error) = outcome.error {
                        errors.push(error);
                    }
                }
                Err(join_error) => errors.push(format!("probe task failed: {join_error}")),
            }
        }

        services.sort_by_key(|service| (service.address, service.port));
        http.sort_by_key(|observation| (observation.address, observation.port));
        errors.sort();

        Ok(ReconReport {
            target,
            observed_utc: crate::util::format_utc(crate::util::now_us()),
            authorization,
            hosts,
            services,
            http,
            errors,
        })
    }

    fn build_http_client(&self) -> Result<reqwest::Client, StrikeError> {
        reqwest::Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .timeout(self.config.http_timeout)
            .connect_timeout(self.config.connect_timeout)
            .user_agent(format!("qat-strike/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| StrikeError::ReconSetup(error.to_string()))
    }
}

struct ProbeOutcome {
    service: ServiceObservation,
    http: Option<HttpObservation>,
    error: Option<String>,
}

async fn probe_endpoint(
    config: Arc<ReconConfig>,
    http_client: Option<reqwest::Client>,
    address: IpAddr,
    port: u16,
    hostname: Option<String>,
) -> ProbeOutcome {
    let socket = SocketAddr::new(address, port);
    let started = Instant::now();
    let connected = tokio::time::timeout(config.connect_timeout, TcpStream::connect(socket)).await;
    match connected {
        Err(_) => ProbeOutcome {
            service: ServiceObservation {
                address,
                port,
                open: false,
                banner: None,
                latency_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
            },
            http: None,
            error: None,
        },
        Ok(Err(error)) => {
            // A refused connection is the normal "closed port" answer. Other
            // failures (routing, ACLs) are surfaced as diagnostics.
            let unexpected = error.kind() != std::io::ErrorKind::ConnectionRefused
                && error.kind() != std::io::ErrorKind::TimedOut;
            ProbeOutcome {
                service: ServiceObservation {
                    address,
                    port,
                    open: false,
                    banner: None,
                    latency_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
                },
                http: None,
                error: unexpected.then(|| format!("{socket} connect error: {error}")),
            }
        }
        Ok(Ok(mut stream)) => {
            let latency_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
            let mut buffer = vec![0u8; config.max_banner_bytes.min(4_096)];
            let banner =
                match tokio::time::timeout(config.banner_timeout, stream.read(&mut buffer)).await {
                    Ok(Ok(read)) if read > 0 => {
                        Some(one_line(&String::from_utf8_lossy(&buffer[..read]), 512))
                    }
                    _ => None,
                };
            let _ = stream.shutdown().await;
            drop(stream);

            let http = match http_client {
                Some(client) => Some(
                    http_probe(
                        &config,
                        &client,
                        address,
                        port,
                        hostname.as_deref(),
                        banner.as_deref(),
                    )
                    .await,
                ),
                None => None,
            };
            let http_error = http.as_ref().and_then(|observation| {
                observation
                    .error
                    .as_ref()
                    .map(|error| format!("{}: {error}", observation.url))
            });
            let effective_banner = banner.or_else(|| http.as_ref().and_then(http_banner));
            ProbeOutcome {
                service: ServiceObservation {
                    address,
                    port,
                    open: true,
                    banner: effective_banner,
                    latency_ms,
                },
                http,
                error: http_error,
            }
        }
    }
}

fn http_banner(observation: &HttpObservation) -> Option<String> {
    if observation.error.is_some() {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    if let Some(status) = observation.status {
        parts.push(format!("HTTP {status}"));
    }
    if let Some(server) = &observation.server {
        parts.push(format!("server: {server}"));
    }
    if let Some(title) = &observation.title {
        parts.push(format!("title: {title}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(one_line(&parts.join(" | "), 512))
    }
}

async fn http_probe(
    config: &ReconConfig,
    client: &reqwest::Client,
    address: IpAddr,
    port: u16,
    hostname: Option<&str>,
    _passive_banner: Option<&str>,
) -> HttpObservation {
    let scheme = if matches!(port, 443 | 8443 | 9443) {
        "https"
    } else {
        "http"
    };
    let host_literal = match address {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    let url = format!("{scheme}://{host_literal}:{port}/");
    let mut observation = HttpObservation {
        url: url.clone(),
        address,
        port,
        scheme: scheme.to_string(),
        status: None,
        server: None,
        content_type: None,
        location: None,
        title: None,
        body_bytes: 0,
        error: None,
    };

    let mut request = client
        .get(&url)
        .header(ACCEPT, "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1");
    if let Some(host) = hostname.filter(|value| !value.is_empty()) {
        // Preserve virtual-host routing while the socket stays pinned to the
        // authorized IP literal.
        request = request.header(HOST, format!("{host}:{port}"));
    }

    let result = tokio::time::timeout(config.http_timeout, async {
        let mut response = request.send().await?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let mut body: Vec<u8> = Vec::new();
        while body.len() < config.body_limit {
            match response.chunk().await? {
                Some(chunk) => {
                    let remaining = config.body_limit - body.len();
                    let take = chunk.len().min(remaining);
                    body.extend_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        break;
                    }
                }
                None => break,
            }
        }
        Ok::<_, reqwest::Error>((status, headers, body))
    })
    .await;

    match result {
        Err(_) => {
            observation.error = Some(format!(
                "timed out after {} ms",
                config.http_timeout.as_millis()
            ));
        }
        Ok(Err(error)) => {
            observation.error = Some(truncate_chars(&one_line(&error.to_string(), 300), 300));
        }
        Ok(Ok((status, headers, body))) => {
            observation.status = Some(status);
            observation.server = header_text(&headers, SERVER);
            observation.content_type = header_text(&headers, CONTENT_TYPE);
            observation.location = header_text(&headers, LOCATION);
            observation.body_bytes = body.len();
            let text = String::from_utf8_lossy(&body);
            observation.title = extract_title(&text);
        }
    }
    observation
}

fn header_text(headers: &HeaderMap, name: reqwest::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(|value| one_line(value, 240))
        .filter(|value| !value.is_empty())
}

/// Extract and decode the first `<title>` element from an HTML-like document.
pub fn extract_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let after_tag = &html[start..];
    let open_end = after_tag.find('>')?;
    let rest = &after_tag[open_end + 1..];
    let rest_lower = rest.to_ascii_lowercase();
    let close = rest_lower.find("</title")?;
    let raw_title = &rest[..close];
    let decoded = decode_basic_entities(raw_title);
    let cleaned = one_line(&decoded, 200);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn decode_basic_entities(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(position) = rest.find('&') {
        output.push_str(&rest[..position]);
        let tail = &rest[position..];
        if let Some(end) = tail.find(';').filter(|end| *end <= 12) {
            let entity = &tail[1..end];
            let replacement: Option<char> = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                other => {
                    if let Some(hex) = other
                        .strip_prefix("#x")
                        .or_else(|| other.strip_prefix("#X"))
                    {
                        u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                    } else if let Some(decimal) = other.strip_prefix('#') {
                        decimal.parse::<u32>().ok().and_then(char::from_u32)
                    } else {
                        None
                    }
                }
            };
            if let Some(character) = replacement {
                output.push(character);
                rest = &tail[end + 1..];
                continue;
            }
        }
        output.push('&');
        rest = &tail[1..];
    }
    output.push_str(rest);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn title_extraction_decodes_entities_and_unicode() {
        assert_eq!(
            extract_title(
                "<html><HEAD><TiTlE lang=\"ar\">QAT &amp; Strike — قَطّ</TiTlE></HEAD></html>"
            ),
            Some("QAT & Strike — قَطّ".to_string())
        );
        assert_eq!(
            extract_title("<title>  spaced \n title </title>"),
            Some("spaced title".to_string())
        );
        assert_eq!(extract_title("<html><body>no title</body></html>"), None);
        assert_eq!(extract_title("<title></title>"), None);
        assert_eq!(
            extract_title("<title>A &#x41; &#66; &lt;x&gt;</title>"),
            Some("A A B <x>".to_string())
        );
    }

    #[test]
    fn config_is_clamped_to_safe_bounds() {
        let config = ReconConfig {
            max_hosts: 0,
            max_ports: 0,
            concurrency: 0,
            body_limit: 0,
            max_banner_bytes: 0,
            ..ReconConfig::default()
        }
        .normalized();
        assert_eq!(config.max_hosts, 1);
        assert_eq!(config.max_ports, 1);
        assert_eq!(config.concurrency, 1);
        assert_eq!(config.body_limit, 1_024);
        assert_eq!(config.max_banner_bytes, 64);
        let defaults = ReconConfig::default();
        assert!(defaults.connect_timeout <= Duration::from_secs(2));
        assert!(defaults.http_timeout <= Duration::from_secs(5));
        assert!(defaults.dns_timeout <= Duration::from_secs(5));
    }
}
