//! Real loopback HTTP decoy mesh with honeytokens and adaptive responses.
//!
//! [`DecoyMesh`] binds a TCP listener synchronously (so [`local_addr`] is
//! available before `start`), spawns a bounded accept loop on the current
//! Tokio runtime and serves static local templates for the admin/env/actuator
//! lures. It never binds a non-loopback address unless
//! [`DecoyPolicy::allow_non_loopback`] is explicitly set.
//!
//! Adaptive behaviour (when [`DecoyPolicy::adaptive`] is true):
//!
//! 1. Repeated requests from the same source IP escalate severity, and a
//!    repeat request to an unknown path receives the admin login lure instead
//!    of a 404;
//! 2. If the runtime's [`qat_core_lib::router::HybridRouter`] reports a usable
//!    cloud route, it may choose a persona label from the fixed
//!    [`DECOY_PERSONAS`] allowlist. The body is still rendered locally; the
//!    response source is recorded in [`TrapHit::response_source`] and a local
//!    fallback is reported whenever the cloud route is unavailable or fails.
//!
//! Every request is recorded as a [`TrapHit`] (bounded to `max_hits`), and an
//! optional synchronous recorder closure (used by
//! [`crate::Ring0Engine::start_decoy_mesh`]) appends the ledger node and
//! publishes the bus event before the HTTP response is written.

use std::collections::{BTreeMap, VecDeque};
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

use qat_core_lib::router::{ChatMessage, ChatRequest};
use qat_core_lib::QatRuntime;
use qat_ring0_ebpf::evaluator::now_unix_us;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;

use super::http::{build_response, read_request, HttpError, HttpRequest};
use super::policy::{
    DecoyPolicy, DecoyTemplate, Honeytoken, TrapHit, TrapSeverity, DECOY_PERSONAS,
};
use super::templates::render;
use crate::error::DecoyError;

/// Callback invoked synchronously after a hit is recorded and before the HTTP
/// response is written. Must be quick; the engine appends one ledger node and
/// publishes one bus frame.
pub type TrapHitRecorder = Arc<dyn Fn(&TrapHit) + Send + Sync>;

/// A bound (and optionally started) HTTP decoy mesh.
pub struct DecoyMesh {
    local_addr: SocketAddr,
    std_listener: Mutex<Option<StdTcpListener>>,
    runtime: Arc<QatRuntime>,
    policy: RwLock<DecoyPolicy>,
    tokens: Vec<Honeytoken>,
    hits: Mutex<VecDeque<TrapHit>>,
    shutdown_tx: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
    semaphore: Arc<Semaphore>,
    started: AtomicBool,
    stopped: AtomicBool,
    running: AtomicBool,
    recorder: Option<TrapHitRecorder>,
}

impl DecoyMesh {
    /// Bind a loopback decoy listener with the default lure policy.
    ///
    /// Fails with [`DecoyError::NonLoopbackBind`] for a non-loopback address
    /// because `allow_non_loopback` is false by default.
    pub fn bind(addr: SocketAddr, runtime: Arc<QatRuntime>) -> Result<Arc<Self>, DecoyError> {
        Self::bind_inner(addr, runtime, DecoyPolicy::default(), None)
    }

    /// Bind with an explicit policy (still loopback-only unless the policy
    /// sets `allow_non_loopback`).
    pub fn bind_with_policy(
        addr: SocketAddr,
        runtime: Arc<QatRuntime>,
        policy: DecoyPolicy,
    ) -> Result<Arc<Self>, DecoyError> {
        Self::bind_inner(addr, runtime, policy, None)
    }

    /// Bind with an explicit policy and a synchronous hit recorder.
    pub fn bind_with_policy_and_recorder(
        addr: SocketAddr,
        runtime: Arc<QatRuntime>,
        policy: DecoyPolicy,
        recorder: TrapHitRecorder,
    ) -> Result<Arc<Self>, DecoyError> {
        Self::bind_inner(addr, runtime, policy, Some(recorder))
    }

    fn bind_inner(
        addr: SocketAddr,
        runtime: Arc<QatRuntime>,
        policy: DecoyPolicy,
        recorder: Option<TrapHitRecorder>,
    ) -> Result<Arc<Self>, DecoyError> {
        let policy = policy.normalise()?;
        if !addr.ip().is_loopback() && !policy.allow_non_loopback {
            return Err(DecoyError::NonLoopbackBind(addr));
        }
        let listener = StdTcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        let tokens = Honeytoken::generate_set(now_unix_us())?;
        let (shutdown_tx, _) = watch::channel(false);
        let semaphore = Arc::new(Semaphore::new(policy.max_concurrent_connections));
        Ok(Arc::new(Self {
            local_addr,
            std_listener: Mutex::new(Some(listener)),
            runtime,
            policy: RwLock::new(policy),
            tokens,
            hits: Mutex::new(VecDeque::new()),
            shutdown_tx,
            task: Mutex::new(None),
            semaphore,
            started: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            running: AtomicBool::new(false),
            recorder,
        }))
    }

    /// The bound TCP address (available immediately after `bind`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Snapshot of the current policy.
    pub fn policy(&self) -> DecoyPolicy {
        self.policy
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Policy revision.
    pub fn revision(&self) -> u64 {
        self.policy().revision
    }

    /// Replace the policy for subsequent requests (validated and normalised).
    ///
    /// The connection semaphore size is fixed at bind time; changing
    /// `max_concurrent_connections` via this method has no effect until a new
    /// mesh is bound.
    pub fn set_policy(&self, policy: DecoyPolicy) -> Result<(), DecoyError> {
        let normalised = policy.normalise()?;
        *self
            .policy
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = normalised;
        Ok(())
    }

    /// The honeytokens minted for this mesh (never persisted to disk here).
    pub fn tokens(&self) -> Vec<Honeytoken> {
        self.tokens.clone()
    }

    /// Snapshot of retained hits, oldest first.
    pub fn hits(&self) -> Vec<TrapHit> {
        self.hits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    /// Number of retained hits.
    pub fn hit_count(&self) -> usize {
        self.hits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// True between a successful `start` and the end of the accept loop.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Start the accept loop on the current Tokio runtime.
    ///
    /// Infallible signature for the Wave 1 interface; use [`try_start`] when
    /// no runtime is guaranteed. Panics (documented) only outside a Tokio
    /// runtime or after a previous start error consumed the listener.
    pub fn start(self: &Arc<Self>) -> Arc<Self> {
        match self.try_start() {
            Ok(mesh) => mesh,
            Err(error) => panic!("DecoyMesh::start failed: {error}"),
        }
    }

    /// Fallible start: an error instead of a panic outside a runtime or after
    /// the mesh has been stopped.
    pub fn try_start(self: &Arc<Self>) -> Result<Arc<Self>, DecoyError> {
        if self.started.load(Ordering::Acquire) {
            return Ok(Arc::clone(self));
        }
        if self.stopped.load(Ordering::Acquire) {
            return Err(DecoyError::Stopped);
        }
        let handle = tokio::runtime::Handle::try_current()
            .map_err(|error| DecoyError::NoRuntime(error.to_string()))?;
        let std_listener = self
            .std_listener
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
            .ok_or(DecoyError::Stopped)?;
        let listener = TcpListener::from_std(std_listener)?;
        let shutdown = self.shutdown_tx.subscribe();
        let weak: Weak<Self> = Arc::downgrade(self);
        let semaphore = Arc::clone(&self.semaphore);
        let task = handle.spawn(async move {
            serve(weak, listener, shutdown, semaphore).await;
        });
        *self
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(task);
        self.started.store(true, Ordering::Release);
        self.running.store(true, Ordering::Release);
        Ok(Arc::clone(self))
    }

    /// Gracefully stop accepting connections, release the listener and wait
    /// (bounded) for in-flight connections to drain.
    ///
    /// Idempotent; safe before `start`. A stopped mesh cannot be restarted.
    pub async fn stop(&self) -> Result<(), DecoyError> {
        self.stopped.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
        let handle = self
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(handle) = handle {
            handle.await.map_err(|error| {
                DecoyError::Io(std::io::Error::other(format!(
                    "decoy mesh task failed: {error}"
                )))
            })?;
        }
        // Wait for connection handlers to release their permits. Every handler
        // is bounded by the request read timeout, so this drain terminates.
        let policy = self.policy();
        let permits = policy.max_concurrent_connections.max(1) as u32;
        let drain_budget = Duration::from_millis(policy.request_timeout_ms.saturating_add(1000));
        let _ = tokio::time::timeout(
            drain_budget,
            Arc::clone(&self.semaphore).acquire_many_owned(permits),
        )
        .await;
        self.running.store(false, Ordering::Release);
        Ok(())
    }

    fn remember(&self, hit: TrapHit) {
        let max_hits = self.policy().max_hits;
        {
            let mut hits = self
                .hits
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            while hits.len() >= max_hits {
                hits.pop_front();
            }
            hits.push_back(hit.clone());
        }
        if let Some(recorder) = &self.recorder {
            recorder(&hit);
        }
    }

    fn prior_hits_from(&self, source_ip: std::net::IpAddr) -> usize {
        self.hits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .filter(|hit| hit.source.ip() == source_ip)
            .count()
    }

    fn match_honeytoken(&self, request: &HttpRequest) -> Option<&Honeytoken> {
        let mut haystack = String::new();
        haystack.push_str(&request.target);
        haystack.push('\n');
        for (name, value) in &request.headers {
            haystack.push_str(name);
            haystack.push(':');
            haystack.push_str(value);
            haystack.push('\n');
        }
        haystack.push_str(&String::from_utf8_lossy(&request.body));
        self.tokens
            .iter()
            .find(|token| haystack.contains(&token.value))
    }

    async fn select_persona(
        &self,
        policy: &DecoyPolicy,
        request: &HttpRequest,
    ) -> Option<(String, String)> {
        if self.runtime.router.is_air_gap() {
            return None;
        }
        if !self.runtime.router.route().is_cloud() {
            return None;
        }
        let chat = ChatRequest::new(vec![
            ChatMessage::system(
                "You are the QAT decoy persona selector. Reply with exactly one token and nothing else: legacy-admin, staging-env, ci-runner, internal-portal.",
            ),
            ChatMessage::user(format!(
                "HTTP {} requested path {}. Choose the decoy persona token.",
                request.method, request.path
            )),
        ]);
        let timeout = Duration::from_millis(policy.cloud_timeout_ms);
        match tokio::time::timeout(timeout, self.runtime.router.complete(chat)).await {
            Ok(Ok(response)) if response.route.is_cloud() => {
                let content = response.content.to_ascii_lowercase();
                let persona = DECOY_PERSONAS
                    .iter()
                    .copied()
                    .find(|candidate| content.contains(candidate))?;
                let model = response.route.model().unwrap_or("cloud").to_string();
                Some((persona.to_string(), format!("cloud-router:{model}")))
            }
            // A local survival answer is not a cloud decision; never claim one.
            _ => None,
        }
    }

    async fn respond_http_error(
        &self,
        stream: &mut TcpStream,
        peer: SocketAddr,
        policy: &DecoyPolicy,
        error: &HttpError,
    ) {
        if matches!(error, HttpError::ConnectionClosed | HttpError::Io(_)) {
            return;
        }
        let status = match error {
            HttpError::HeadersTooLarge(_) => 431,
            HttpError::BodyTooLarge(_) => 413,
            _ => 400,
        };
        let rendered = render(DecoyTemplate::BadRequest, policy, &self.tokens, None, "GET");
        let response = build_response(
            status,
            rendered.content_type,
            &rendered.headers,
            rendered.body.as_bytes(),
            false,
            &policy.server_name,
        );
        self.remember(TrapHit {
            source: peer,
            path: "<malformed>".to_string(),
            method: "<invalid>".to_string(),
            headers: BTreeMap::new(),
            ts: now_unix_us(),
            token: None,
            severity: TrapSeverity::Medium,
            query: None,
            template: DecoyTemplate::BadRequest.as_str().to_string(),
            response_source: "local-template".to_string(),
            policy_revision: policy.revision,
        });
        let _ = stream.write_all(&response).await;
        let _ = stream.shutdown().await;
    }

    async fn handle_connection(self: Arc<Self>, mut stream: TcpStream, peer: SocketAddr) {
        let policy = self.policy();
        let read = tokio::time::timeout(
            Duration::from_millis(policy.request_timeout_ms),
            read_request(&mut stream, policy.max_header_bytes, policy.max_body_bytes),
        )
        .await;
        let request = match read {
            Ok(Ok(request)) => request,
            Ok(Err(error)) => {
                self.respond_http_error(&mut stream, peer, &policy, &error)
                    .await;
                return;
            }
            Err(_) => return,
        };

        let now = now_unix_us();
        let prior = self.prior_hits_from(peer.ip());
        let token_match = self
            .match_honeytoken(&request)
            .map(|token| token.id.clone());

        let lookup = request.path.to_ascii_lowercase();
        let lure = policy.lure_for(&lookup).map(|(_, spec)| *spec);
        let mut template = lure
            .map(|spec| spec.template)
            .unwrap_or(DecoyTemplate::NotFound);
        let mut severity = lure.map(|spec| spec.severity).unwrap_or(TrapSeverity::Low);
        let mut response_source = "local-template".to_string();
        let mut persona: Option<String> = None;

        let method_upper = request.method.to_ascii_uppercase();
        if !matches!(method_upper.as_str(), "GET" | "HEAD" | "POST") {
            template = DecoyTemplate::MethodNotAllowed;
        }

        if policy.adaptive && prior.saturating_add(1) >= policy.repeat_escalation_threshold {
            severity = severity.escalate();
            if template == DecoyTemplate::NotFound {
                template = DecoyTemplate::AdminLogin;
                response_source.push_str("+repeat-escalation");
            }
        }
        if token_match.is_some() {
            severity = TrapSeverity::Critical;
        }

        if policy.adaptive
            && matches!(
                template,
                DecoyTemplate::AdminLogin
                    | DecoyTemplate::AdminConfig
                    | DecoyTemplate::EnvFile
                    | DecoyTemplate::ActuatorInfo
                    | DecoyTemplate::ActuatorEnv
            )
        {
            if let Some((selected, source)) = self.select_persona(&policy, &request).await {
                persona = Some(selected);
                if response_source.ends_with("+repeat-escalation") {
                    response_source = format!("{source}+repeat-escalation");
                } else {
                    response_source = source;
                }
            }
        }

        let rendered = render(
            template,
            &policy,
            &self.tokens,
            persona.as_deref(),
            &request.method,
        );
        let hit = TrapHit {
            source: peer,
            path: request.path.clone(),
            method: request.method.clone(),
            headers: super::policy::redact_credential_headers(&request.headers),
            ts: now,
            token: token_match,
            severity,
            query: request
                .query
                .as_deref()
                .map(super::policy::redact_credential_query),
            template: template.as_str().to_string(),
            response_source,
            policy_revision: policy.revision,
        };
        // Record first so ledger and bus observers see the hit before the
        // attacker receives the response.
        self.remember(hit);

        let head_only = request.method.eq_ignore_ascii_case("HEAD");
        let response = build_response(
            rendered.status,
            rendered.content_type,
            &rendered.headers,
            rendered.body.as_bytes(),
            head_only,
            &policy.server_name,
        );
        let _ = stream.write_all(&response).await;
        let _ = stream.shutdown().await;
    }
}

async fn serve(
    weak: Weak<DecoyMesh>,
    listener: TcpListener,
    mut shutdown: watch::Receiver<bool>,
    semaphore: Arc<Semaphore>,
) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let Some(mesh) = weak.upgrade() else { break; };
                        let permit = match Arc::clone(&semaphore).try_acquire_owned() {
                            Ok(permit) => permit,
                            Err(_) => { drop(stream); continue; }
                        };
                        let weak_child = weak.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Some(mesh) = weak_child.upgrade() {
                                mesh.handle_connection(stream, peer).await;
                            }
                        });
                        drop(mesh);
                    }
                    Err(error) => {
                        if error.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
        }
    }
    if let Some(mesh) = weak.upgrade() {
        mesh.running.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::AsyncReadExt;

    fn loopback() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    /// One shared runtime per test binary keeps the ONNX environment setup cost
    /// out of every test. The runtime is air-gapped so the router never
    /// attempts cloud egress.
    async fn shared_runtime() -> Arc<QatRuntime> {
        static RUNTIME: tokio::sync::OnceCell<(tempfile::TempDir, Arc<QatRuntime>)> =
            tokio::sync::OnceCell::const_new();
        let (_, runtime) = RUNTIME
            .get_or_init(|| async {
                let dir = tempfile::tempdir().expect("tempdir");
                let runtime = Arc::new(QatRuntime::open(dir.path()).expect("runtime opens"));
                runtime.router.set_air_gap(true);
                (dir, runtime)
            })
            .await;
        Arc::clone(runtime)
    }

    async fn http_once(addr: SocketAddr, raw: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect(addr).await.expect("connect decoy");
        stream.write_all(raw).await.expect("write request");
        stream.shutdown().await.expect("shutdown write half");
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(4), stream.read_to_end(&mut response))
            .await
            .expect("response timeout")
            .expect("read response");
        response
    }

    fn split_response(response: &[u8]) -> (String, String) {
        let text = String::from_utf8_lossy(response).to_string();
        let (head, body) = text
            .split_once("\r\n\r\n")
            .expect("response has header terminator");
        (head.to_string(), body.to_string())
    }

    #[tokio::test]
    async fn env_lure_is_served_and_honeytoken_reuse_is_detected() {
        let runtime = shared_runtime().await;
        let mesh = DecoyMesh::bind(loopback(), Arc::clone(&runtime))
            .expect("bind")
            .start();
        assert!(mesh.is_running());
        let addr = mesh.local_addr();
        assert_ne!(addr.port(), 0);

        let response = http_once(
            addr,
            b"GET /env HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: probe/1.0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(crate::decoy::http::response_status(&response), Some(200));
        let (head, body) = split_response(&response);
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert!(head.contains("Server: nginx/1.24.0"), "{head}");
        assert!(
            head.contains("Content-Type: text/plain; charset=utf-8"),
            "{head}"
        );
        assert!(body.contains("QAT_API_KEY=qat_live_"), "{body}");
        assert!(body.contains("AWS_ACCESS_KEY_ID=AKIA"), "{body}");

        let hits = mesh.hits();
        assert_eq!(hits.len(), 1);
        let hit = &hits[0];
        assert_eq!(hit.path, "/env");
        assert_eq!(hit.method, "GET");
        assert_eq!(hit.template, "env_file");
        assert_eq!(hit.severity, TrapSeverity::Critical);
        assert_eq!(hit.token, None);
        assert_eq!(hit.response_source, "local-template");
        assert_eq!(hit.policy_revision, 1);
        assert_eq!(
            hit.headers.get("user-agent").map(String::as_str),
            Some("probe/1.0")
        );
        assert_eq!(
            hit.source.ip(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        );

        // A stolen honeytoken replayed in a header raises a Critical hit
        // linked to the token id.
        let tokens = mesh.tokens();
        let api = tokens
            .iter()
            .find(|token| token.kind == super::super::policy::HoneytokenKind::ApiKey)
            .expect("api token");
        let request = format!(
            "GET /admin HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            api.value
        );
        let response = http_once(addr, request.as_bytes()).await;
        assert_eq!(crate::decoy::http::response_status(&response), Some(200));
        let (head, body) = split_response(&response);
        assert!(
            head.contains("Set-Cookie: qat_decoy_session=qat_sess_"),
            "{head}"
        );
        assert!(body.contains("Operations Portal"), "{body}");

        let hits = mesh.hits();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[1].path, "/admin");
        assert_eq!(hits[1].template, "admin_login");
        assert_eq!(hits[1].token.as_deref(), Some(api.id.as_str()));
        assert_eq!(hits[1].severity, TrapSeverity::Critical);
        // The honeytoken was matched, but the credential header value itself
        // is never retained in the hit (which is copied into the ledger).
        assert_eq!(
            hits[1].headers.get("authorization").map(String::as_str),
            Some(super::super::policy::REDACTED_HEADER_VALUE)
        );
        assert!(!serde_json::to_string(&hits[1])
            .unwrap()
            .contains(&api.value));

        // Cookie values are redacted too; the header name is kept.
        let response = http_once(
            addr,
            b"GET /admin HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: session=victim-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(crate::decoy::http::response_status(&response), Some(200));
        let hits = mesh.hits();
        assert_eq!(hits.len(), 3);
        assert_eq!(
            hits[2].headers.get("cookie").map(String::as_str),
            Some(super::super::policy::REDACTED_HEADER_VALUE)
        );
        assert!(!serde_json::to_string(&hits[2])
            .unwrap()
            .contains("victim-secret"));

        // A credential in the query string is matched if it is a honeytoken,
        // then the stored query keeps the parameter name and drops the value.
        let query_request = format!(
            "GET /admin?api_key={}&page=2 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            api.value
        );
        let response = http_once(addr, query_request.as_bytes()).await;
        assert_eq!(crate::decoy::http::response_status(&response), Some(200));
        let hits = mesh.hits();
        assert_eq!(hits.len(), 4);
        assert_eq!(hits[3].token.as_deref(), Some(api.id.as_str()));
        assert_eq!(
            hits[3].query.as_deref(),
            Some(
                format!(
                    "api_key={}&page=2",
                    super::super::policy::REDACTED_QUERY_VALUE
                )
                .as_str()
            )
        );
        let query_hit_json = serde_json::to_string(&hits[3]).unwrap();
        assert!(!query_hit_json.contains(&api.value), "{query_hit_json}");
        assert!(query_hit_json.contains("page=2"), "{query_hit_json}");

        let response = http_once(
            addr,
            b"GET /admin?password=query-secret-55&user=alice HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(crate::decoy::http::response_status(&response), Some(200));
        let hits = mesh.hits();
        assert_eq!(hits.len(), 5);
        assert!(!serde_json::to_string(&hits[4])
            .unwrap()
            .contains("query-secret-55"));
        assert_eq!(
            hits[4].query.as_deref(),
            Some(
                format!(
                    "password={}&user=alice",
                    super::super::policy::REDACTED_QUERY_VALUE
                )
                .as_str()
            )
        );

        // POST to the login lure is answered with 401.
        let response = http_once(
            addr,
            b"POST /admin/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 25\r\nConnection: close\r\n\r\nusername=admin&password=x",
        )
        .await;
        assert_eq!(crate::decoy::http::response_status(&response), Some(401));
        let hits = mesh.hits();
        assert_eq!(hits.last().unwrap().method, "POST");

        mesh.stop().await.expect("stop");
        assert!(!mesh.is_running());
        // Graceful stop: the listener is gone, so a fresh connection fails or
        // is never served.
        let connect =
            tokio::time::timeout(Duration::from_millis(500), TcpStream::connect(addr)).await;
        assert!(
            matches!(connect, Err(_) | Ok(Err(_))),
            "stopped mesh must not accept connections"
        );
        // Stopping again is harmless.
        mesh.stop().await.expect("second stop");
    }

    #[tokio::test]
    async fn adaptive_escalation_and_unknown_paths() {
        let runtime = shared_runtime().await;
        let mut policy = DecoyPolicy::default();
        policy.adaptive = true;
        policy.repeat_escalation_threshold = 3;
        let mesh = DecoyMesh::bind_with_policy(loopback(), Arc::clone(&runtime), policy)
            .expect("bind")
            .start();
        let addr = mesh.local_addr();
        let raw =
            b"GET /not-a-real-endpoint HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";

        // Requests 1 and 2 from the same IP are ordinary 404s.
        for expected in [404u16, 404] {
            let response = http_once(addr, raw).await;
            assert_eq!(
                crate::decoy::http::response_status(&response),
                Some(expected)
            );
        }
        // Request 3 reaches the threshold: the unknown path now serves the
        // admin login lure and severity escalates from Low to Medium.
        let response = http_once(addr, raw).await;
        assert_eq!(crate::decoy::http::response_status(&response), Some(200));
        let (_, body) = split_response(&response);
        assert!(body.contains("Operations Portal"));

        let hits = mesh.hits();
        assert_eq!(hits.len(), 3);
        assert_eq!(hits[0].template, "not_found");
        assert_eq!(hits[0].severity, TrapSeverity::Low);
        assert_eq!(hits[2].template, "admin_login");
        assert_eq!(hits[2].severity, TrapSeverity::Medium);
        assert_eq!(hits[2].response_source, "local-template+repeat-escalation");

        // A known lure on its first hit is not escalated.
        let response = http_once(
            addr,
            b"GET /actuator/env HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(crate::decoy::http::response_status(&response), Some(200));
        let (_, body) = split_response(&response);
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("actuator env json");
        assert_eq!(
            parsed["propertySources"][0]["properties"]["QAT_API_KEY"]["value"]
                .as_str()
                .map(|value| value.starts_with("qat_live_")),
            Some(true)
        );
        let hits = mesh.hits();
        assert_eq!(hits.last().unwrap().template, "actuator_env");
        mesh.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn non_loopback_bind_is_refused_by_default() {
        let runtime = shared_runtime().await;
        let refused = DecoyMesh::bind("0.0.0.0:0".parse().unwrap(), Arc::clone(&runtime));
        match refused {
            Err(DecoyError::NonLoopbackBind(addr)) => assert_eq!(addr.port(), 0),
            Ok(_) => panic!("non-loopback bind must be refused by default"),
            Err(other) => panic!("unexpected error: {other}"),
        }
        // Explicit opt-in is required to bind a non-loopback listener.
        let mut policy = DecoyPolicy::default();
        policy.allow_non_loopback = true;
        let mesh =
            DecoyMesh::bind_with_policy("0.0.0.0:0".parse().unwrap(), Arc::clone(&runtime), policy)
                .expect("explicit opt-in binds");
        mesh.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn head_has_no_body_and_unknown_method_gets_405() {
        let runtime = shared_runtime().await;
        let mesh = DecoyMesh::bind(loopback(), Arc::clone(&runtime))
            .expect("bind")
            .start();
        let addr = mesh.local_addr();

        let head = http_once(
            addr,
            b"HEAD /admin HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        let (head_text, body) = split_response(&head);
        assert!(head_text.starts_with("HTTP/1.1 200 OK"), "{head_text}");
        assert!(head_text.contains("Content-Length: "), "{head_text}");
        assert!(body.is_empty(), "HEAD response must not carry a body");

        let put = http_once(
            addr,
            b"PUT /env HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(crate::decoy::http::response_status(&put), Some(405));
        let hits = mesh.hits();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].method, "HEAD");
        assert_eq!(hits[0].template, "admin_login");
        assert_eq!(hits[1].method, "PUT");
        assert_eq!(hits[1].template, "method_not_allowed");
        mesh.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn recorder_sees_hits_before_response_and_malformed_is_recorded() {
        let runtime = shared_runtime().await;
        let seen = Arc::new(AtomicUsize::new(0));
        let seen_clone = Arc::clone(&seen);
        let recorder: TrapHitRecorder = Arc::new(move |hit: &TrapHit| {
            if hit.template == "env_file" {
                seen_clone.fetch_add(1, Ordering::SeqCst);
            }
        });
        let mesh = DecoyMesh::bind_with_policy_and_recorder(
            loopback(),
            runtime,
            DecoyPolicy::default(),
            recorder,
        )
        .expect("bind")
        .start();
        let addr = mesh.local_addr();

        let response = http_once(
            addr,
            b"GET /env HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(crate::decoy::http::response_status(&response), Some(200));
        assert_eq!(seen.load(Ordering::SeqCst), 1, "recorder ran synchronously");
        assert_eq!(mesh.hit_count(), 1);

        // A malformed request gets a 400 and is recorded as a malformed hit.
        let bad = http_once(addr, b"GARBAGE\r\n\r\n").await;
        assert_eq!(crate::decoy::http::response_status(&bad), Some(400));
        let hits = mesh.hits();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[1].path, "<malformed>");
        assert_eq!(hits[1].template, "bad_request");
        assert_eq!(seen.load(Ordering::SeqCst), 1);

        mesh.stop().await.expect("stop");
    }
}
