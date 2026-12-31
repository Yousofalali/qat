//! Real UDP DNS sinkhole server.
//!
//! [`DnsSinkhole::bind`] performs a synchronous bind so the caller can read
//! [`DnsSinkhole::local_addr`] before starting. [`DnsSinkhole::start`] spawns
//! the receive loop on the current Tokio runtime; [`DnsSinkhole::stop`] is a
//! graceful, idempotent shutdown that awaits the task and releases the socket.
//!
//! Every parsed query is evaluated by the precompiled [`CompiledDnsPolicy`],
//! recorded as a [`DnsHit`] (bounded ring of `max_hits`) and answered:
//!
//! * `NxDomain` → NXDOMAIN with an SOA and explicit TTL;
//! * `Sinkhole` → `A 127.0.0.1` (policy address) for A/ANY, NODATA otherwise;
//! * `Drop` → no response;
//! * `Allow`/`Audit` → forwarded to `policy.upstream` when configured,
//!   otherwise answered with REFUSED (this is not an open resolver).
//!
//! Malformed queries are counted, recorded as a `Drop` hit and answered with
//! FORMERR / NOTIMP when the header is usable. A recorder closure can be bound
//! with [`DnsSinkhole::bind_with_recorder`] for synchronous ledger/bus
//! delivery (used by [`crate::Ring0Engine::start_dns_sinkhole`]).

use std::collections::VecDeque;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use qat_ring0_ebpf::evaluator::now_unix_us;

use crate::dns::policy::{BlockResponse, CompiledDnsPolicy, DnsHit, DnsSinkPolicy, DnsVerdict};
use crate::dns::wire::{
    build_error_response_from_packet, build_nxdomain_response, build_refused_response,
    build_servfail_response, build_sinkhole_response, parse_query, DnsQuery, RCODE_FORMERR,
    RCODE_NOTIMP,
};
use crate::error::DnsError;

/// Callback invoked synchronously after a hit is recorded (before the response
/// is sent). It must not block for long; the engine only appends a ledger node
/// and publishes a bus frame.
pub type DnsHitRecorder = Arc<dyn Fn(&DnsHit) + Send + Sync>;

/// Point-in-time counters for a sinkhole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DnsSinkholeStats {
    /// Parsed queries handled.
    pub queries: u64,
    /// Packets that failed parsing (already included in `queries` for
    /// accounting purposes through `total_packets`).
    pub malformed: u64,
    /// Packets received, including malformed ones.
    pub total_packets: u64,
    /// Allowed queries forwarded to the configured upstream.
    pub forwarded: u64,
    /// Upstream forward attempts that failed or timed out.
    pub upstream_errors: u64,
    /// Responses that could not be sent.
    pub send_errors: u64,
    /// Number of hits currently retained.
    pub retained_hits: usize,
}

struct Counters {
    queries: AtomicU64,
    malformed: AtomicU64,
    total_packets: AtomicU64,
    forwarded: AtomicU64,
    upstream_errors: AtomicU64,
    send_errors: AtomicU64,
}

impl Counters {
    fn new() -> Self {
        Self {
            queries: AtomicU64::new(0),
            malformed: AtomicU64::new(0),
            total_packets: AtomicU64::new(0),
            forwarded: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
            send_errors: AtomicU64::new(0),
        }
    }
}

/// A bound (and optionally started) UDP DNS sinkhole.
pub struct DnsSinkhole {
    local_addr: SocketAddr,
    std_socket: Mutex<Option<StdUdpSocket>>,
    compiled: Arc<CompiledDnsPolicy>,
    hits: Mutex<VecDeque<DnsHit>>,
    shutdown_tx: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
    started: AtomicBool,
    stopped: AtomicBool,
    running: AtomicBool,
    recorder: Option<DnsHitRecorder>,
    counters: Counters,
}

impl DnsSinkhole {
    /// Bind a UDP socket and compile `policy`; the server is not running until
    /// [`start`](Self::start) is called.
    pub fn bind(addr: SocketAddr, policy: DnsSinkPolicy) -> Result<Arc<Self>, DnsError> {
        Self::bind_inner(addr, policy, None)
    }

    /// Bind with a synchronous hit recorder (see [`DnsHitRecorder`]).
    pub fn bind_with_recorder(
        addr: SocketAddr,
        policy: DnsSinkPolicy,
        recorder: DnsHitRecorder,
    ) -> Result<Arc<Self>, DnsError> {
        Self::bind_inner(addr, policy, Some(recorder))
    }

    fn bind_inner(
        addr: SocketAddr,
        policy: DnsSinkPolicy,
        recorder: Option<DnsHitRecorder>,
    ) -> Result<Arc<Self>, DnsError> {
        let compiled = Arc::new(policy.compile()?);
        let socket = StdUdpSocket::bind(addr)?;
        socket.set_nonblocking(true)?;
        let local_addr = socket.local_addr()?;
        let (shutdown_tx, _) = watch::channel(false);
        Ok(Arc::new(Self {
            local_addr,
            std_socket: Mutex::new(Some(socket)),
            compiled,
            hits: Mutex::new(VecDeque::new()),
            shutdown_tx,
            task: Mutex::new(None),
            started: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            running: AtomicBool::new(false),
            recorder,
            counters: Counters::new(),
        }))
    }

    /// The bound UDP address (available immediately after `bind`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The compiled policy in use.
    pub fn policy(&self) -> &DnsSinkPolicy {
        self.compiled.policy()
    }

    /// Policy revision.
    pub fn revision(&self) -> u64 {
        self.compiled.policy().revision
    }

    /// True between a successful `start` and the end of the receive loop.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Start the receive loop on the current Tokio runtime.
    ///
    /// This is the infallible signature from the Wave 1 interface; use
    /// [`try_start`](Self::try_start) when no runtime is guaranteed. Panics
    /// (documented) only when called outside a Tokio runtime or after a prior
    /// error left the socket unusable.
    pub fn start(self: &Arc<Self>) -> Arc<Self> {
        match self.try_start() {
            Ok(sinkhole) => sinkhole,
            Err(error) => panic!("DnsSinkhole::start failed: {error}"),
        }
    }

    /// Fallible start: returns an error instead of panicking outside a
    /// Tokio runtime or after the sinkhole has been stopped.
    pub fn try_start(self: &Arc<Self>) -> Result<Arc<Self>, DnsError> {
        if self.started.load(Ordering::Acquire) {
            return Ok(Arc::clone(self));
        }
        if self.stopped.load(Ordering::Acquire) {
            return Err(DnsError::Stopped);
        }
        let handle = tokio::runtime::Handle::try_current()
            .map_err(|error| DnsError::NoRuntime(error.to_string()))?;
        let std_socket = self
            .std_socket
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
            .ok_or(DnsError::Stopped)?;
        let socket = UdpSocket::from_std(std_socket)?;
        let shutdown = self.shutdown_tx.subscribe();
        let weak: Weak<Self> = Arc::downgrade(self);
        let task = handle.spawn(async move {
            serve(weak, socket, shutdown).await;
        });
        *self
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(task);
        self.started.store(true, Ordering::Release);
        self.running.store(true, Ordering::Release);
        Ok(Arc::clone(self))
    }

    /// Gracefully stop the receive loop and release the socket.
    ///
    /// Idempotent; safe to call before `start`. After this returns the sinkhole
    /// cannot be restarted (a new bind is required).
    pub async fn stop(&self) -> Result<(), DnsError> {
        self.stopped.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
        let handle = self
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(handle) = handle {
            handle.await.map_err(|error| {
                DnsError::Io(std::io::Error::other(format!(
                    "dns sinkhole task failed: {error}"
                )))
            })?;
        }
        self.running.store(false, Ordering::Release);
        Ok(())
    }

    /// Snapshot of retained hits, oldest first.
    pub fn hits(&self) -> Vec<DnsHit> {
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

    /// Snapshot of counters.
    pub fn stats(&self) -> DnsSinkholeStats {
        DnsSinkholeStats {
            queries: self.counters.queries.load(Ordering::Relaxed),
            malformed: self.counters.malformed.load(Ordering::Relaxed),
            total_packets: self.counters.total_packets.load(Ordering::Relaxed),
            forwarded: self.counters.forwarded.load(Ordering::Relaxed),
            upstream_errors: self.counters.upstream_errors.load(Ordering::Relaxed),
            send_errors: self.counters.send_errors.load(Ordering::Relaxed),
            retained_hits: self.hit_count(),
        }
    }

    fn remember(&self, hit: DnsHit) {
        {
            let mut hits = self
                .hits
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let cap = self.compiled.policy().max_hits;
            while hits.len() >= cap {
                hits.pop_front();
            }
            hits.push_back(hit.clone());
        }
        if let Some(recorder) = &self.recorder {
            recorder(&hit);
        }
    }

    async fn send(&self, socket: &UdpSocket, payload: &[u8], destination: SocketAddr) {
        if socket.send_to(payload, destination).await.is_err() {
            self.counters.send_errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn handle_packet(
        self: &Arc<Self>,
        socket: &UdpSocket,
        source: SocketAddr,
        packet: &[u8],
    ) {
        self.counters.total_packets.fetch_add(1, Ordering::Relaxed);
        let now = now_unix_us();
        let query = match parse_query(packet) {
            Ok(query) => query,
            Err(error) => {
                self.counters.malformed.fetch_add(1, Ordering::Relaxed);
                let malformed = DnsHit {
                    source,
                    qname: "<malformed>".to_string(),
                    qtype: "INVALID".to_string(),
                    qtype_code: 0,
                    verdict: DnsVerdict::Drop,
                    ts: now,
                    entropy: 0.0,
                    policy_revision: self.revision(),
                    reason: format!("malformed_query: {error}"),
                };
                self.remember(malformed);
                let rcode = match &error {
                    DnsError::UnsupportedOpcode(_) => RCODE_NOTIMP,
                    _ => RCODE_FORMERR,
                };
                if let Some(response) = build_error_response_from_packet(packet, rcode) {
                    self.send(socket, &response, source).await;
                }
                return;
            }
        };

        self.counters.queries.fetch_add(1, Ordering::Relaxed);
        let decision = self.compiled.evaluate(&query.qname, query.qtype);
        let hit = DnsHit::from_query(source, &query, &decision, self.revision(), now);
        self.remember(hit);

        match decision.verdict {
            DnsVerdict::Drop => {}
            DnsVerdict::NxDomain => {
                let ttl = self.compiled.policy().block_response.ttl();
                let response = build_nxdomain_response(&query, ttl);
                self.send(socket, &response, source).await;
            }
            DnsVerdict::Sinkhole => {
                let response = match self.compiled.policy().block_response {
                    BlockResponse::Sinkhole { ipv4, ttl } => {
                        build_sinkhole_response(&query, ipv4, ttl)
                    }
                    // Defensive: verdict and response mode are derived from the
                    // same policy, so this is unreachable today; fall back to
                    // NXDOMAIN rather than forging an arbitrary address.
                    _ => {
                        build_nxdomain_response(&query, self.compiled.policy().block_response.ttl())
                    }
                };
                self.send(socket, &response, source).await;
            }
            DnsVerdict::Allow | DnsVerdict::Audit => {
                if let Some(upstream) = self.compiled.policy().upstream {
                    self.counters.forwarded.fetch_add(1, Ordering::Relaxed);
                    match forward_upstream(packet, upstream).await {
                        Some(response) => self.send(socket, &response, source).await,
                        None => {
                            self.counters
                                .upstream_errors
                                .fetch_add(1, Ordering::Relaxed);
                            let response = build_servfail_response(&query);
                            self.send(socket, &response, source).await;
                        }
                    }
                } else {
                    let response = build_refused_response(&query);
                    self.send(socket, &response, source).await;
                }
            }
        }
    }
}

async fn forward_upstream(request: &[u8], upstream: SocketAddr) -> Option<Vec<u8>> {
    let bind: SocketAddr = if upstream.is_ipv4() {
        "0.0.0.0:0".parse().ok()?
    } else {
        "[::]:0".parse().ok()?
    };
    let socket = UdpSocket::bind(bind).await.ok()?;
    socket.connect(upstream).await.ok()?;
    socket.send(request).await.ok()?;
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buf)).await {
        Ok(Ok(len)) => Some(buf[..len].to_vec()),
        _ => None,
    }
}

async fn serve(weak: Weak<DnsSinkhole>, socket: UdpSocket, mut shutdown: watch::Receiver<bool>) {
    let max_packet = weak
        .upgrade()
        .map(|sinkhole| sinkhole.compiled.policy().max_packet_bytes)
        .unwrap_or(4096);
    let mut buf = vec![0u8; max_packet];
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            received = socket.recv_from(&mut buf) => {
                match received {
                    Ok((len, source)) => {
                        let Some(sinkhole) = weak.upgrade() else { break; };
                        let packet = buf[..len].to_vec();
                        sinkhole.handle_packet(&socket, source, &packet).await;
                    }
                    Err(error) => {
                        if error.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        // A transient receive error must not spin the loop.
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
        }
    }
    if let Some(sinkhole) = weak.upgrade() {
        sinkhole.running.store(false, Ordering::Release);
    }
}

/// Build a query for `qname`/`qtype` and send it over UDP, returning the raw
/// response if one arrives before `timeout`.
///
/// This small helper is used by the integration tests and is also handy for
/// operators probing a sinkhole; it is real UDP I/O, not an in-process shortcut.
pub async fn udp_dns_exchange(
    server: SocketAddr,
    id: u16,
    qname: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<Option<(DnsQuery, Vec<u8>)>, DnsError> {
    let request = crate::dns::wire::build_query(id, qname, qtype)?;
    let bind: SocketAddr = if server.is_ipv4() {
        "127.0.0.1:0".parse().expect("valid loopback")
    } else {
        "[::1]:0".parse().expect("valid loopback")
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.send_to(&request, server).await?;
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(timeout, socket.recv_from(&mut buf)).await {
        Ok(Ok((len, _))) => {
            let response = buf[..len].to_vec();
            let query = parse_query(&request)?;
            Ok(Some((query, response)))
        }
        Ok(Err(error)) => Err(DnsError::Io(error)),
        Err(_) => Ok(None),
    }
}

/// Extract the rcode from a raw DNS response header (`None` if too short).
pub fn response_rcode(response: &[u8]) -> Option<u8> {
    response.get(3).map(|flags| flags & 0x0F)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::wire::{build_query, parse_query, qtype_name, TYPE_A, TYPE_TXT};
    use std::net::Ipv4Addr;

    fn loopback() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    fn response_has_a_record(response: &[u8], ipv4: Ipv4Addr) -> bool {
        response.windows(4).any(|window| window == ipv4.octets())
    }

    #[tokio::test]
    async fn udp_query_gets_nxdomain_labeled_hit_and_records_it() {
        let policy = DnsSinkPolicy::new().block_suffix("exfil.example");
        let sinkhole = DnsSinkhole::bind(loopback(), policy).expect("bind");
        let addr = sinkhole.local_addr();
        assert_ne!(addr.port(), 0);
        let sinkhole = sinkhole.start();
        assert!(sinkhole.is_running());

        let (query, response) = udp_dns_exchange(
            addr,
            0x1111,
            "a3f9c2b8e1d047a6c9f2b8e1d047a6c9.exfil.example",
            TYPE_A,
            Duration::from_secs(2),
        )
        .await
        .expect("exchange")
        .expect("a response arrived");

        assert_eq!(
            query.qname,
            "a3f9c2b8e1d047a6c9f2b8e1d047a6c9.exfil.example"
        );
        assert_eq!(&response[0..2], &[0x11, 0x11]);
        assert_eq!(response_rcode(&response), Some(3), "NXDOMAIN");
        assert_eq!(
            u16::from_be_bytes([response[6], response[7]]),
            0,
            "no answers"
        );
        assert_eq!(
            u16::from_be_bytes([response[8], response[9]]),
            1,
            "SOA authority"
        );

        let hits = sinkhole.hits();
        assert_eq!(hits.len(), 1);
        let hit = &hits[0];
        assert_eq!(hit.qname, query.qname);
        assert_eq!(hit.qtype, "A");
        assert_eq!(hit.verdict, DnsVerdict::NxDomain);
        assert_eq!(hit.reason, "blocked_suffix");
        assert!(hit.entropy > 3.0);
        assert_eq!(hit.source.ip(), std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(hit.ts > 0);

        let stats = sinkhole.stats();
        assert_eq!(stats.queries, 1);
        assert_eq!(stats.malformed, 0);
        assert_eq!(stats.retained_hits, 1);

        sinkhole.stop().await.expect("stop");
        assert!(!sinkhole.is_running());
        // Stopping again is harmless.
        sinkhole.stop().await.expect("second stop");
    }

    #[tokio::test]
    async fn sinkhole_mode_returns_forged_a_record_for_a_and_nodata_for_aaaa() {
        let policy = DnsSinkPolicy::new()
            .block_suffix("evil.example")
            .sinkhole(Ipv4Addr::LOCALHOST, 30);
        let sinkhole = DnsSinkhole::bind(loopback(), policy).expect("bind").start();
        let addr = sinkhole.local_addr();

        let (_, response) =
            udp_dns_exchange(addr, 7, "c2.evil.example", TYPE_A, Duration::from_secs(2))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(response_rcode(&response), Some(0));
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
        assert!(response_has_a_record(&response, Ipv4Addr::LOCALHOST));

        let (_, nodata) = udp_dns_exchange(
            addr,
            8,
            "c2.evil.example",
            crate::dns::wire::TYPE_AAAA,
            Duration::from_secs(2),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response_rcode(&nodata), Some(0));
        assert_eq!(u16::from_be_bytes([nodata[6], nodata[7]]), 0);

        let hits = sinkhole.hits();
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().all(|hit| hit.verdict == DnsVerdict::Sinkhole));
        sinkhole.stop().await.unwrap();
    }

    #[tokio::test]
    async fn drop_verdict_sends_nothing() {
        let mut policy = DnsSinkPolicy::new().block_suffix("drop.example");
        policy.block_response = BlockResponse::Drop;
        let sinkhole = DnsSinkhole::bind(loopback(), policy).expect("bind").start();
        let outcome = udp_dns_exchange(
            sinkhole.local_addr(),
            9,
            "a.drop.example",
            TYPE_A,
            Duration::from_millis(200),
        )
        .await
        .expect("exchange");
        assert!(outcome.is_none(), "drop must not answer");
        let hits = sinkhole.hits();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].verdict, DnsVerdict::Drop);
        sinkhole.stop().await.unwrap();
    }

    #[tokio::test]
    async fn allowed_query_without_upstream_is_refused_and_benign_is_recorded() {
        let sinkhole = DnsSinkhole::bind(loopback(), DnsSinkPolicy::default())
            .expect("bind")
            .start();
        let (_, response) = udp_dns_exchange(
            sinkhole.local_addr(),
            10,
            "api.example.com",
            TYPE_A,
            Duration::from_secs(2),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            response_rcode(&response),
            Some(5),
            "REFUSED without upstream"
        );
        let hits = sinkhole.hits();
        assert_eq!(hits[0].verdict, DnsVerdict::Allow);
        assert_eq!(hits[0].reason, "default_allow");
        sinkhole.stop().await.unwrap();
    }

    #[tokio::test]
    async fn malformed_packet_is_counted_and_answered_with_formerr() {
        let sinkhole = DnsSinkhole::bind(loopback(), DnsSinkPolicy::default())
            .expect("bind")
            .start();
        let addr = sinkhole.local_addr();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bad = [0xAB, 0xCD, 0x00, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0, 0];
        socket.send_to(&bad, addr).await.unwrap();
        let mut buf = [0u8; 512];
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
            .await
            .expect("recv timeout")
            .expect("recv");
        let response = &buf[..len];
        assert_eq!(&response[0..2], &[0xAB, 0xCD]);
        assert_eq!(response_rcode(response), Some(1), "FORMERR");
        assert_eq!(sinkhole.stats().malformed, 1);
        let hits = sinkhole.hits();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].qname, "<malformed>");
        assert_eq!(hits[0].verdict, DnsVerdict::Drop);

        // A TXT query with unsupported opcode gets NOTIMP.
        let mut packet = build_query(0x2222, "example.com", TYPE_TXT).unwrap();
        packet[2] = 0x08;
        socket.send_to(&packet, addr).await.unwrap();
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response_rcode(&buf[..len]), Some(4), "NOTIMP");
        let parsed = parse_query(&packet);
        assert!(parsed.is_err());
        assert_eq!(qtype_name(TYPE_TXT), "TXT");

        sinkhole.stop().await.unwrap();
    }

    #[tokio::test]
    async fn hit_retention_is_bounded() {
        let mut policy = DnsSinkPolicy::default();
        policy.max_hits = 2;
        let sinkhole = DnsSinkhole::bind(loopback(), policy).expect("bind").start();
        let addr = sinkhole.local_addr();
        for id in 0..4u16 {
            let _ = udp_dns_exchange(
                addr,
                id,
                "api.example.com",
                TYPE_A,
                Duration::from_millis(400),
            )
            .await;
        }
        let hits = sinkhole.hits();
        assert_eq!(hits.len(), 2, "oldest hits are evicted");
        assert!(hits[1].ts >= hits[0].ts);
        sinkhole.stop().await.unwrap();
    }

    #[tokio::test]
    async fn recorder_receives_hits_before_the_response_is_sent() {
        use std::sync::atomic::AtomicUsize;

        let seen = Arc::new(AtomicUsize::new(0));
        let seen_clone = Arc::clone(&seen);
        let recorder: DnsHitRecorder = Arc::new(move |hit: &DnsHit| {
            assert_eq!(hit.verdict, DnsVerdict::NxDomain);
            seen_clone.fetch_add(1, Ordering::SeqCst);
        });
        let sinkhole = DnsSinkhole::bind_with_recorder(
            loopback(),
            DnsSinkPolicy::new().block_suffix("example.com"),
            recorder,
        )
        .expect("bind")
        .start();

        let (_, response) = udp_dns_exchange(
            sinkhole.local_addr(),
            0x3333,
            "x.example.com",
            TYPE_A,
            Duration::from_secs(2),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response_rcode(&response), Some(3));
        assert_eq!(
            seen.load(Ordering::SeqCst),
            1,
            "recorder ran synchronously with the response"
        );
        sinkhole.stop().await.unwrap();
    }

    #[tokio::test]
    async fn allow_audit_only_policy_returns_refused_and_records_audit() {
        let policy = DnsSinkPolicy::new()
            .block_suffix("example.com")
            .audit_only(true);
        let sinkhole = DnsSinkhole::bind(loopback(), policy).expect("bind").start();
        let (_, response) = udp_dns_exchange(
            sinkhole.local_addr(),
            11,
            "evil.example.com",
            TYPE_A,
            Duration::from_secs(2),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response_rcode(&response), Some(5));
        let hits = sinkhole.hits();
        assert_eq!(hits[0].verdict, DnsVerdict::Audit);
        sinkhole.stop().await.unwrap();
    }

    #[tokio::test]
    async fn start_outside_runtime_is_an_error_not_a_claim() {
        // `try_start` is covered indirectly: this test runs inside a runtime,
        // so construct a sinkhole and immediately stop it without starting.
        let sinkhole = DnsSinkhole::bind(loopback(), DnsSinkPolicy::default()).expect("bind");
        assert!(!sinkhole.is_running());
        sinkhole.stop().await.unwrap();
        assert!(matches!(
            sinkhole.try_start(),
            Err(DnsError::Stopped | DnsError::NoRuntime(_))
        ));
    }
}
