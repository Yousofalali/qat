//! [`Ring0Engine`] — the ledger/bus integration surface for PROJECT QAT's
//! kernel-enforcement and active-deception layer.
//!
//! The engine holds the shared [`QatRuntime`] (ledger, local bus, router,
//! scope) and exposes:
//!
//! * [`generate_policy_for_crash`](Ring0Engine::generate_policy_for_crash) —
//!   build a deterministic, content-addressed BPF-LSM containment policy for
//!   a crashed/untrusted binary and bind it to a validity window;
//! * [`emit_policy`](Ring0Engine::emit_policy) — append an **Inferred**
//!   `SyscallEvent` ledger node (advisory: `enforced` is true only on a host
//!   that can actually enforce BPF-LSM — never on Windows) and publish a
//!   [`PolicyAnnouncement`] on `qat.ring0.policy`;
//! * [`record_dns_hit`](Ring0Engine::record_dns_hit) /
//!   [`record_trap_hit`](Ring0Engine::record_trap_hit) — append an
//!   **Observed** `DecoyNode` ledger node and publish a [`TrapAnnouncement`]
//!   on `qat.ring0.trap` (plus `qat.ring0.trap.dns` / `qat.ring0.trap.http`);
//! * [`start_dns_sinkhole`](Ring0Engine::start_dns_sinkhole) /
//!   [`start_decoy_mesh`](Ring0Engine::start_decoy_mesh) — bind and start the
//!   real user-space servers with a synchronous recorder so every hit is in
//!   the ledger and on the bus before the client receives its response.
//!
//! Evidence discipline: policy proposals are [`EvidenceClass::Inferred`];
//! observed DNS/HTTP hits are [`EvidenceClass::Observed`]. Trap hits are
//! parented to the most recently emitted policy node when one exists.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use qat_core_lib::ledger::{EvidenceClass, LedgerNode, NodeDraft, NodeKind};
use qat_core_lib::QatRuntime;
use qat_ring0_ebpf::{
    probe_report, render_ebpf_source, sha256_hex, BpfLsmPolicy, CapabilityReport,
    EnforcementCapability, PolicyDecision, PolicyError, PolicyEvaluator, PolicyRequest,
};
use serde::{Deserialize, Serialize};

use crate::decoy::{
    redact_credential_headers, redact_credential_query, DecoyMesh, DecoyPolicy, TrapHit,
    TrapHitRecorder,
};
use crate::dns::{DnsHit, DnsHitRecorder, DnsSinkPolicy, DnsSinkhole};
use crate::error::Ring0Error;

/// Bus topic for emitted BPF-LSM policies.
pub const TOPIC_POLICY: &str = "qat.ring0.policy";
/// Bus topic for every trap hit (DNS and HTTP).
pub const TOPIC_TRAP: &str = "qat.ring0.trap";
/// Bus topic for DNS sinkhole hits.
pub const TOPIC_TRAP_DNS: &str = "qat.ring0.trap.dns";
/// Bus topic for HTTP decoy hits.
pub const TOPIC_TRAP_HTTP: &str = "qat.ring0.trap.http";
/// Schema version stamped into ledger attributes and bus payloads.
pub const RING0_SCHEMA_VERSION: &str = "qat.ring0.event/1";
/// Default containment policy lifetime: 24 hours in microseconds.
pub const DEFAULT_POLICY_TTL_US: i64 = 24 * 60 * 60 * 1_000_000;

/// Bus payload published on [`TOPIC_POLICY`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyAnnouncement {
    /// Schema identifier ([`RING0_SCHEMA_VERSION`]).
    pub schema_version: String,
    /// Ledger node id of the emitted policy event.
    pub node_id: String,
    /// Policy SHA-256 content id.
    pub policy_id: String,
    /// Policy revision.
    pub revision: u64,
    /// Policy schema version.
    pub version: u32,
    /// Number of rules.
    pub rules: usize,
    /// SHA-256 of the rendered eBPF C source for this policy.
    pub ebpf_source_sha256: String,
    /// SHA-256 recorded on the ledger node.
    pub ledger_sha256: String,
    /// Host enforcement capability at emission time.
    pub capability: String,
    /// True only when the host can enforce BPF-LSM (never Windows).
    pub enforced: bool,
    /// Ledger timestamp of the emitted node (Unix microseconds).
    pub emitted_at_us: i64,
}

/// Bus payload published on [`TOPIC_TRAP`] (and the per-kind topics).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrapAnnouncement {
    /// Schema identifier ([`RING0_SCHEMA_VERSION`]).
    pub schema_version: String,
    /// Ledger node id of the observed hit.
    pub node_id: String,
    /// SHA-256 recorded on the ledger node.
    pub ledger_sha256: String,
    /// `"dns"` or `"http"`.
    pub kind: String,
    /// Serialized [`DnsHit`] or [`TrapHit`].
    pub hit: serde_json::Value,
    /// Host enforcement capability at emission time.
    pub capability: String,
    /// Always false on non-Linux hosts; user-space sensors do not enforce.
    pub enforced: bool,
    /// Event timestamp in Unix microseconds.
    pub ts_us: i64,
}

/// Kernel-enforcement and active-deception engine.
///
/// Cloning is cheap and shares the runtime, the last-policy-node pointer and
/// the last-recorder-error slot; clones are used inside the hit recorder
/// closures so observations are recorded synchronously.
#[derive(Clone)]
pub struct Ring0Engine {
    runtime: Arc<QatRuntime>,
    capability: EnforcementCapability,
    capability_report: CapabilityReport,
    last_policy_node: Arc<Mutex<Option<String>>>,
    last_record_error: Arc<Mutex<Option<String>>>,
}

impl std::fmt::Debug for Ring0Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ring0Engine")
            .field("capability", &self.capability)
            .field("enforced", &self.capability.enforced())
            .field("last_policy_node", &self.last_policy_node_id())
            .finish_non_exhaustive()
    }
}

impl Ring0Engine {
    /// Create the engine over the shared runtime and probe the host capability.
    ///
    /// On Windows the probe is [`EnforcementCapability::Unsupported`]; every
    /// decision and emitted policy reports `enforced = false`.
    pub fn new(runtime: Arc<QatRuntime>) -> Self {
        let capability_report = probe_report();
        Self {
            runtime,
            capability: capability_report.capability,
            capability_report,
            last_policy_node: Arc::new(Mutex::new(None)),
            last_record_error: Arc::new(Mutex::new(None)),
        }
    }

    /// The shared runtime.
    pub fn runtime(&self) -> &Arc<QatRuntime> {
        &self.runtime
    }

    /// Host BPF-LSM capability.
    pub fn capability(&self) -> EnforcementCapability {
        self.capability
    }

    /// Full probe report (kernel features, privilege, clang availability).
    pub fn capability_report(&self) -> &CapabilityReport {
        &self.capability_report
    }

    /// True only when the host can actually enforce BPF-LSM. Never true on
    /// Windows.
    pub fn enforced(&self) -> bool {
        self.capability.enforced()
    }

    /// Ledger node id of the most recently emitted policy.
    pub fn last_policy_node_id(&self) -> Option<String> {
        self.last_policy_node
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// The last error encountered by an automatic hit recorder, if any.
    ///
    /// Recorder callbacks cannot return errors into the server loop, so the
    /// engine stores the most recent failure here for operators/tests.
    pub fn last_record_error(&self) -> Option<String> {
        self.last_record_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn record_error(&self, error: impl std::fmt::Display) {
        let mut slot = self
            .last_record_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *slot = Some(error.to_string());
    }

    fn backend(&self) -> &'static str {
        match self.capability {
            EnforcementCapability::Full => "bpf-lsm",
            EnforcementCapability::AuditOnly => "bpf-lsm-audit",
            EnforcementCapability::Disabled | EnforcementCapability::Unsupported => "advisory",
        }
    }

    /// Generate a BPF-LSM containment policy for a crashed/untrusted binary.
    ///
    /// The policy denies file open, binary execution, socket connect and signal
    /// delivery for the binary's process identity (see
    /// [`BpfLsmPolicy::for_binary`]) and is stamped with a 24-hour validity
    /// window starting now, then compiled to its content-addressed
    /// `policy_id`.
    ///
    /// An empty `process` or `path_prefix` omits that selector; `binary_sha256`
    /// must be a 64-character hex digest.
    pub fn generate_policy_for_crash(
        &self,
        binary_sha256: &str,
        process: &str,
        path_prefix: &str,
    ) -> Result<BpfLsmPolicy, Ring0Error> {
        let mut policy = BpfLsmPolicy::for_binary(binary_sha256, process, path_prefix)?;
        let now = qat_ring0_ebpf::evaluator::now_unix_us();
        policy.created_at_us = now;
        policy.expires_at_us = Some(now.saturating_add(DEFAULT_POLICY_TTL_US));
        policy.policy_id.clear();
        Ok(policy.compile()?)
    }

    /// Alias for [`generate_policy_for_crash`](Self::generate_policy_for_crash)
    /// matching the "policy for binary" wording of the interface contract.
    pub fn generate_policy_for_binary(
        &self,
        binary_sha256: &str,
        process: &str,
        path_prefix: &str,
    ) -> Result<BpfLsmPolicy, Ring0Error> {
        self.generate_policy_for_crash(binary_sha256, process, path_prefix)
    }

    /// Evaluate a policy request advisory-style with the host capability.
    ///
    /// Default-deny: unmatched or out-of-window requests are denied. On
    /// Windows the returned decision has `enforced = false` and
    /// `backend = "advisory"`.
    pub fn evaluate(
        &self,
        policy: &BpfLsmPolicy,
        request: &PolicyRequest,
    ) -> Result<PolicyDecision, Ring0Error> {
        let evaluator = PolicyEvaluator::with_capability(policy.clone(), self.capability)?;
        Ok(evaluator.evaluate(request))
    }

    /// Emit a compiled policy: validate/compile it, append an **Inferred**
    /// `SyscallEvent` ledger node carrying the policy, the rule set and the
    /// eBPF source digest, then publish [`PolicyAnnouncement`] on
    /// `qat.ring0.policy`.
    pub fn emit_policy(&self, policy: &BpfLsmPolicy) -> Result<LedgerNode, Ring0Error> {
        let compiled = policy.compile()?;
        let source = render_ebpf_source(&compiled);
        let source_sha256 = sha256_hex(source.as_bytes());

        let mut attributes: BTreeMap<String, serde_json::Value> = BTreeMap::new();
        attributes.insert(
            "schema_version".to_string(),
            serde_json::json!(RING0_SCHEMA_VERSION),
        );
        attributes.insert("kind".to_string(), serde_json::json!("bpf_lsm_policy"));
        attributes.insert(
            "policy_id".to_string(),
            serde_json::json!(compiled.policy_id),
        );
        attributes.insert("revision".to_string(), serde_json::json!(compiled.revision));
        attributes.insert("version".to_string(), serde_json::json!(compiled.version));
        attributes.insert(
            "rule_count".to_string(),
            serde_json::json!(compiled.rules.len()),
        );
        attributes.insert("rules".to_string(), serde_json::json!(compiled.rules));
        attributes.insert(
            "created_at_us".to_string(),
            serde_json::json!(compiled.created_at_us),
        );
        attributes.insert(
            "expires_at_us".to_string(),
            serde_json::json!(compiled.expires_at_us),
        );
        attributes.insert(
            "ebpf_source_sha256".to_string(),
            serde_json::json!(source_sha256),
        );
        attributes.insert(
            "capability".to_string(),
            serde_json::json!(self.capability.as_str()),
        );
        attributes.insert("enforced".to_string(), serde_json::json!(self.enforced()));
        attributes.insert("backend".to_string(), serde_json::json!(self.backend()));
        attributes.insert("advisory".to_string(), serde_json::json!(!self.enforced()));
        attributes.insert(
            "evidence_note".to_string(),
            serde_json::json!(
                "policy proposal (Inferred); kernel enforcement is only claimed on hosts whose capability is Full"
            ),
        );

        let draft = NodeDraft {
            kind: NodeKind::SyscallEvent,
            label: compiled.short_label(),
            attributes,
            evidence: EvidenceClass::Inferred,
            parents: Vec::new(),
            created_at_us: None,
        };
        let node = self.runtime.ledger.append_node(draft)?;
        *self
            .last_policy_node
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(node.id.clone());

        let announcement = PolicyAnnouncement {
            schema_version: RING0_SCHEMA_VERSION.to_string(),
            node_id: node.id.clone(),
            policy_id: compiled.policy_id.clone(),
            revision: compiled.revision,
            version: compiled.version,
            rules: compiled.rules.len(),
            ebpf_source_sha256: source_sha256,
            ledger_sha256: node.sha256.clone(),
            capability: self.capability.as_str().to_string(),
            enforced: self.enforced(),
            emitted_at_us: node.created_at_us,
        };
        self.runtime.record_event(TOPIC_POLICY, &announcement)?;
        Ok(node)
    }

    fn last_policy_parent(&self) -> Vec<String> {
        self.last_policy_node_id().into_iter().collect()
    }

    fn append_observed_node(
        &self,
        kind: NodeKind,
        label: String,
        mut attributes: BTreeMap<String, serde_json::Value>,
        parents: Vec<String>,
    ) -> Result<LedgerNode, Ring0Error> {
        attributes.insert(
            "schema_version".to_string(),
            serde_json::json!(RING0_SCHEMA_VERSION),
        );
        attributes.insert(
            "capability".to_string(),
            serde_json::json!(self.capability.as_str()),
        );
        attributes.insert("enforced".to_string(), serde_json::json!(self.enforced()));
        attributes.insert("advisory".to_string(), serde_json::json!(!self.enforced()));
        let draft = NodeDraft {
            kind,
            label,
            attributes,
            evidence: EvidenceClass::Observed,
            parents,
            created_at_us: None,
        };
        Ok(self.runtime.ledger.append_node(draft)?)
    }

    /// Append an **Observed** `DecoyNode` ledger node for a DNS sinkhole hit
    /// and publish a [`TrapAnnouncement`] on `qat.ring0.trap` and
    /// `qat.ring0.trap.dns`.
    pub fn record_dns_hit(&self, hit: &DnsHit) -> Result<LedgerNode, Ring0Error> {
        let hit_value = serde_json::to_value(hit)?;
        let mut attributes: BTreeMap<String, serde_json::Value> = match hit_value.clone() {
            serde_json::Value::Object(map) => map.into_iter().collect(),
            other => {
                return Err(Ring0Error::InvalidInput(format!(
                    "expected dns hit to serialize as an object, got {other}"
                )))
            }
        };
        attributes.insert("kind".to_string(), serde_json::json!("dns_sinkhole_hit"));
        // `qat-ledger` canonicalises attribute numbers with `Number::to_string`,
        // which can disagree with serde_json's ryu formatting for some f64
        // values and makes the stored attribute JSON fail the ledger's
        // canonical-form check on replay. Keep the entropy as a fixed-decimal
        // string plus an integer milli-bits field so the attribute map is
        // canonical-stable for every value.
        attributes.insert(
            "entropy".to_string(),
            serde_json::json!(format!("{:.3}", hit.entropy)),
        );
        attributes.insert(
            "entropy_millibits".to_string(),
            serde_json::json!((f64::from(hit.entropy) * 1000.0).round() as i64),
        );
        let label = format!(
            "dns-sinkhole-hit {} {}",
            hit.verdict,
            truncate_label(&hit.qname, 80)
        );
        let node = self.append_observed_node(
            NodeKind::DecoyNode,
            label,
            attributes,
            self.last_policy_parent(),
        )?;

        let announcement = TrapAnnouncement {
            schema_version: RING0_SCHEMA_VERSION.to_string(),
            node_id: node.id.clone(),
            ledger_sha256: node.sha256.clone(),
            kind: "dns".to_string(),
            hit: hit_value,
            capability: self.capability.as_str().to_string(),
            enforced: self.enforced(),
            ts_us: hit.ts,
        };
        self.runtime.record_event(TOPIC_TRAP, &announcement)?;
        self.runtime.record_event(TOPIC_TRAP_DNS, &announcement)?;
        Ok(node)
    }

    /// Append an **Observed** `DecoyNode` ledger node for an HTTP decoy hit
    /// and publish a [`TrapAnnouncement`] on `qat.ring0.trap` and
    /// `qat.ring0.trap.http`.
    pub fn record_trap_hit(&self, hit: &TrapHit) -> Result<LedgerNode, Ring0Error> {
        // Redact at the recording boundary so a caller-supplied TrapHit cannot
        // persist Authorization, Cookie or other credential header values, or
        // credential values carried in the query string.
        let mut stored = hit.clone();
        stored.headers = redact_credential_headers(&stored.headers);
        stored.query = stored.query.as_deref().map(redact_credential_query);
        let hit_value = serde_json::to_value(&stored)?;
        let mut attributes: BTreeMap<String, serde_json::Value> = match hit_value.clone() {
            serde_json::Value::Object(map) => map.into_iter().collect(),
            other => {
                return Err(Ring0Error::InvalidInput(format!(
                    "expected trap hit to serialize as an object, got {other}"
                )))
            }
        };
        attributes.insert("kind".to_string(), serde_json::json!("http_decoy_hit"));
        let label = format!(
            "decoy-hit {} {}",
            truncate_label(&stored.method, 16),
            truncate_label(&stored.path, 100)
        );
        let node = self.append_observed_node(
            NodeKind::DecoyNode,
            label,
            attributes,
            self.last_policy_parent(),
        )?;

        let announcement = TrapAnnouncement {
            schema_version: RING0_SCHEMA_VERSION.to_string(),
            node_id: node.id.clone(),
            ledger_sha256: node.sha256.clone(),
            kind: "http".to_string(),
            hit: hit_value,
            capability: self.capability.as_str().to_string(),
            enforced: self.enforced(),
            ts_us: stored.ts,
        };
        self.runtime.record_event(TOPIC_TRAP, &announcement)?;
        self.runtime.record_event(TOPIC_TRAP_HTTP, &announcement)?;
        Ok(node)
    }

    /// Record a batch of DNS hits in order.
    pub fn record_dns_hits(&self, hits: &[DnsHit]) -> Result<Vec<LedgerNode>, Ring0Error> {
        hits.iter().map(|hit| self.record_dns_hit(hit)).collect()
    }

    /// Record a batch of HTTP trap hits in order.
    pub fn record_trap_hits(&self, hits: &[TrapHit]) -> Result<Vec<LedgerNode>, Ring0Error> {
        hits.iter().map(|hit| self.record_trap_hit(hit)).collect()
    }

    /// Bind and start a UDP DNS sinkhole with the default policy, auto-recording
    /// every hit through [`record_dns_hit`](Self::record_dns_hit).
    ///
    /// Requires a Tokio runtime (the server task is spawned on it).
    pub fn start_dns_sinkhole(&self, addr: SocketAddr) -> Result<Arc<DnsSinkhole>, Ring0Error> {
        self.start_dns_sinkhole_with(addr, DnsSinkPolicy::default())
    }

    /// Bind and start a UDP DNS sinkhole with an explicit policy.
    pub fn start_dns_sinkhole_with(
        &self,
        addr: SocketAddr,
        policy: DnsSinkPolicy,
    ) -> Result<Arc<DnsSinkhole>, Ring0Error> {
        let engine = self.clone();
        let recorder: DnsHitRecorder = Arc::new(move |hit: &DnsHit| {
            if let Err(error) = engine.record_dns_hit(hit) {
                engine.record_error(format!("dns hit recorder: {error}"));
            }
        });
        let sinkhole = DnsSinkhole::bind_with_recorder(addr, policy, recorder)?;
        sinkhole.try_start()?;
        Ok(sinkhole)
    }

    /// Bind and start an HTTP decoy mesh with the default lure policy,
    /// auto-recording every hit through [`record_trap_hit`](Self::record_trap_hit).
    ///
    /// Requires a Tokio runtime (the server task is spawned on it).
    pub fn start_decoy_mesh(&self, addr: SocketAddr) -> Result<Arc<DecoyMesh>, Ring0Error> {
        self.start_decoy_mesh_with(addr, DecoyPolicy::default())
    }

    /// Bind and start an HTTP decoy mesh with an explicit policy.
    pub fn start_decoy_mesh_with(
        &self,
        addr: SocketAddr,
        policy: DecoyPolicy,
    ) -> Result<Arc<DecoyMesh>, Ring0Error> {
        let engine = self.clone();
        let recorder: TrapHitRecorder = Arc::new(move |hit: &TrapHit| {
            if let Err(error) = engine.record_trap_hit(hit) {
                engine.record_error(format!("trap hit recorder: {error}"));
            }
        });
        let mesh = DecoyMesh::bind_with_policy_and_recorder(
            addr,
            Arc::clone(&self.runtime),
            policy,
            recorder,
        )?;
        mesh.try_start()?;
        Ok(mesh)
    }

    /// Validate a policy against the engine's host capability without emitting
    /// it (helper for callers that only need the report).
    pub fn validate_policy(&self, policy: &BpfLsmPolicy) -> Result<BpfLsmPolicy, PolicyError> {
        policy.compile()
    }
}

fn truncate_label(input: &str, max_chars: usize) -> String {
    let mut chars = input.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_is_utf8_safe() {
        assert_eq!(truncate_label("short", 10), "short");
        assert_eq!(truncate_label("abcdefghij", 4), "abcd...");
        assert_eq!(truncate_label("قطقطقط", 2), "قط...");
        assert_eq!(truncate_label("قطقطقط", 4), "قطقط...");
    }

    #[test]
    fn topic_and_schema_constants_are_stable() {
        assert_eq!(TOPIC_POLICY, "qat.ring0.policy");
        assert_eq!(TOPIC_TRAP, "qat.ring0.trap");
        assert_eq!(TOPIC_TRAP_DNS, "qat.ring0.trap.dns");
        assert_eq!(TOPIC_TRAP_HTTP, "qat.ring0.trap.http");
        assert_eq!(RING0_SCHEMA_VERSION, "qat.ring0.event/1");
        assert_eq!(DEFAULT_POLICY_TTL_US, 86_400_000_000);
    }
}
