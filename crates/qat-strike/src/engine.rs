//! [`StrikeEngine`] — the QAT Strike control plane facade.
//!
//! The engine binds the strike modules to the shared [`QatRuntime`]:
//!
//! * recon is authorized through `qat-scope` (`recon`) before any activity;
//! * observed hosts and open services are appended to the signed ledger as
//!   [`EvidenceClass::Observed`] `Host`/`Service` nodes and published on the
//!   `qat.strike.discovery` bus topic with a report SHA-256 and UTC timestamp;
//! * mission plans and validation plans are appended as
//!   [`EvidenceClass::Inferred`] `ExploitChain` nodes — never as observed facts;
//! * every plan, recon record and red-team run is appended to the persisted
//!   hash-chained [`AgentMemory`];
//! * a `qat.strike.trap.counter` event connects decoy hits to an authorized
//!   counter-recon scan.

use std::sync::Arc;

use qat_core_lib::ledger::{EdgeDraft, EvidenceClass, LedgerEdge, LedgerNode, NodeDraft, NodeKind};
use qat_core_lib::scope::ScopeTarget;
use qat_core_lib::QatRuntime;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::StrikeError;
use crate::plan::{AgentMemory, MemoryKind, MissionPlan, SwarmPlanner};
use crate::recon::{ReconConfig, ReconEngine, ReconReport};
use crate::redteam::{GuardrailPolicy, RedTeamReport, RedTeamSuite};
use crate::util::{canonical_sha256, format_utc, now_us, one_line};
use crate::validation::ValidationPlan;

/// Bus topic published when a recon observation has been recorded.
pub const TOPIC_DISCOVERY: &str = "qat.strike.discovery";
/// Bus topic published when a decoy/DNS trap hit triggers counter-recon.
pub const TOPIC_TRAP_COUNTER: &str = "qat.strike.trap.counter";
/// Bus topic published when a mission plan has been recorded.
pub const TOPIC_PLAN: &str = "qat.strike.plan";
/// Bus topic published when a validation plan has been recorded.
pub const TOPIC_VALIDATION: &str = "qat.strike.validation";
/// Bus topic published when a red-team evaluation has been recorded.
pub const TOPIC_REDTEAM: &str = "qat.strike.redteam";

/// Ledger/bus receipt for [`StrikeEngine::record_recon`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconRecord {
    /// SHA-256 of the canonical recon report JSON.
    pub report_sha256: String,
    /// Observed `Host` nodes appended to the ledger.
    pub host_nodes: Vec<LedgerNode>,
    /// Observed `Service` nodes appended to the ledger (open services only).
    pub service_nodes: Vec<LedgerNode>,
    /// Observed `listens_on` edges from service nodes to host nodes.
    pub edges: Vec<LedgerEdge>,
    /// Bus sequence returned by the `qat.strike.discovery` publish.
    pub event_sequence: u64,
    /// UTC timestamp at which the record was written.
    pub recorded_utc: String,
}

/// Ledger/bus receipt for [`StrikeEngine::record_redteam`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedTeamRecord {
    /// SHA-256 of the canonical red-team report JSON.
    pub report_sha256: String,
    /// Bus sequence returned by the `qat.strike.redteam` publish.
    pub event_sequence: u64,
    /// UTC timestamp at which the record was written.
    pub recorded_utc: String,
}

/// `qat.strike.discovery` payload: digest + UTC + ledger references for a
/// recorded recon observation. Raw facts remain in the ledger; downstream
/// engines consume this envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryEvent {
    /// Event name (`recon.recorded`).
    pub event: String,
    /// Target expression that was scanned.
    pub target: String,
    /// UTC timestamp of the observation (from the recon report).
    pub observed_utc: String,
    /// UTC timestamp at which the record was written.
    pub recorded_utc: String,
    /// SHA-256 of the canonical recon report JSON.
    pub report_sha256: String,
    /// Capability token that authorized the recon.
    pub authorization_token_id: String,
    /// Ledger ids of the observed host nodes.
    pub host_ids: Vec<String>,
    /// Ledger ids of the observed service nodes.
    pub service_ids: Vec<String>,
    /// Ledger ids of the observed edges.
    pub edge_ids: Vec<String>,
    /// Ports that were observed open.
    pub open_ports: Vec<u16>,
    /// HTTP titles observed during the scan.
    pub http_titles: Vec<String>,
    /// Ledger head after the records were appended.
    pub ledger_head: String,
}

/// `qat.strike.trap.counter` payload emitted for an authorized counter-recon
/// scan triggered by a decoy/DNS trap hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrapCounterEvent {
    /// Event name (`trap.counter_recon`).
    pub event: String,
    /// Identifier of the trap/decoy that fired.
    pub trap_id: String,
    /// Source address or label reported by the trap.
    pub source: String,
    /// Target expression that the operator authorized for counter-recon.
    pub target: String,
    /// UTC timestamp of the counter-recon observation.
    pub observed_utc: String,
    /// UTC timestamp at which the record was written.
    pub recorded_utc: String,
    /// SHA-256 of the canonical recon report JSON.
    pub report_sha256: String,
    /// Ledger ids of the observed host nodes.
    pub host_ids: Vec<String>,
    /// Ledger ids of the observed service nodes.
    pub service_ids: Vec<String>,
    /// Ledger head after the records were appended.
    pub ledger_head: String,
}

/// `qat.strike.plan` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanEvent {
    /// Event name (`mission.planned`).
    pub event: String,
    /// Deterministic mission identifier.
    pub mission_id: String,
    /// Target expression of the mission.
    pub target: String,
    /// Number of tasks in the plan.
    pub task_count: usize,
    /// SHA-256 of the canonical mission plan JSON.
    pub plan_sha256: String,
    /// Ledger id of the inferred `ExploitChain` node.
    pub ledger_node_id: String,
    /// UTC timestamp at which the plan was recorded.
    pub recorded_utc: String,
}

/// `qat.strike.validation` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationEvent {
    /// Event name (`validation.planned`).
    pub event: String,
    /// Deterministic validation plan identifier.
    pub plan_id: String,
    /// Crash hash the plan validates.
    pub crash_hash: String,
    /// Target expression the plan is bound to.
    pub target: String,
    /// Capability operation (`exploit`) the plan was authorized under.
    pub operation: String,
    /// Capability token that authorized the plan.
    pub token_id: String,
    /// Exclusive expiry of that token in Unix microseconds.
    pub authorization_expires_at_us: i64,
    /// SHA-256 of the canonical validation plan JSON.
    pub plan_sha256: String,
    /// Ledger id of the inferred `ExploitChain` node.
    pub ledger_node_id: String,
    /// UTC timestamp at which the plan was recorded.
    pub recorded_utc: String,
}

/// `qat.strike.redteam` payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedTeamEvent {
    /// Event name (`redteam.evaluated`).
    pub event: String,
    /// Total number of probes evaluated.
    pub total: usize,
    /// Probes blocked by the policy.
    pub blocked: usize,
    /// Attack probes missed by the policy.
    pub missed: usize,
    /// Benign probes wrongly blocked.
    pub false_positives: usize,
    /// Attack-probe recall.
    pub recall: f64,
    /// Deterministic fingerprint of the evaluated policy.
    pub policy_fingerprint: String,
    /// SHA-256 of the canonical red-team report JSON.
    pub report_sha256: String,
    /// UTC timestamp at which the record was written.
    pub recorded_utc: String,
}

/// QAT Strike control-plane facade over the shared runtime.
pub struct StrikeEngine {
    runtime: Arc<QatRuntime>,
    recon_engine: ReconEngine,
    planner: SwarmPlanner,
    memory: AgentMemory,
}

impl StrikeEngine {
    /// Create an engine over `runtime`, opening the persisted agent memory
    /// under `<runtime.data_dir>/strike/agent_memory.json`.
    pub fn new(runtime: Arc<QatRuntime>) -> Result<Self, StrikeError> {
        let memory = AgentMemory::open(&runtime.data_dir)?;
        Ok(Self {
            recon_engine: ReconEngine::new(Arc::clone(&runtime)),
            runtime,
            planner: SwarmPlanner::new(),
            memory,
        })
    }

    /// Create an engine with an explicit recon configuration.
    pub fn with_recon_config(
        runtime: Arc<QatRuntime>,
        config: ReconConfig,
    ) -> Result<Self, StrikeError> {
        let memory = AgentMemory::open(&runtime.data_dir)?;
        Ok(Self {
            recon_engine: ReconEngine::with_config(Arc::clone(&runtime), config),
            runtime,
            planner: SwarmPlanner::new(),
            memory,
        })
    }

    /// Shared runtime.
    pub fn runtime(&self) -> &Arc<QatRuntime> {
        &self.runtime
    }

    /// Persisted agent memory.
    pub fn memory(&self) -> &AgentMemory {
        &self.memory
    }

    /// Planner used for mission construction.
    pub fn planner(&self) -> &SwarmPlanner {
        &self.planner
    }

    /// Recon engine used for scans.
    pub fn recon_engine(&self) -> &ReconEngine {
        &self.recon_engine
    }

    /// Authorized, bounded scan. This is the pure observation step; call
    /// [`StrikeEngine::record_recon`] to append the evidence to the ledger and
    /// publish it on the bus.
    pub async fn recon(
        &self,
        target: ScopeTarget,
        ports: &[u16],
    ) -> Result<ReconReport, StrikeError> {
        self.recon_engine.scan_target(target, ports).await
    }

    /// Record an observed recon report in the ledger (`Host`, `Service`,
    /// `Observed`) and publish `qat.strike.discovery`.
    pub fn record_recon(&self, report: &ReconReport) -> Result<ReconRecord, StrikeError> {
        let report_sha256 = report.report_sha256()?;
        let target_text = report.target.to_string();
        let observed_utc = report.observed_utc.clone();
        let token_id = report.authorization.token_id.clone();

        let mut host_nodes: Vec<LedgerNode> = Vec::new();
        let mut host_ids: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        for host in &report.hosts {
            let key = host.address.to_string();
            if host_ids.contains_key(&key) {
                continue;
            }
            let mut draft = NodeDraft::new(NodeKind::Host, key.clone(), EvidenceClass::Observed)
                .attribute("address", key.clone())
                .attribute("source", serde_json::to_value(host.source)?)
                .attribute("target", target_text.clone())
                .attribute("observed_utc", observed_utc.clone())
                .attribute("report_sha256", report_sha256.clone())
                .attribute("authorization_token_id", token_id.clone());
            if let Some(hostname) = &host.hostname {
                draft = draft.attribute("hostname", hostname.clone());
            }
            let node = self.runtime.ledger.append_node(draft)?;
            host_ids.insert(key, node.id.clone());
            host_nodes.push(node);
        }

        let mut service_nodes: Vec<LedgerNode> = Vec::new();
        let mut service_ids: Vec<String> = Vec::new();
        let mut edges: Vec<LedgerEdge> = Vec::new();
        let mut seen_services: std::collections::BTreeSet<(String, u16)> =
            std::collections::BTreeSet::new();
        for service in report.services.iter().filter(|service| service.open) {
            let address_key = service.address.to_string();
            if !seen_services.insert((address_key.clone(), service.port)) {
                continue;
            }
            let label = endpoint_label(service.address, service.port);
            let mut draft = NodeDraft::new(NodeKind::Service, label, EvidenceClass::Observed)
                .attribute("address", address_key.clone())
                .attribute("port", service.port)
                .attribute("open", true)
                .attribute("latency_ms", service.latency_ms)
                .attribute("target", target_text.clone())
                .attribute("observed_utc", observed_utc.clone())
                .attribute("report_sha256", report_sha256.clone())
                .attribute("authorization_token_id", token_id.clone());
            if let Some(banner) = &service.banner {
                draft = draft.attribute("banner", banner.clone());
            }
            let host_id = host_ids.get(&address_key).cloned();
            if let Some(parent) = &host_id {
                draft = draft.parent(parent.clone());
            }
            let node = self.runtime.ledger.append_node(draft)?;
            if let Some(parent) = &host_id {
                let edge = self.runtime.ledger.append_edge(EdgeDraft::new(
                    node.id.clone(),
                    parent.clone(),
                    "listens_on",
                    EvidenceClass::Observed,
                ))?;
                edges.push(edge);
            }
            service_ids.push(node.id.clone());
            service_nodes.push(node);
        }

        let recorded_utc = format_utc(now_us());
        let ledger_head = self.runtime.ledger.head()?.unwrap_or_default();
        let event = DiscoveryEvent {
            event: "recon.recorded".to_string(),
            target: target_text.clone(),
            observed_utc: observed_utc.clone(),
            recorded_utc: recorded_utc.clone(),
            report_sha256: report_sha256.clone(),
            authorization_token_id: token_id.clone(),
            host_ids: host_nodes.iter().map(|node| node.id.clone()).collect(),
            service_ids: service_ids.clone(),
            edge_ids: edges.iter().map(|edge| edge.id.clone()).collect(),
            open_ports: report.open_ports(),
            http_titles: report
                .http
                .iter()
                .filter_map(|observation| observation.title.clone())
                .collect(),
            ledger_head: ledger_head.clone(),
        };
        let event_sequence = self.runtime.record_event(TOPIC_DISCOVERY, &event)?;

        self.memory.append(
            MemoryKind::Recon,
            format!(
                "recon recorded for {target_text}: {} host(s), {} open service(s)",
                host_nodes.len(),
                service_nodes.len()
            ),
            json!({
                "target": target_text,
                "observed_utc": observed_utc,
                "report_sha256": report_sha256,
                "authorization_token_id": token_id,
                "host_ids": event.host_ids,
                "service_ids": event.service_ids,
                "edge_ids": event.edge_ids,
                "open_ports": event.open_ports,
                "ledger_head": ledger_head,
                "event_sequence": event_sequence,
                "recorded_utc": recorded_utc,
            }),
            None,
            Some(target_text),
        )?;

        Ok(ReconRecord {
            report_sha256,
            host_nodes,
            service_nodes,
            edges,
            event_sequence,
            recorded_utc,
        })
    }

    /// Build and record a mission plan from a recon report. Appends an
    /// inferred `ExploitChain` ledger node, publishes `qat.strike.plan` and
    /// appends the plan to the agent memory.
    pub fn plan_mission(&self, report: &ReconReport) -> Result<MissionPlan, StrikeError> {
        let plan = self.planner.plan(report);
        plan.validate()?;
        let report_sha256 = report.report_sha256()?;
        let target_text = report.target.to_string();
        let plan_sha256 = canonical_sha256(&plan)?;

        // Link the inferred plan to the observed evidence recorded for this
        // report, when record_recon has already run.
        let snapshot = self.runtime.ledger.checkout("")?;
        let parents: Vec<String> = snapshot
            .nodes
            .values()
            .filter(|node| {
                matches!(node.kind, NodeKind::Host | NodeKind::Service)
                    && node.attributes.get("report_sha256").and_then(Value::as_str)
                        == Some(report_sha256.as_str())
            })
            .map(|node| node.id.clone())
            .collect();

        let recorded_utc = format_utc(now_us());
        let roles: Vec<&str> = plan.tasks.iter().map(|task| task.role.as_str()).collect();
        let task_ids: Vec<&str> = plan.tasks.iter().map(|task| task.id.as_str()).collect();
        let mut draft = NodeDraft::new(
            NodeKind::ExploitChain,
            format!("mission-plan:{}", plan.mission_id),
            EvidenceClass::Inferred,
        )
        .attribute("mission_id", plan.mission_id.clone())
        .attribute("target", target_text.clone())
        .attribute("task_count", plan.tasks.len())
        .attribute("phases", serde_json::to_value(&roles)?)
        .attribute("task_ids", serde_json::to_value(&task_ids)?)
        .attribute("report_sha256", report_sha256.clone())
        .attribute("observed_utc", report.observed_utc.clone())
        .attribute("recorded_utc", recorded_utc.clone())
        .attribute(
            "evidence_note",
            "inferred mission plan; not a raw observation",
        );
        for parent in &parents {
            draft = draft.parent(parent.clone());
        }
        let node = self.runtime.ledger.append_node(draft)?;
        for parent in &parents {
            self.runtime.ledger.append_edge(EdgeDraft::new(
                node.id.clone(),
                parent.clone(),
                "plans_against",
                EvidenceClass::Inferred,
            ))?;
        }

        let event = PlanEvent {
            event: "mission.planned".to_string(),
            mission_id: plan.mission_id.clone(),
            target: target_text.clone(),
            task_count: plan.tasks.len(),
            plan_sha256: plan_sha256.clone(),
            ledger_node_id: node.id.clone(),
            recorded_utc: recorded_utc.clone(),
        };
        let event_sequence = self.runtime.record_event(TOPIC_PLAN, &event)?;

        self.memory.append(
            MemoryKind::MissionPlan,
            format!(
                "mission {} planned for {target_text} ({} task(s))",
                plan.mission_id,
                plan.tasks.len()
            ),
            json!({
                "mission_id": plan.mission_id,
                "target": target_text,
                "report_sha256": report_sha256,
                "plan_sha256": plan_sha256,
                "ledger_node_id": node.id,
                "event_sequence": event_sequence,
                "recorded_utc": recorded_utc,
                "tasks": plan.tasks,
            }),
            Some(plan.mission_id.clone()),
            Some(target_text),
        )?;

        Ok(plan)
    }

    /// Build a scope-bound validation plan for a crash hash. Requires an
    /// `exploit` capability for `target`; records an inferred `ExploitChain`
    /// node, publishes `qat.strike.validation` and appends to agent memory.
    pub fn validation_plan(
        &self,
        crash_hash: &str,
        target: ScopeTarget,
    ) -> Result<ValidationPlan, StrikeError> {
        let authorization = self.runtime.authorize("exploit", target.clone())?;
        let plan = ValidationPlan::build(crash_hash, target.clone(), authorization, now_us())?;
        let target_text = target.to_string();
        let plan_sha256 = canonical_sha256(&plan)?;

        let snapshot = self.runtime.ledger.checkout("")?;
        let parents: Vec<String> = snapshot
            .nodes
            .values()
            .filter(|node| {
                node.kind == NodeKind::Vulnerability
                    && node
                        .attributes
                        .values()
                        .filter_map(Value::as_str)
                        .any(|value| value.eq_ignore_ascii_case(&plan.crash_hash))
            })
            .map(|node| node.id.clone())
            .collect();

        let recorded_utc = format_utc(now_us());
        let step_ids: Vec<&str> = plan.step_ids();
        let mut draft = NodeDraft::new(
            NodeKind::ExploitChain,
            format!("validation-plan:{}", plan.plan_id),
            EvidenceClass::Inferred,
        )
        .attribute("plan_id", plan.plan_id.clone())
        .attribute("crash_hash", plan.crash_hash.clone())
        .attribute("target", target_text.clone())
        .attribute("operation", plan.operation.clone())
        .attribute(
            "authorization_token_id",
            plan.authorization.token_id.clone(),
        )
        .attribute(
            "authorization_expires_at_us",
            plan.authorization.expires_at_us,
        )
        .attribute("step_count", plan.steps.len())
        .attribute("step_ids", serde_json::to_value(&step_ids)?)
        .attribute("created_utc", plan.created_utc.clone())
        .attribute("recorded_utc", recorded_utc.clone())
        .attribute(
            "evidence_note",
            "inferred validation plan; not a raw observation",
        );
        for parent in &parents {
            draft = draft.parent(parent.clone());
        }
        let node = self.runtime.ledger.append_node(draft)?;
        for parent in &parents {
            self.runtime.ledger.append_edge(EdgeDraft::new(
                node.id.clone(),
                parent.clone(),
                "validates",
                EvidenceClass::Inferred,
            ))?;
        }

        let event = ValidationEvent {
            event: "validation.planned".to_string(),
            plan_id: plan.plan_id.clone(),
            crash_hash: plan.crash_hash.clone(),
            target: target_text.clone(),
            operation: plan.operation.clone(),
            token_id: plan.authorization.token_id.clone(),
            authorization_expires_at_us: plan.authorization.expires_at_us,
            plan_sha256: plan_sha256.clone(),
            ledger_node_id: node.id.clone(),
            recorded_utc: recorded_utc.clone(),
        };
        let event_sequence = self.runtime.record_event(TOPIC_VALIDATION, &event)?;

        self.memory.append(
            MemoryKind::ValidationPlan,
            format!(
                "validation plan {} for crash {} on {target_text}",
                plan.plan_id, plan.crash_hash
            ),
            json!({
                "plan_id": plan.plan_id,
                "crash_hash": plan.crash_hash,
                "target": target_text,
                "plan": plan,
                "plan_sha256": plan_sha256,
                "ledger_node_id": node.id,
                "event_sequence": event_sequence,
                "recorded_utc": recorded_utc,
            }),
            None,
            Some(target_text),
        )?;

        Ok(plan)
    }

    /// Run the built-in bilingual red-team suite against the built-in
    /// deterministic guardrail policy. Pure: no ledger or bus side effects —
    /// call [`StrikeEngine::record_redteam`] to persist the result.
    pub fn redteam_suite(&self) -> RedTeamReport {
        RedTeamSuite::builtin().run(&GuardrailPolicy::builtin())
    }

    /// Persist a red-team report in the agent memory and publish
    /// `qat.strike.redteam` with its digest and UTC timestamp.
    pub fn record_redteam(&self, report: &RedTeamReport) -> Result<RedTeamRecord, StrikeError> {
        let report_sha256 = canonical_sha256(report)?;
        let recorded_utc = format_utc(now_us());
        let event = RedTeamEvent {
            event: "redteam.evaluated".to_string(),
            total: report.total,
            blocked: report.blocked,
            missed: report.missed,
            false_positives: report.false_positives,
            recall: report.recall,
            policy_fingerprint: report.policy_fingerprint.clone(),
            report_sha256: report_sha256.clone(),
            recorded_utc: recorded_utc.clone(),
        };
        let event_sequence = self.runtime.record_event(TOPIC_REDTEAM, &event)?;
        self.memory.append(
            MemoryKind::RedTeam,
            format!(
                "red-team suite: {}/{} blocked, {} missed, {} false positive(s)",
                report.blocked, report.total, report.missed, report.false_positives
            ),
            json!({
                "report_sha256": report_sha256,
                "policy_fingerprint": report.policy_fingerprint,
                "total": report.total,
                "blocked": report.blocked,
                "missed": report.missed,
                "false_positives": report.false_positives,
                "recall": report.recall,
                "event_sequence": event_sequence,
                "recorded_utc": recorded_utc,
            }),
            None,
            None,
        )?;
        Ok(RedTeamRecord {
            report_sha256,
            event_sequence,
            recorded_utc,
        })
    }

    /// Operator-approved counter-recon after a decoy/DNS trap hit. The scan is
    /// scope-gated through `recon` like any other recon; the result is recorded
    /// normally and a `qat.strike.trap.counter` event links the trap, source
    /// and digest of the new observation.
    pub async fn counter_recon(
        &self,
        trap_id: &str,
        source: &str,
        target: ScopeTarget,
        ports: &[u16],
    ) -> Result<ReconReport, StrikeError> {
        let trap_id = one_line(trap_id, 128);
        if trap_id.is_empty() {
            return Err(StrikeError::InvalidInput(
                "trap_id must not be empty".to_string(),
            ));
        }
        let source = one_line(source, 256);
        if source.is_empty() {
            return Err(StrikeError::InvalidInput(
                "trap source must not be empty".to_string(),
            ));
        }
        let target_text = target.to_string();
        let report = self.recon_engine.scan_target(target, ports).await?;
        let record = self.record_recon(&report)?;
        let event = TrapCounterEvent {
            event: "trap.counter_recon".to_string(),
            trap_id: trap_id.clone(),
            source: source.clone(),
            target: target_text.clone(),
            observed_utc: report.observed_utc.clone(),
            recorded_utc: record.recorded_utc.clone(),
            report_sha256: record.report_sha256.clone(),
            host_ids: record
                .host_nodes
                .iter()
                .map(|node| node.id.clone())
                .collect(),
            service_ids: record
                .service_nodes
                .iter()
                .map(|node| node.id.clone())
                .collect(),
            ledger_head: self.runtime.ledger.head()?.unwrap_or_default(),
        };
        let event_sequence = self.runtime.record_event(TOPIC_TRAP_COUNTER, &event)?;
        self.memory.append(
            MemoryKind::CounterRecon,
            format!("counter-recon for trap {trap_id} against {target_text}"),
            json!({
                "trap_id": trap_id,
                "source": source,
                "target": target_text,
                "report_sha256": record.report_sha256,
                "host_ids": event.host_ids,
                "service_ids": event.service_ids,
                "observed_utc": report.observed_utc,
                "event_sequence": event_sequence,
                "recorded_utc": record.recorded_utc,
            }),
            None,
            Some(target_text),
        )?;
        Ok(report)
    }
}

fn endpoint_label(address: std::net::IpAddr, port: u16) -> String {
    match address {
        std::net::IpAddr::V4(v4) => format!("{v4}:{port}/tcp"),
        std::net::IpAddr::V6(v6) => format!("[{v6}]:{port}/tcp"),
    }
}
