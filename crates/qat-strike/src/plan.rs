//! Swarm planning and the append-only agent memory.
//!
//! [`SwarmPlanner`] turns a [`ReconReport`] into a deterministic four-phase
//! mission DAG (`recon → binary analysis → fuzz → validation`). Every task
//! names the capability operation that must authorize it before execution.
//!
//! [`AgentMemory`] is a hash-chained, append-only JSON log stored under
//! `<data_dir>/strike/agent_memory.json`. Reopening verifies the chain, so a
//! hand-edited record is detected instead of being trusted.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use qat_core_lib::ledger::canonical_json;
use serde::{Deserialize, Serialize};

use crate::error::StrikeError;
use crate::recon::ReconReport;
use crate::util::{blake3_hex, format_utc, now_us, one_line, truncate_chars};

/// Role a swarm task plays in a strike mission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmRole {
    /// Re-validation of the authorized recon observation.
    Recon,
    /// Static/dynamic inspection of discovered service artifacts.
    BinaryAnalysis,
    /// Fuzzing of validated entry points.
    Fuzzing,
    /// Scope-bound validation of a forged crash or candidate finding.
    Validation,
    /// Operator-approved counter-recon after a decoy or trap hit.
    CounterRecon,
}

impl SwarmRole {
    /// Stable lowercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            SwarmRole::Recon => "recon",
            SwarmRole::BinaryAnalysis => "binary_analysis",
            SwarmRole::Fuzzing => "fuzzing",
            SwarmRole::Validation => "validation",
            SwarmRole::CounterRecon => "counter_recon",
        }
    }
}

/// Lifecycle state of one swarm task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    /// Not started; waiting for dependencies (if any).
    Pending,
    /// Claimed by a worker.
    Running,
    /// Finished successfully.
    Completed,
    /// Finished with an error.
    Failed,
    /// Cannot proceed because a dependency failed or was denied.
    Blocked,
    /// Deliberately not executed (out of budget, out of scope, ...).
    Skipped,
}

/// One unit of work in a mission plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmTask {
    /// Unique task identifier inside the mission.
    pub id: String,
    /// Role that owns the task.
    pub role: SwarmRole,
    /// Action the assigned worker should perform.
    pub action: String,
    /// Concrete target expression for the action.
    pub target: String,
    /// Capability operation that must be authorized before the action runs.
    pub operation: String,
    /// Ids of tasks that must complete first.
    pub depends_on: Vec<String>,
    /// Current lifecycle state.
    pub status: TaskStatus,
}

/// Deterministic mission plan produced from a recon report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissionPlan {
    /// Deterministic mission identifier derived from the report.
    pub mission_id: String,
    /// Ordered task DAG.
    pub tasks: Vec<SwarmTask>,
}

impl MissionPlan {
    /// Look up a task by id.
    pub fn task(&self, id: &str) -> Option<&SwarmTask> {
        self.tasks.iter().find(|task| task.id == id)
    }

    /// Mutable lookup of a task by id.
    pub fn task_mut(&mut self, id: &str) -> Option<&mut SwarmTask> {
        self.tasks.iter_mut().find(|task| task.id == id)
    }

    /// Pending tasks whose dependencies have all completed, in plan order.
    pub fn ready_tasks(&self) -> Vec<&SwarmTask> {
        self.tasks
            .iter()
            .filter(|task| {
                task.status == TaskStatus::Pending
                    && task.depends_on.iter().all(|dependency| {
                        self.task(dependency)
                            .map(|candidate| candidate.status == TaskStatus::Completed)
                            .unwrap_or(false)
                    })
            })
            .collect()
    }

    /// Update a task's lifecycle status. Returns the updated task.
    pub fn set_status(&mut self, id: &str, status: TaskStatus) -> Result<&SwarmTask, StrikeError> {
        let task = self
            .task_mut(id)
            .ok_or_else(|| StrikeError::Mission(format!("unknown task `{id}`")))?;
        task.status = status;
        Ok(task)
    }

    /// Verify identifiers, dependency references and acyclicity.
    pub fn validate(&self) -> Result<(), StrikeError> {
        if self.mission_id.trim().is_empty() {
            return Err(StrikeError::Mission(
                "mission_id must not be empty".to_string(),
            ));
        }
        let mut by_id: BTreeMap<&str, &SwarmTask> = BTreeMap::new();
        for task in &self.tasks {
            if task.id.trim().is_empty() {
                return Err(StrikeError::Mission(
                    "task id must not be empty".to_string(),
                ));
            }
            if by_id.insert(task.id.as_str(), task).is_some() {
                return Err(StrikeError::Mission(format!(
                    "duplicate task id `{}`",
                    task.id
                )));
            }
            if task.operation.trim().is_empty() {
                return Err(StrikeError::Mission(format!(
                    "task `{}` has an empty operation",
                    task.id
                )));
            }
        }
        for task in &self.tasks {
            for dependency in &task.depends_on {
                if dependency == &task.id {
                    return Err(StrikeError::Mission(format!(
                        "task `{}` depends on itself",
                        task.id
                    )));
                }
                if !by_id.contains_key(dependency.as_str()) {
                    return Err(StrikeError::Mission(format!(
                        "task `{}` depends on unknown task `{dependency}`",
                        task.id
                    )));
                }
            }
        }

        // Kahn's algorithm: a non-empty remainder means a dependency cycle.
        let mut indegree: BTreeMap<&str, usize> = by_id.keys().map(|id| (*id, 0)).collect();
        let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for task in &self.tasks {
            for dependency in &task.depends_on {
                *indegree.entry(task.id.as_str()).or_insert(0) += 1;
                dependents
                    .entry(dependency.as_str())
                    .or_default()
                    .push(task.id.as_str());
            }
        }
        let mut queue: VecDeque<&str> = indegree
            .iter()
            .filter(|(_, degree)| **degree == 0)
            .map(|(id, _)| *id)
            .collect();
        let mut visited = 0usize;
        while let Some(id) = queue.pop_front() {
            visited += 1;
            if let Some(next) = dependents.get(id) {
                for dependent in next {
                    if let Some(degree) = indegree.get_mut(dependent) {
                        *degree = degree.saturating_sub(1);
                        if *degree == 0 {
                            queue.push_back(dependent);
                        }
                    }
                }
            }
        }
        if visited != self.tasks.len() {
            return Err(StrikeError::Mission(format!(
                "mission `{}` contains a dependency cycle",
                self.mission_id
            )));
        }
        Ok(())
    }

    /// Serialize the plan as pretty JSON.
    pub fn to_json_pretty(&self) -> Result<String, StrikeError> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

/// Deterministic planner from recon observations to a mission task DAG.
#[derive(Debug, Default, Clone)]
pub struct SwarmPlanner;

impl SwarmPlanner {
    /// Create a planner.
    pub fn new() -> Self {
        Self
    }

    /// Build a mission from a recon report.
    ///
    /// The recon task is marked [`TaskStatus::Completed`] because the report
    /// it represents already exists. Analysis tasks cover every open service
    /// (or one generic analysis task when no service was found); the fuzz task
    /// depends on all analysis tasks and the validation task depends on fuzzing.
    pub fn plan(&self, report: &ReconReport) -> MissionPlan {
        let target_text = report.target.to_string();
        let digest = blake3_hex(
            format!(
                "qat-strike-plan|{}|{}|{}|{}",
                target_text,
                report.observed_utc,
                report.hosts.len(),
                report.services.len()
            )
            .as_bytes(),
        );
        let mission_id = format!("mission-{}", &digest[..16]);
        let recon_id = format!("{mission_id}:recon");

        let mut tasks = vec![SwarmTask {
            id: recon_id.clone(),
            role: SwarmRole::Recon,
            action: "verify_recon_evidence".to_string(),
            target: target_text.clone(),
            operation: "recon".to_string(),
            depends_on: Vec::new(),
            status: TaskStatus::Completed,
        }];

        let mut analysis_ids: Vec<String> = Vec::new();
        let open_services: Vec<&crate::recon::ServiceObservation> =
            report.open_services().collect();
        if open_services.is_empty() {
            let id = format!("{mission_id}:analyze");
            tasks.push(SwarmTask {
                id: id.clone(),
                role: SwarmRole::BinaryAnalysis,
                action: "analyze_recon_findings".to_string(),
                target: target_text.clone(),
                operation: "instrument".to_string(),
                depends_on: vec![recon_id.clone()],
                status: TaskStatus::Pending,
            });
            analysis_ids.push(id);
        } else {
            for (index, service) in open_services.iter().enumerate() {
                let id = format!("{mission_id}:analyze:{index:02}");
                let endpoint = match service.address {
                    std::net::IpAddr::V4(v4) => format!("{v4}:{}", service.port),
                    std::net::IpAddr::V6(v6) => format!("[{v6}]:{}", service.port),
                };
                tasks.push(SwarmTask {
                    id: id.clone(),
                    role: SwarmRole::BinaryAnalysis,
                    action: "inspect_service".to_string(),
                    target: endpoint,
                    operation: "instrument".to_string(),
                    depends_on: vec![recon_id.clone()],
                    status: TaskStatus::Pending,
                });
                analysis_ids.push(id);
            }
        }

        let fuzz_id = format!("{mission_id}:fuzz");
        tasks.push(SwarmTask {
            id: fuzz_id.clone(),
            role: SwarmRole::Fuzzing,
            action: "fuzz_validated_entrypoints".to_string(),
            target: target_text.clone(),
            operation: "fuzz".to_string(),
            depends_on: analysis_ids,
            status: TaskStatus::Pending,
        });

        tasks.push(SwarmTask {
            id: format!("{mission_id}:validate"),
            role: SwarmRole::Validation,
            action: "validate_findings".to_string(),
            target: target_text,
            operation: "exploit".to_string(),
            depends_on: vec![fuzz_id],
            status: TaskStatus::Pending,
        });

        MissionPlan { mission_id, tasks }
    }

    /// Alias for [`SwarmPlanner::plan`] for call sites that prefer the
    /// recon-specific name.
    pub fn plan_from_recon(&self, report: &ReconReport) -> MissionPlan {
        self.plan(report)
    }
}

/// Kind of an append-only agent memory record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryKind {
    /// A recon report was recorded.
    Recon,
    /// A mission plan was produced.
    MissionPlan,
    /// A scope-bound validation plan was produced.
    ValidationPlan,
    /// A red-team suite evaluation was recorded.
    RedTeam,
    /// Counter-recon was triggered by a trap hit.
    CounterRecon,
    /// A free-form operator note.
    OperatorNote,
}

/// One hash-chained record in the agent memory log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryRecord {
    /// One-based position in the log.
    pub sequence: u64,
    /// Creation time in Unix microseconds; non-decreasing.
    pub at_us: i64,
    /// Record kind.
    pub kind: MemoryKind,
    /// Mission this record belongs to, when applicable.
    pub mission_id: Option<String>,
    /// Target expression this record is about, when applicable.
    pub target: Option<String>,
    /// Short human-readable summary.
    pub summary: String,
    /// Structured payload (the plan, report digest, ...).
    pub payload: serde_json::Value,
    /// Hash of the previous record (or the genesis hash).
    pub prev_hash: String,
    /// BLAKE3 hex of the canonical record body including `prev_hash`.
    pub hash: String,
}

/// Genesis predecessor hash of the agent memory chain (32 zero bytes in hex).
pub const MEMORY_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// On-disk format identifier of the agent memory file.
pub const MEMORY_FORMAT: &str = "qat-strike-agent-memory/1";

/// File name of the agent memory log inside `<data_dir>/strike/`.
pub const MEMORY_FILE_NAME: &str = "agent_memory.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MemoryFile {
    format: String,
    records: Vec<MemoryRecord>,
}

#[derive(Debug)]
struct MemoryState {
    records: Vec<MemoryRecord>,
    last_hash: String,
    last_at_us: i64,
}

/// Hash-chained, append-only, JSON-persisted agent memory.
///
/// The file lives at `<data_dir>/strike/agent_memory.json`. Every append
/// rewrites the file atomically (temporary file + rename) and extends the hash
/// chain; [`AgentMemory::open`] refuses a file whose chain does not verify.
#[derive(Debug)]
pub struct AgentMemory {
    path: PathBuf,
    state: Mutex<MemoryState>,
}

impl AgentMemory {
    /// Open or initialize the memory under `<data_dir>/strike/`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, StrikeError> {
        Self::open_at(data_dir.as_ref().join("strike").join(MEMORY_FILE_NAME))
    }

    /// Open or initialize memory at an explicit file path.
    pub fn open_at(path: impl Into<PathBuf>) -> Result<Self, StrikeError> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if path.exists() {
            let bytes = std::fs::read(&path)?;
            let file: MemoryFile = serde_json::from_slice(&bytes).map_err(|error| {
                StrikeError::MemoryIntegrity(format!("unreadable memory log: {error}"))
            })?;
            if file.format != MEMORY_FORMAT {
                return Err(StrikeError::MemoryIntegrity(format!(
                    "unsupported memory format `{}`",
                    file.format
                )));
            }
            verify_chain(&file.records)?;
            let last_hash = file
                .records
                .last()
                .map(|record| record.hash.clone())
                .unwrap_or_else(|| MEMORY_GENESIS_HASH.to_string());
            let last_at_us = file
                .records
                .last()
                .map(|record| record.at_us)
                .unwrap_or(i64::MIN);
            Ok(Self {
                path,
                state: Mutex::new(MemoryState {
                    records: file.records,
                    last_hash,
                    last_at_us,
                }),
            })
        } else {
            let file = MemoryFile {
                format: MEMORY_FORMAT.to_string(),
                records: Vec::new(),
            };
            let bytes = serde_json::to_vec_pretty(&file)?;
            write_atomic(&path, &bytes)?;
            Ok(Self {
                path,
                state: Mutex::new(MemoryState {
                    records: Vec::new(),
                    last_hash: MEMORY_GENESIS_HASH.to_string(),
                    last_at_us: i64::MIN,
                }),
            })
        }
    }

    /// Path of the backing JSON file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append a record. The returned record is already persisted.
    pub fn append(
        &self,
        kind: MemoryKind,
        summary: impl Into<String>,
        payload: serde_json::Value,
        mission_id: Option<String>,
        target: Option<String>,
    ) -> Result<MemoryRecord, StrikeError> {
        let summary = one_line(&summary.into(), 512);
        if summary.is_empty() {
            return Err(StrikeError::Memory(
                "memory record summary must not be empty".to_string(),
            ));
        }
        let payload_bytes = serde_json::to_vec(&payload)?;
        if payload_bytes.len() > 1_048_576 {
            return Err(StrikeError::Memory(format!(
                "memory payload is {} bytes; limit is 1048576",
                payload_bytes.len()
            )));
        }
        let mission_id = mission_id.map(|value| truncate_chars(&value, 128));
        let target = target.map(|value| truncate_chars(&value, 256));

        let mut guard = self
            .state
            .lock()
            .map_err(|_| StrikeError::Memory("agent memory lock poisoned".to_string()))?;
        let sequence = guard.records.len() as u64 + 1;
        let at_us = now_us().max(guard.last_at_us);
        let prev_hash = guard.last_hash.clone();
        let hash = record_hash(
            sequence,
            at_us,
            kind,
            mission_id.as_deref(),
            target.as_deref(),
            &summary,
            &payload,
            &prev_hash,
        )?;
        let record = MemoryRecord {
            sequence,
            at_us,
            kind,
            mission_id,
            target,
            summary,
            payload,
            prev_hash,
            hash,
        };
        let mut next_records = guard.records.clone();
        next_records.push(record.clone());
        let file = MemoryFile {
            format: MEMORY_FORMAT.to_string(),
            records: next_records,
        };
        let bytes = serde_json::to_vec_pretty(&file)?;
        write_atomic(&self.path, &bytes)?;
        guard.records.push(record.clone());
        guard.last_hash = record.hash.clone();
        guard.last_at_us = record.at_us;
        Ok(record)
    }

    /// Clone of every record in append order.
    pub fn records(&self) -> Result<Vec<MemoryRecord>, StrikeError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| StrikeError::Memory("agent memory lock poisoned".to_string()))?;
        Ok(guard.records.clone())
    }

    /// Number of records currently stored.
    pub fn len(&self) -> Result<usize, StrikeError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| StrikeError::Memory("agent memory lock poisoned".to_string()))?;
        Ok(guard.records.len())
    }

    /// True when no record has been appended yet.
    pub fn is_empty(&self) -> Result<bool, StrikeError> {
        Ok(self.len()? == 0)
    }

    /// Records of one kind, in append order.
    pub fn by_kind(&self, kind: MemoryKind) -> Result<Vec<MemoryRecord>, StrikeError> {
        Ok(self
            .records()?
            .into_iter()
            .filter(|record| record.kind == kind)
            .collect())
    }

    /// Records associated with one mission id.
    pub fn for_mission(&self, mission_id: &str) -> Result<Vec<MemoryRecord>, StrikeError> {
        Ok(self
            .records()?
            .into_iter()
            .filter(|record| record.mission_id.as_deref() == Some(mission_id))
            .collect())
    }

    /// Re-verify the in-memory hash chain.
    pub fn verify(&self) -> Result<(), StrikeError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| StrikeError::Memory("agent memory lock poisoned".to_string()))?;
        verify_chain(&guard.records)
    }
}

#[allow(clippy::too_many_arguments)]
fn record_hash(
    sequence: u64,
    at_us: i64,
    kind: MemoryKind,
    mission_id: Option<&str>,
    target: Option<&str>,
    summary: &str,
    payload: &serde_json::Value,
    prev_hash: &str,
) -> Result<String, StrikeError> {
    let body = serde_json::json!({
        "format": MEMORY_FORMAT,
        "sequence": sequence,
        "at_us": at_us,
        "kind": kind,
        "mission_id": mission_id,
        "target": target,
        "summary": summary,
        "payload": payload,
        "prev_hash": prev_hash,
    });
    Ok(blake3_hex(canonical_json(&body).as_bytes()))
}

fn verify_chain(records: &[MemoryRecord]) -> Result<(), StrikeError> {
    let mut prev_hash = MEMORY_GENESIS_HASH.to_string();
    let mut last_at_us = i64::MIN;
    for (index, record) in records.iter().enumerate() {
        let expected_sequence = index as u64 + 1;
        if record.sequence != expected_sequence {
            return Err(StrikeError::MemoryIntegrity(format!(
                "record {index} has sequence {} but expected {expected_sequence}",
                record.sequence
            )));
        }
        if record.prev_hash != prev_hash {
            return Err(StrikeError::MemoryIntegrity(format!(
                "record {expected_sequence} does not link to the previous record"
            )));
        }
        if record.at_us < last_at_us {
            return Err(StrikeError::MemoryIntegrity(format!(
                "record {expected_sequence} has a non-monotonic timestamp"
            )));
        }
        let computed = record_hash(
            record.sequence,
            record.at_us,
            record.kind,
            record.mission_id.as_deref(),
            record.target.as_deref(),
            &record.summary,
            &record.payload,
            &record.prev_hash,
        )?;
        if computed != record.hash {
            return Err(StrikeError::MemoryIntegrity(format!(
                "record {expected_sequence} hash mismatch"
            )));
        }
        prev_hash = record.hash.clone();
        last_at_us = record.at_us;
    }
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StrikeError> {
    let parent = path.parent().ok_or_else(|| {
        StrikeError::Memory(format!(
            "memory path {} has no parent directory",
            path.display()
        ))
    })?;
    std::fs::create_dir_all(parent)?;
    let tmp_name = format!(
        "{}.{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("agent_memory"),
        std::process::id()
    );
    let tmp_path = parent.join(tmp_name);
    if let Err(error) = std::fs::write(&tmp_path, bytes) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(StrikeError::Io(error));
    }
    if let Err(error) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(StrikeError::Io(error));
    }
    Ok(())
}

/// Format a memory timestamp the same way the rest of the crate does.
pub fn memory_timestamp(record: &MemoryRecord) -> String {
    format_utc(record.at_us)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recon::{HostObservation, HostSource, HttpObservation, ServiceObservation};
    use qat_core_lib::scope::{Authorization, ScopeTarget};

    fn sample_report() -> ReconReport {
        ReconReport {
            target: ScopeTarget::Domain("target.invalid".to_string()),
            observed_utc: "2026-01-01T00:00:00.000000Z".to_string(),
            authorization: Authorization {
                token_id: "token-1".to_string(),
                operation: "recon".to_string(),
                target: ScopeTarget::Domain("target.invalid".to_string()),
                expires_at_us: 1,
            },
            hosts: vec![HostObservation {
                address: "192.0.2.10".parse().expect("ip"),
                hostname: Some("target.invalid".to_string()),
                source: HostSource::Dns,
            }],
            services: vec![
                ServiceObservation {
                    address: "192.0.2.10".parse().expect("ip"),
                    port: 22,
                    open: true,
                    banner: Some("SSH-2.0-OpenSSH_9.0".to_string()),
                    latency_ms: 1,
                },
                ServiceObservation {
                    address: "192.0.2.10".parse().expect("ip"),
                    port: 80,
                    open: false,
                    banner: None,
                    latency_ms: 2,
                },
            ],
            http: Vec::<HttpObservation>::new(),
            errors: Vec::new(),
        }
    }

    #[test]
    fn plan_is_deterministic_and_valid() {
        let report = sample_report();
        let planner = SwarmPlanner::new();
        let first = planner.plan(&report);
        let second = planner.plan(&report);
        assert_eq!(first, second);
        first.validate().expect("plan validates");
        assert_eq!(first.tasks.len(), 4);
        assert_eq!(first.tasks[0].role, SwarmRole::Recon);
        assert_eq!(first.tasks[0].status, TaskStatus::Completed);
        let ready = first.ready_tasks();
        assert_eq!(
            ready.len(),
            1,
            "only the one open service analysis is ready"
        );
        assert_eq!(ready[0].role, SwarmRole::BinaryAnalysis);
        assert_eq!(ready[0].target, "192.0.2.10:22");
        assert_eq!(
            first.tasks.last().expect("last task").role,
            SwarmRole::Validation
        );
        assert_eq!(
            first.tasks.last().expect("last task").depends_on,
            vec![format!("{}:fuzz", first.mission_id)]
        );
    }

    #[test]
    fn plan_without_services_keeps_the_four_phases() {
        let mut report = sample_report();
        report.services.clear();
        let plan = SwarmPlanner::new().plan(&report);
        plan.validate().expect("plan validates");
        let roles: Vec<SwarmRole> = plan.tasks.iter().map(|task| task.role).collect();
        assert_eq!(
            roles,
            vec![
                SwarmRole::Recon,
                SwarmRole::BinaryAnalysis,
                SwarmRole::Fuzzing,
                SwarmRole::Validation
            ]
        );
    }

    #[test]
    fn plan_validation_rejects_cycles_and_unknown_dependencies() {
        let report = sample_report();
        let mut plan = SwarmPlanner::new().plan(&report);
        let id = plan.tasks[1].id.clone();
        plan.tasks[0].depends_on.push(id);
        assert!(plan.validate().is_err());

        let mut plan = SwarmPlanner::new().plan(&report);
        plan.tasks[1].depends_on.push("missing-task".to_string());
        assert!(plan.validate().is_err());
    }

    #[test]
    fn memory_roundtrip_and_tamper_detection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let memory = AgentMemory::open(dir.path()).expect("open memory");
        assert!(memory.is_empty().expect("empty"));
        let first = memory
            .append(
                MemoryKind::OperatorNote,
                "first note",
                serde_json::json!({"hello": "world"}),
                None,
                None,
            )
            .expect("append first");
        let second = memory
            .append(
                MemoryKind::Recon,
                "second note",
                serde_json::json!({"n": 2}),
                Some("mission-1".to_string()),
                Some("192.0.2.1".to_string()),
            )
            .expect("append second");
        assert_eq!(first.sequence, 1);
        assert_eq!(second.sequence, 2);
        assert_eq!(second.prev_hash, first.hash);
        memory.verify().expect("verify");
        drop(memory);

        let reopened = AgentMemory::open(dir.path()).expect("reopen");
        assert_eq!(reopened.len().expect("len"), 2);
        assert!(reopened.verify().is_ok());
        assert_eq!(reopened.by_kind(MemoryKind::Recon).expect("query").len(), 1);

        let path = reopened.path().to_path_buf();
        let text = std::fs::read_to_string(&path).expect("read memory");
        let tampered = text.replace("second note", "second nope");
        assert_ne!(text, tampered);
        std::fs::write(&path, tampered).expect("write tampered");
        match AgentMemory::open(dir.path()) {
            Err(StrikeError::MemoryIntegrity(_)) => {}
            other => panic!("tampered memory must fail verification, got {other:?}"),
        }
    }
}
