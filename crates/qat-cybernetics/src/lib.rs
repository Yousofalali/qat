//! QAT closed-loop cybernetics.
//!
//! The orchestrator joins the five engines without hiding their evidence
//! boundaries:
//!
//! * discovery (`qat-strike`) → `qat-re` static analysis + `qat-forge` taint audit;
//! * crash (`qat-forge`) → scope-bound validation plan (`qat-strike`), BPF-LSM
//!   policy (`qat-ring0`), source patch (`qat-forge`);
//! * trap hit (`qat-ring0`) → counter-recon (`qat-strike`).
//!
//! Every active operation still passes through the qat-scope capability router.
//! The orchestrator adds no alternate execution path.

use std::path::PathBuf;
use std::sync::Arc;

use qat_core_lib::scope::ScopeTarget;
use qat_core_lib::QatRuntime;
use qat_forge::{
    CampaignReport, CrashEvidence, CrashSignature, ForgeEngine, PatchProposal, TaintReport,
};
use qat_re::{ReEngine, ReReport};
use qat_ring0::{BpfLsmPolicy, Ring0Engine};
use qat_strike::{MissionPlan, ReconRecord, ReconReport, StrikeEngine, ValidationPlan};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors raised by the closed-loop coordinator.
#[derive(Debug, Error)]
pub enum CyberError {
    #[error("runtime: {0}")]
    Runtime(#[from] qat_core_lib::QatError),
    #[error("ledger: {0}")]
    Ledger(#[from] qat_core_lib::ledger::LedgerError),
    #[error("qat-re: {0}")]
    Re(#[from] qat_re::ReError),
    #[error("qat-forge: {0}")]
    Forge(#[from] qat_forge::ForgeError),
    #[error("qat-strike: {0}")]
    Strike(#[from] qat_strike::StrikeError),
    #[error("qat-ring0: {0}")]
    Ring0(#[from] qat_ring0::Ring0Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid cycle input: {0}")]
    Invalid(String),
}

/// Input to the discovery cycle. A binary path triggers `qat-re`; a C/C++
/// source path triggers the forge taint audit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryInput {
    pub target: ScopeTarget,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub binary: Option<PathBuf>,
    #[serde(default)]
    pub source: Option<PathBuf>,
}

/// Result of a discovery cycle. Each stage is an engine-native report so the
/// HUD and ledger keep exact hashes and evidence classes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryCycle {
    pub target: ScopeTarget,
    pub recon: ReconReport,
    pub recon_record: ReconRecord,
    pub plan: MissionPlan,
    pub binary: Option<ReReport>,
    pub taint: Option<TaintReport>,
    pub ledger_head: Option<String>,
}

/// Input to the crash-to-patch cycle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashCycleInput {
    pub evidence: CrashEvidence,
    pub binary_sha256: String,
    pub process: String,
    pub path_prefix: String,
    pub target: ScopeTarget,
    #[serde(default)]
    pub source_path: Option<PathBuf>,
    /// A replayed campaign report from `ForgeEngine::run_campaign`, when one
    /// exists. Supplying it turns the crash record into a verified one.
    #[serde(default)]
    pub campaign: Option<CampaignReport>,
}

/// Result of the verified-crash loop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashCycle {
    pub signature: CrashSignature,
    pub validation: ValidationPlan,
    pub policy: BpfLsmPolicy,
    pub policy_node: qat_core_lib::ledger::LedgerNode,
    pub policy_enforced: bool,
    pub crash_nodes: Vec<String>,
    pub verified_crashes: usize,
    pub source_audit: Option<TaintReport>,
    pub patch: Option<PatchProposal>,
    pub patch_node: Option<qat_core_lib::ledger::LedgerNode>,
    pub ledger_head: Option<String>,
}

/// Input to a trap reaction cycle. `target` is the operator-authorized scope
/// for counter-recon; no implicit scan of the public source address occurs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrapCycleInput {
    pub trap_id: String,
    pub source: String,
    pub target: ScopeTarget,
    #[serde(default)]
    pub ports: Vec<u16>,
}

/// Result of counter-recon triggered by a decoy or DNS trap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrapCycle {
    pub trap_id: String,
    pub source: String,
    pub target: ScopeTarget,
    pub recon: ReconReport,
    pub ledger_head: Option<String>,
}

/// The closed-loop coordinator. Cheap to share; engines are stateless wrappers
/// over the shared runtime except for the persisted strike agent memory.
pub struct QatEngine {
    runtime: Arc<QatRuntime>,
    re: ReEngine,
    forge: ForgeEngine,
    strike: StrikeEngine,
    ring0: Ring0Engine,
}

impl QatEngine {
    /// Construct all engines over one runtime.
    pub fn new(runtime: Arc<QatRuntime>) -> Result<Self, CyberError> {
        let strike = StrikeEngine::new(Arc::clone(&runtime))?;
        Ok(Self {
            re: ReEngine::new(Arc::clone(&runtime)),
            forge: ForgeEngine::new(Arc::clone(&runtime)),
            ring0: Ring0Engine::new(Arc::clone(&runtime)),
            strike,
            runtime,
        })
    }

    /// The shared runtime.
    pub fn runtime(&self) -> &Arc<QatRuntime> {
        &self.runtime
    }

    /// Static RE engine.
    pub fn re(&self) -> &ReEngine {
        &self.re
    }

    /// Vulnerability/forge engine.
    pub fn forge(&self) -> &ForgeEngine {
        &self.forge
    }

    /// Strike control plane.
    pub fn strike(&self) -> &StrikeEngine {
        &self.strike
    }

    /// Ring-0 policy and deception engine.
    pub fn ring0(&self) -> &Ring0Engine {
        &self.ring0
    }

    /// `strike discovery → re/forge dispatch`.
    ///
    /// The recon scan is authorized by `qat-scope` (`recon`). When a binary is
    /// supplied its static analysis runs through zword; when a source file is
    /// supplied it is audited for taint. Both paths append their own signed
    /// ledger records and bus events before this method returns.
    pub async fn discovery_cycle(
        &self,
        input: DiscoveryInput,
    ) -> Result<DiscoveryCycle, CyberError> {
        let report = self
            .strike
            .recon(input.target.clone(), &input.ports)
            .await?;
        let recon_record = self.strike.record_recon(&report)?;
        let plan = self.strike.plan_mission(&report)?;
        let binary = match &input.binary {
            Some(path) => Some(self.re.analyze(path, None)?),
            None => None,
        };
        let taint = match &input.source {
            Some(path) => Some(self.forge.audit(path)?),
            None => None,
        };
        let ledger_head = self.runtime.ledger.head()?;
        Ok(DiscoveryCycle {
            target: input.target,
            recon: report,
            recon_record,
            plan,
            binary,
            taint,
            ledger_head,
        })
    }

    /// `verified crash → validation plan + BPF-LSM policy + source patch`.
    ///
    /// `qat-strike` requires an `exploit` capability bound to the target. The
    /// policy is emitted as an `Inferred` `SyscallEvent` and explicitly reports
    /// whether host enforcement is available (never on Windows).
    pub fn crash_cycle(&self, input: CrashCycleInput) -> Result<CrashCycle, CyberError> {
        let signature = self.forge.triage(input.evidence.clone());
        let validation = self
            .strike
            .validation_plan(&signature.hash, input.target.clone())?;
        let policy = self.ring0.generate_policy_for_crash(
            &input.binary_sha256,
            &input.process,
            &input.path_prefix,
        )?;
        let policy_enforced = self.ring0.enforced();
        let policy_node = self.ring0.emit_policy(&policy)?;

        let mut crash_nodes = Vec::new();
        let mut verified_crashes = 0usize;
        if let Some(campaign) = &input.campaign {
            let outcome = self.forge.record_crash(campaign)?;
            crash_nodes = outcome.node_ids;
            verified_crashes = outcome.verified_crashes;
        }

        let mut source_audit = None;
        let mut patch = None;
        let mut patch_node = None;
        if let Some(source_path) = &input.source_path {
            let audit = self.forge.audit(source_path)?;
            if let Some(finding) = audit.findings.first() {
                let source = std::fs::read_to_string(source_path)?;
                let proposal = self.forge.synthesize_patch(&source, finding)?;
                let node = self.forge.record_patch(&proposal, None)?;
                patch = Some(proposal);
                patch_node = Some(node);
            }
            source_audit = Some(audit);
        }
        let ledger_head = self.runtime.ledger.head()?;
        Ok(CrashCycle {
            signature,
            validation,
            policy,
            policy_node,
            policy_enforced,
            crash_nodes,
            verified_crashes,
            source_audit,
            patch,
            patch_node,
            ledger_head,
        })
    }

    /// `trap hit → scope-gated counter-recon`.
    pub async fn trap_cycle(&self, input: TrapCycleInput) -> Result<TrapCycle, CyberError> {
        let recon = self
            .strike
            .counter_recon(
                &input.trap_id,
                &input.source,
                input.target.clone(),
                &input.ports,
            )
            .await?;
        let ledger_head = self.runtime.ledger.head()?;
        Ok(TrapCycle {
            trap_id: input.trap_id,
            source: input.source,
            target: input.target,
            recon,
            ledger_head,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qat_core_lib::ledger::EvidenceClass;
    use qat_core_lib::scope::{MintRequest, ScopeTarget};
    use std::net::IpAddr;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn runtime_and_engine() -> (tempfile::TempDir, Arc<QatRuntime>, QatEngine) {
        std::env::set_var("QAT_FORCE_LOCAL", "1");
        let dir = tempfile::tempdir().expect("tempdir");
        let runtime = Arc::new(QatRuntime::open(dir.path()).expect("runtime"));
        let engine = QatEngine::new(Arc::clone(&runtime)).expect("engine");
        (dir, runtime, engine)
    }

    fn mint(runtime: &QatRuntime, cidrs: &[&str], operations: &[&str]) {
        runtime
            .scope
            .mint(MintRequest {
                subject: "cybernetics-test".to_string(),
                cidrs: cidrs.iter().map(|value| value.to_string()).collect(),
                domains: Vec::new(),
                processes: Vec::new(),
                binary_sha256: Vec::new(),
                operations: operations.iter().map(|value| value.to_string()).collect(),
                ttl_secs: 3600,
            })
            .expect("mint");
    }

    async fn spawn_http_probe() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let port = listener.local_addr().expect("addr").port();
        let handle = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buffer = [0u8; 512];
                let _ = tokio::time::timeout(Duration::from_millis(150), stream.read(&mut buffer))
                    .await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nServer: qat-cybernetics-test\r\nContent-Length: 2\r\n\r\nok")
                    .await;
                let _ = stream.shutdown().await;
            }
        });
        (port, handle)
    }

    #[tokio::test]
    async fn discovery_cycle_scans_then_dispatches_re_and_forge() {
        let (_dir, runtime, engine) = runtime_and_engine();
        mint(&runtime, &["127.0.0.1/32"], &["recon"]);
        let exe_for_scope = std::env::current_exe().expect("current exe");
        let exe_sha = qat_re::util::sha256_file(&exe_for_scope)
            .expect("sha256 current exe")
            .0;
        runtime
            .scope
            .mint(MintRequest {
                subject: "cybernetics-test".to_string(),
                cidrs: Vec::new(),
                domains: Vec::new(),
                processes: Vec::new(),
                binary_sha256: vec![exe_sha],
                operations: vec!["analyze".to_string()],
                ttl_secs: 3600,
            })
            .expect("mint analyze");
        let (port, server) = spawn_http_probe().await;

        let source = tempfile::NamedTempFile::new().expect("source");
        std::fs::write(
            source.path(),
            "void copy(char **argv) { char buf[8]; strcpy(buf, argv[1]); }\n",
        )
        .expect("write source");
        let exe = std::env::current_exe().expect("current exe");
        let cycle = engine
            .discovery_cycle(DiscoveryInput {
                target: ScopeTarget::Ip("127.0.0.1".parse::<IpAddr>().expect("ip")),
                ports: vec![port],
                binary: Some(exe),
                source: Some(source.path().to_path_buf()),
            })
            .await
            .expect("discovery cycle");
        server.abort();

        assert!(cycle
            .recon
            .services
            .iter()
            .any(|service| service.port == port && service.open));
        assert!(!cycle.plan.tasks.is_empty());
        assert!(cycle
            .plan
            .tasks
            .iter()
            .any(|task| task.action == "fuzz_validated_entrypoints"));
        let binary = cycle.binary.expect("re report");
        assert_eq!(binary.binary.sha256.len(), 64);
        let taint = cycle.taint.expect("taint report");
        assert!(!taint.findings.is_empty());
        assert!(cycle.ledger_head.is_some());
        assert!(runtime.ledger.verify().expect("verify").valid);
    }

    #[test]
    fn crash_cycle_emits_policy_validation_and_patch() {
        let (_dir, runtime, engine) = runtime_and_engine();
        mint(&runtime, &["127.0.0.1/32"], &["exploit"]);
        let source = tempfile::NamedTempFile::new().expect("source");
        std::fs::write(
            source.path(),
            "void copy(char **argv) { char buf[8]; strcpy(buf, argv[1]); }\n",
        )
        .expect("write source");
        let sha = "ab".repeat(32);
        let evidence = CrashEvidence {
            exit_code: Some(134),
            timed_out: false,
            stdout: String::new(),
            stderr: "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010 at pc 0x000000401234\n    #0 0x401234 in copy /tmp/qat-target.c:3:5\n".to_string(),
            input_sha256: Some("ef".repeat(32)),
        };
        let cycle = engine
            .crash_cycle(CrashCycleInput {
                evidence,
                binary_sha256: sha.clone(),
                process: "qat-target.exe".to_string(),
                path_prefix: "C:/qat-target".to_string(),
                target: ScopeTarget::Ip("127.0.0.1".parse::<IpAddr>().expect("ip")),
                source_path: Some(source.path().to_path_buf()),
                campaign: None,
            })
            .expect("crash cycle");

        assert_eq!(cycle.signature.hash.len(), 64);
        assert_eq!(cycle.validation.crash_hash, cycle.signature.hash);
        assert_eq!(cycle.validation.operation, "exploit");
        assert_eq!(cycle.policy.rules.len(), 4);
        assert!(
            !cycle.policy_enforced,
            "Windows must report advisory policy only"
        );
        assert_eq!(
            cycle.policy_node.kind,
            qat_core_lib::ledger::NodeKind::SyscallEvent
        );
        assert_eq!(cycle.policy_node.evidence, EvidenceClass::Inferred);
        assert_eq!(cycle.verified_crashes, 0);
        assert!(cycle.source_audit.is_some());
        let patch = cycle.patch.expect("patch proposal");
        assert!(patch.unified_diff.to_string().contains("-"));
        assert!(cycle.patch_node.is_some());
        assert!(cycle.patch_node.expect("node").id.len() == 64);
        assert!(runtime.ledger.verify().expect("verify").valid);
    }

    #[tokio::test]
    async fn trap_cycle_requires_scope_and_records_counter_recon() {
        let (_dir, runtime, engine) = runtime_and_engine();
        let target = ScopeTarget::Ip("127.0.0.1".parse::<IpAddr>().expect("ip"));
        let (port, server) = spawn_http_probe().await;

        let denied = engine
            .trap_cycle(TrapCycleInput {
                trap_id: "decoy-1".to_string(),
                source: "127.0.0.1".to_string(),
                target: target.clone(),
                ports: vec![port],
            })
            .await;
        assert!(
            denied.is_err(),
            "counter-recon must be denied without a capability"
        );

        mint(&runtime, &["127.0.0.1/32"], &["recon"]);
        let mut bus = runtime.bus.subscribe();
        let cycle = engine
            .trap_cycle(TrapCycleInput {
                trap_id: "decoy-1".to_string(),
                source: "127.0.0.1".to_string(),
                target,
                ports: vec![port],
            })
            .await
            .expect("trap cycle");
        server.abort();
        assert!(cycle
            .recon
            .services
            .iter()
            .any(|service| service.port == port && service.open));
        assert!(cycle.ledger_head.is_some());
        let mut saw_counter = false;
        while let Ok(raw) = bus.try_recv() {
            if let Ok(frame) = qat_core_lib::mesh::decode_frame(&raw) {
                if frame.topic == "qat.strike.trap.counter" {
                    saw_counter = true;
                }
            }
        }
        assert!(saw_counter, "counter-recon event must reach the local bus");
        assert!(runtime.ledger.verify().expect("verify").valid);
    }
}
