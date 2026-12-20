//! QAT core runtime: the stable facade shared by every engine.
//!
//! The runtime owns the four cryptographic/transport primitives of the system:
//! a signed Merkle-DAG ledger, a default-deny capability engine, a zero-copy
//! local bus with QUIC federation, and the hybrid cloud/local inference router.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use qat_ledger::{Ledger, LedgerError, NodeDraft, NodeKind};
use qat_mesh::{LocalBus, MeshError};
use qat_router::{HybridRouter, RouterConfig, RouterError};
use qat_scope::{ActionRequest, Authorization, ScopeDenied, ScopeEngine, ScopeError, ScopeTarget};
use serde::Serialize;
use thiserror::Error;

pub use qat_ledger as ledger;
pub use qat_mesh as mesh;
pub use qat_router as router;
pub use qat_scope as scope;

/// Unified error type returned by runtime helpers.
#[derive(Debug, Error)]
pub enum QatError {
    #[error("ledger: {0}")]
    Ledger(#[from] LedgerError),
    #[error("scope: {0}")]
    Scope(#[from] ScopeError),
    #[error("mesh: {0}")]
    Mesh(#[from] MeshError),
    #[error("router: {0}")]
    Router(#[from] RouterError),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Invalid(String),
}

pub type QatResult<T> = Result<T, QatError>;

/// Resolve the per-user QAT home. `QAT_HOME` takes precedence so tests and
/// air-gapped installations can pin every byte of state to one directory.
pub fn data_dir() -> PathBuf {
    if let Some(explicit) = std::env::var_os("QAT_HOME") {
        if !explicit.is_empty() {
            return PathBuf::from(explicit);
        }
    }
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".qat")
}

/// Aggregate counts used by the HUD and `qat doctor`.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct RuntimeStats {
    pub ledger_records: usize,
    pub nodes: usize,
    pub edges: usize,
    pub head: Option<String>,
    pub scope_tokens: usize,
    pub scope_issuer: String,
    pub bus_sequence: u64,
    pub local_route: bool,
}

/// Process-wide runtime context. Cloning is cheap: every subsystem is shared.
#[derive(Clone)]
pub struct QatRuntime {
    pub data_dir: PathBuf,
    pub ledger: Arc<Ledger>,
    pub scope: Arc<ScopeEngine>,
    pub router: Arc<HybridRouter>,
    pub bus: Arc<LocalBus>,
}

impl QatRuntime {
    /// Open (or initialize) all persistent subsystems under `data_dir`.
    pub fn open(data_dir: impl AsRef<Path>) -> QatResult<Self> {
        let data_dir = data_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&data_dir)?;
        let ledger = Arc::new(Ledger::open(data_dir.join("ledger.db"))?);
        let scope = Arc::new(ScopeEngine::open(
            data_dir.join("keys"),
            data_dir.join("scopes"),
        )?);

        let mut config = RouterConfig::from_env();
        let default_models = data_dir.join("models");
        if config.local_model_dir.as_os_str().is_empty() {
            config.local_model_dir = default_models;
        }
        let router = Arc::new(HybridRouter::new(config)?);
        let bus = Arc::new(LocalBus::new(2048));

        Ok(Self {
            data_dir,
            ledger,
            scope,
            router,
            bus,
        })
    }

    /// Open the runtime rooted at [`data_dir`].
    pub fn open_default() -> QatResult<Self> {
        Self::open(data_dir())
    }

    /// Authorize an action against the default-deny capability engine.
    pub fn authorize(
        &self,
        operation: impl Into<String>,
        target: ScopeTarget,
    ) -> Result<Authorization, ScopeDenied> {
        self.scope.authorize(ActionRequest {
            operation: operation.into(),
            target,
        })
    }

    /// Publish a typed telemetry frame onto the local rkyv broadcast bus.
    pub fn record_event<T: Serialize>(&self, topic: &str, payload: &T) -> Result<u64, MeshError> {
        let bytes = serde_json::to_vec(payload)
            .map_err(|error| MeshError::InvalidFrame(error.to_string()))?;
        self.bus.publish(topic, &bytes)
    }

    /// Append a node while preserving the caller's evidence class.
    pub fn append_node(&self, draft: NodeDraft) -> QatResult<qat_ledger::LedgerNode> {
        Ok(self.ledger.append_node(draft)?)
    }

    /// Snapshot of subsystem health for HUD and CLI diagnostics.
    pub fn stats(&self) -> QatResult<RuntimeStats> {
        let snapshot = self.ledger.checkout("")?;
        let token_count = self.scope.tokens()?.len();
        let decision = self.router.route();
        Ok(RuntimeStats {
            ledger_records: snapshot.records.len(),
            nodes: snapshot.nodes.len(),
            edges: snapshot.edges.len(),
            head: if snapshot.head.is_empty() {
                None
            } else {
                Some(snapshot.head)
            },
            scope_tokens: token_count,
            scope_issuer: self.scope.public_key_hex(),
            bus_sequence: self.bus.next_sequence(),
            local_route: matches!(decision, qat_router::RouteDecision::Local { .. }),
        })
    }

    /// Node-kind census from the current deterministic ledger state.
    pub fn node_census(&self) -> QatResult<std::collections::BTreeMap<String, usize>> {
        let snapshot = self.ledger.checkout("")?;
        let mut counts = std::collections::BTreeMap::new();
        for node in snapshot.nodes.values() {
            let key = format!("{:?}", node.kind);
            *counts.entry(key).or_insert(0) += 1;
        }
        Ok(counts)
    }

    /// Count nodes of one kind in the current ledger head.
    pub fn count_kind(&self, kind: NodeKind) -> QatResult<usize> {
        let snapshot = self.ledger.checkout("")?;
        Ok(snapshot
            .nodes
            .values()
            .filter(|node| node.kind == kind)
            .count())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qat_ledger::{EvidenceClass, NodeDraft};
    use qat_scope::{MintRequest, ScopeTarget};
    use std::collections::BTreeMap;

    fn draft(label: &str) -> NodeDraft {
        let mut attributes = BTreeMap::new();
        attributes.insert("source".to_string(), serde_json::json!("core-test"));
        NodeDraft {
            kind: NodeKind::Host,
            label: label.to_string(),
            attributes,
            evidence: EvidenceClass::Observed,
            parents: Vec::new(),
            created_at_us: None,
        }
    }

    #[test]
    fn runtime_binds_ledger_scope_bus_and_router() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::env::set_var("QAT_FORCE_LOCAL", "1");
        let runtime = QatRuntime::open(dir.path()).expect("runtime opens");
        let node = runtime.append_node(draft("workstation")).expect("append");
        assert_eq!(node.kind, NodeKind::Host);
        let stats = runtime.stats().expect("stats");
        assert_eq!(stats.nodes, 1);
        assert!(stats.local_route);

        let denied = runtime.authorize("recon", ScopeTarget::Domain("localhost".to_string()));
        assert!(denied.is_err(), "default deny must hold with no tokens");

        let token = runtime
            .scope
            .mint(MintRequest {
                subject: "test".to_string(),
                cidrs: vec!["127.0.0.1/32".to_string()],
                domains: vec!["localhost".to_string()],
                processes: Vec::new(),
                binary_sha256: Vec::new(),
                operations: vec!["recon".to_string()],
                ttl_secs: 3600,
            })
            .expect("mint");
        assert!(!token.id.is_empty());
        let allowed = runtime
            .authorize("recon", ScopeTarget::Domain("localhost".to_string()))
            .expect("allow");
        assert_eq!(allowed.operation, "recon");

        let mut subscriber = runtime.bus.subscribe();
        let seq = runtime
            .record_event("hud/telemetry", &serde_json::json!({"cpu": 0.25}))
            .expect("record event");
        assert!(seq >= 1);
        let raw = subscriber.try_recv().expect("broadcast received");
        let frame = qat_mesh::decode_frame(&raw).expect("frame decodes");
        assert_eq!(frame.topic, "hud/telemetry");

        let sim = runtime
            .router
            .embed("sovereign cybernetics")
            .expect("embed");
        assert_eq!(sim.len(), 384);
        assert!(sim.iter().all(|value| value.is_finite()));
        let norm: f32 = sim.iter().map(|value| value * value).sum::<f32>().sqrt();
        assert!((norm - 1.0).abs() < 0.01);
        std::env::remove_var("QAT_FORCE_LOCAL");
    }
}
