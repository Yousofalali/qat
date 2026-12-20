//! # qat-strike — PROJECT QAT's scope-gated strike control plane
//!
//! `qat-strike` is a **control plane**, not a merge of offensive products. It
//! contributes six production capabilities, every one gated by the
//! `qat-scope` capability engine and wired to the signed ledger and local bus:
//!
//! * **Recon** — [`ReconEngine::scan_target`] authorizes `recon` before any
//!   activity, expands CIDRs, resolves domains and re-authorizes every
//!   resolved address, then runs bounded TCP, passive-banner and HTTP
//!   (status/server/title) probes against the pinned IP literals only.
//! * **Planning and memory** — [`SwarmPlanner`] derives a deterministic
//!   `recon → binary analysis → fuzz → validation` task DAG from a report, and
//!   [`AgentMemory`] persists a hash-chained append-only JSON log under
//!   `<data_dir>/strike/agent_memory.json`.
//! * **MCP** — [`McpClient`] is a real JSON-RPC 2.0 stdio client (newline
//!   framed, deadline-bounded, paginated `tools/list`, server-request aware).
//!   [`ScopedMcpRouter`] applies catalog facet gating and authorizes
//!   `mcp:<tool>` for the target **before** forwarding anything.
//! * **Operator control** — [`BeaconBroker`] + [`ControlPlane`] implement an
//!   authenticated loopback HTTP register/poll/complete service with random
//!   per-session bearer tokens, expiring leases and an audit trail. It stores
//!   operator-authored work items only: no implant, no code delivery, no
//!   execution path.
//! * **Bilingual red-teaming** — 36 Arabic/English prompt-injection probes and
//!   a deterministic rule-based [`GuardrailPolicy`].
//! * **Engine facade** — [`StrikeEngine`] binds all of the above to
//!   `Arc<QatRuntime>`: `Host`/`Service` nodes are `Observed`; mission and
//!   validation plans are `Inferred` `ExploitChain` nodes; events carry a
//!   SHA-256 digest and UTC timestamp; the `qat.strike.discovery` and
//!   `qat.strike.trap.counter` topics connect recon to counter-recon.
//!
//! ## Quick tour
//!
//! ```no_run
//! use std::sync::Arc;
//! use qat_core_lib::QatRuntime;
//! use qat_core_lib::scope::ScopeTarget;
//! use qat_strike::StrikeEngine;
//!
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! let runtime = Arc::new(QatRuntime::open_default()?);
//! let engine = StrikeEngine::new(runtime)?;
//! // Fails with `StrikeError::ScopeDenied` until a capability is minted.
//! let report = engine.recon(ScopeTarget::Ip("127.0.0.1".parse()?), &[8080]).await?;
//! let record = engine.record_recon(&report)?;
//! let plan = engine.plan_mission(&report)?;
//! let validation = engine.validation_plan(&"ab".repeat(32), ScopeTarget::Ip("127.0.0.1".parse()?))?;
//! let redteam = engine.redteam_suite();
//! println!("{} {} {}", record.report_sha256, plan.tasks.len(), validation.plan_id);
//! println!("recall {}", redteam.recall);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

pub mod catalog;
pub mod control;
pub mod engine;
pub mod error;
pub mod mcp;
pub mod plan;
pub mod recon;
pub mod redteam;
mod util;
pub mod validation;

pub use catalog::{ToolCatalogEntry, ToolFacet, ToolRegistry};
pub use control::{
    AuditEntry, BeaconBroker, CompletionStatus, ControlLimits, ControlPlane, OperatorTask,
    PollResponse, RegisteredSession, Session, TaskCompletion, TaskState, DEFAULT_BIND,
    HTTP_READ_TIMEOUT, MAX_REQUEST_BODY_BYTES, MAX_REQUEST_HEADER_BYTES, MAX_SESSION_TTL_SECS,
    OPERATOR_ACTIONS,
};
pub use engine::{
    DiscoveryEvent, PlanEvent, ReconRecord, RedTeamEvent, RedTeamRecord, StrikeEngine,
    TrapCounterEvent, ValidationEvent, TOPIC_DISCOVERY, TOPIC_PLAN, TOPIC_REDTEAM,
    TOPIC_TRAP_COUNTER, TOPIC_VALIDATION,
};
pub use error::StrikeError;
pub use mcp::{
    McpClient, McpClientConfig, McpContentBlock, McpInitializeResult, McpServerInfo, McpTool,
    McpToolResult, ScopedMcpRouter, MCP_PROTOCOL_VERSION,
};
pub use plan::{
    AgentMemory, MemoryKind, MemoryRecord, MissionPlan, SwarmPlanner, SwarmRole, SwarmTask,
    TaskStatus, MEMORY_FILE_NAME, MEMORY_FORMAT, MEMORY_GENESIS_HASH,
};
pub use recon::{
    extract_title, HostObservation, HostSource, HttpObservation, ReconConfig, ReconEngine,
    ReconReport, ServiceObservation, COMMON_PORTS,
};
pub use redteam::{
    builtin_probes, GuardrailPolicy, GuardrailRule, GuardrailVerdict, Language, LanguageReport,
    Probe, ProbeCategory, ProbeOutcome, RedTeamReport, RedTeamSuite, DEFAULT_BLOCK_THRESHOLD,
};
pub use validation::{normalize_crash_hash, ValidationPlan, ValidationStep, VALIDATION_OPERATION};
