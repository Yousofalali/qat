//! # qat-re — static and dynamic reverse engineering for PROJECT QAT
//!
//! `qat-re` is the evidence-producing RE engine. It wraps the Apache-2.0
//! **zword v0.2.3** decompiler through a bounded CLI process wrapper and returns
//! real typed-C pseudocode, a CFG derived from zword's labels/gotos, and a call
//! graph derived from its call sites. zword's answer statuses are carried
//! through verbatim; nothing is fabricated when a function is missing or a
//! tool is absent.
//!
//! ## Surfaces
//!
//! * [`ArtifactRouter`] — content/extension detection for PE, ELF, Mach-O,
//!   WASM, APK, ASAR, .NET, PCAP, firmware, and Electron artifacts; the leanrea
//!   routing matrix; availability of the nine routing tools; and argv-safe
//!   `run_tool` with per-tool argument allowlists (no shell interpolation).
//!   `run_tool` and [`ReEngine::inspect`] / [`ReEngine::analyze`] authorize
//!   `analyze` against the artifact SHA-256 before any subprocess starts.
//! * [`ZwordAnalyzer`] — locates zword via `QAT_ZWORD_BIN`,
//!   `<exe_dir>/tools/zword.exe`, or the crate-relative `tools/zword.exe`;
//!   runs `inspect`, `decompile`, `import`, `pe-imports`, `symbols`, `callers`
//!   and `callees` against a writable data-dir store with timeouts and output
//!   caps; parses JSON into [`ZwordInspect`] / [`Decompilation`] /
//!   [`CallNeighbors`].
//! * [`Cfg`] / [`CallGraph`] — pure parsers over zword pseudocode.
//! * [`DynamicBridge`] — generated Frida JavaScript plus scope-gated `frida`
//!   and `rizin` execution (`authorize("instrument", ScopeTarget::Process(..))`).
//! * [`ReEngine`] — `inspect` and `analyze`: observed file facts, decompilation,
//!   `Binary` and `Symbol` ledger nodes, and the `qat.re.analyzed` bus event.
//!
//! ## Evidence discipline
//!
//! File bytes, digests, zword image metadata, and imports are recorded on the
//! ledger as `Observed`. Pseudocode, CFG edges, call edges, and confidence are
//! recorded as `Inferred` on the `Symbol` node (zword itself describes
//! pseudocode and boundaries as inferred).
//!
//! ```no_run
//! use std::sync::Arc;
//! use qat_core_lib::QatRuntime;
//! use qat_re::{ArtifactRouter, ReEngine};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let runtime = Arc::new(QatRuntime::open_default()?);
//! let engine = ReEngine::new(runtime);
//! let plan = ArtifactRouter::plan(std::path::Path::new("sample.exe"))?;
//! let report = engine.analyze(std::path::Path::new("sample.exe"), None)?;
//! println!("{} -> {}", plan.kind, report.decompilation.status);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

pub mod artifact;
pub mod cfg;
pub mod dynamic;
pub mod engine;
pub mod error;
pub mod process;
pub mod util;
pub mod zword;

pub use artifact::{
    available_tools, detect_artifact, locate_tool, plan_artifact, validate_rizin_commands,
    validate_tool_args, ArtifactKind, ArtifactPlan, ArtifactRouter, PlanStep, Tool, ToolOutput,
    ToolStatus,
};
pub use cfg::{CallEdge, CallGraph, Cfg, CfgBlock};
pub use dynamic::{script_for, DynamicBridge, DynamicOutput, FridaMode, FridaRequest};
pub use engine::{
    BinaryReport, EventRef, LedgerRefs, ReEngine, ReReport, ANALYZED_TOPIC, BINARY_REPORT_SCHEMA,
    RE_REPORT_SCHEMA,
};
pub use error::ReError;
pub use zword::{
    default_store_dir, locate_zword, CallNeighbors, Decompilation, EntryPoint, ImportListing,
    NeighborCall, SegmentSummary, ZwordAnalyzer, ZwordImport, ZwordInspect,
};
