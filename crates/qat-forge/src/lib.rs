//! # qat-forge — vulnerability discovery, crash triage and patch synthesis
//!
//! `qat-forge` is the QAT engine for the discovery → verification → patch
//! loop. It is a clean-room Rust implementation that takes the verification
//! discipline (not the code) from the forge triage corpus: a finding is only
//! `Observed` when a real execution reproduced it, crashes are deduplicated by
//! their normalised fault identity, length/ctype sanitizers are honoured by
//! the taint auditor, and a patch is `Verified` only when the original source
//! actually crashed and the patched source actually exited cleanly under the
//! same executed reproducer.
//!
//! ## Modules
//!
//! * [`taint`] — intraprocedural C-like taint auditor with line-accurate
//!   findings, `argv`/`getenv`/`fgets`/... sources, propagation,
//!   `isdigit`/length-bound sanitizers and `strcpy`/`system`/... sinks.
//! * [`triage`] — crash classification (access violation, stack overflow,
//!   abort, timeout, non-zero exit, unknown) and normalised
//!   [`triage::CrashSignature`] identity with [`triage::same_fault`].
//! * [`harness`] — deterministic libFuzzer harness generation plus compiler
//!   detection for clang, gcc and MSVC (via `vswhere` + `vcvars64.bat`).
//! * [`campaign`] — deterministic seeded mutation campaign runner with
//!   per-execution timeouts, exact crash capture, dedupe and replay
//!   verification.
//! * [`patch`] — real unified diffs, bounded source rewrites and executed
//!   before/after verification with honest `Verified|Failed|Inconclusive`
//!   statuses.
//! * [`engine`] — [`ForgeEngine`] wiring all of the above to the shared
//!   [`qat_core_lib::QatRuntime`] scope engine, signed ledger and local bus.
//!
//! ## Quick tour
//!
//! ```
//! use qat_forge::{FuzzHarnessGenerator, HarnessSpec, InputMode, TaintAuditor};
//!
//! let source = "void f(char **argv) { char b[8]; strcpy(b, argv[1]); }\n";
//! let report = TaintAuditor::audit_source(source, "mini.c");
//! assert_eq!(report.findings[0].sink, "strcpy");
//! assert_eq!(report.findings[0].line, 1);
//!
//! let harness = FuzzHarnessGenerator::generate(&HarnessSpec {
//!     target_name: "qat_target".to_string(),
//!     input_mode: InputMode::Stdin,
//!     max_len: 1024,
//!     dictionary: vec!["MAGIC".to_string()],
//! })
//! .expect("harness");
//! assert!(harness.source().contains("LLVMFuzzerTestOneInput"));
//! ```
//!
//! ## Evidence discipline
//!
//! * Static taint findings and unverified crashes are `Inferred`.
//! * Crashes replayed with the same fault, and patches proven by executed
//!   before/after checks, are `Observed`.
//! * [`ForgeEngine::record_crash`] publishes `qat.forge.crash.verified` only
//!   for replayed crashes; a crash without a matching replay is recorded for
//!   audit but never announced as verified.
//! * Active fuzzing requires an explicit `fuzz` capability on the target's
//!   process name or binary SHA-256; the default is deny.
//!
//! ## Bounds
//!
//! Source files are capped at 8 MiB, inputs at 4096 bytes, child output at
//! 256 KiB per stream, and every child process runs under a timeout. The
//! taint analysis is explicitly intraprocedural; [`TaintCoverage::complete`]
//! is always `false`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod campaign;
pub mod engine;
pub mod error;
pub mod harness;
pub mod patch;
pub mod taint;
pub mod triage;

mod process;
mod util;

pub use campaign::{CampaignReport, CampaignSpec, CrashRecord, FuzzCampaign};
pub use engine::{
    CrashVerifiedEvent, ForgeEngine, RecordOutcome, VerifiedCrashRef, CRASH_SCHEMA,
    CRASH_VERIFIED_SCHEMA, CRASH_VERIFIED_TOPIC, PATCH_SCHEMA, TAINT_SCHEMA,
};
pub use error::ForgeError;
pub use harness::{
    CompiledHarness, CompilerKind, FuzzHarnessGenerator, GeneratedHarness, HarnessCompiler,
    HarnessSpec, InputMode,
};
pub use patch::{
    DiffHunk, DiffLine, PatchProposal, PatchStatus, PatchSynthesizer, PatchVerification,
    RunOutcome, ToolCommand, UnifiedDiff, VerifyPlan,
};
pub use taint::{Severity, TaintAuditor, TaintCoverage, TaintFinding, TaintReport};
pub use triage::{same_fault, CrashCategory, CrashEvidence, CrashSignature, CrashTriage};
