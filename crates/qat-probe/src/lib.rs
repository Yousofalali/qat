//! # QAT Probe — deterministic MCP proof-of-finding engine
//!
//! `qat-probe` is an authorized, local, deterministic harness that probes one
//! explicitly named stdio MCP target and emits a minimized, redacted
//! Proof-of-Finding (PoF) plus a signed Sijill `.qat-proof`.
//!
//! Core properties:
//!
//! * **No model in the verdict path.** O2 findings fire only when a per-run
//!   restricted canary nonce appears in a response; O1 findings fire only when
//!   a response has a specific success shape a cited protocol invariant
//!   forbids. Timeouts and closes are inconclusive, never findings.
//! * **Controls.** The benign read control must pass before an O2 finding is
//!   confirmed; a negative control checks that a missing in-root path does not
//!   return the restricted canary.
//! * **Seedable and reproducible.** A versioned corpus is ordered by the seed;
//!   the seed does not select a subset or alter an oracle rule. The per-run
//!   canary nonce is random and independent of the seed.
//! * **Evidence-first.** The PoF payload digest is sealed in a signed
//!   `qat-probe.seal/1` ledger node; findings are `qat-probe.finding/1` nodes;
//!   raw observations are `qat-probe.observation/1` nodes; the `.qat-proof` is
//!   an ordinary QAT Sijill bundle. Raw canaries and paths live only in the
//!   restricted evidence file.
//! * **Honest confinement.** `--confine auto|required|off` maps to
//!   qat-sandbox; the PoF records exactly what qat-sandbox reported. An
//!   unconfined run is never presented as confined, and `required` fails
//!   closed before the target starts when no backend is available.
//!
//! ## What QAT Probe is not
//!
//! It is not a CNA, does not assign CVE IDs or severity, is not a complete
//! scanner, is not a sandbox or a guarantee of safety, does not prove absence
//! of vulnerabilities, and does not cover MCP 2026-07-28, HTTP, OAuth, tasks,
//! skills, events, or apps. The binary is intended for targets the operator
//! owns or is explicitly authorized to test. Every run carries explicit
//! non-claims in `pof.json` and in the signed ledger.
//!
//! ## Quick start
//!
//! ```text
//! qat-probe demo
//! qat-probe run --target "qat-probe-fixture --mode vulnerable --root <ws>/public" --workspace <ws> --confine off --out <out> --home <home> --json
//! qat-probe verify --pof <out>/<run>/pof.json --proof <out>/<run>/proof.qat-proof --public-key <key>
//! ```
//!
//! See `docs/PROBE.md` for the full model, limitations, and verification notes.

#![forbid(unsafe_code)]

pub mod command;
pub mod corpus;
pub mod demo;
pub mod fixture;
pub mod mcp;
pub mod oracle;
pub mod pof;
pub mod run;
pub mod util;
pub mod verify;

pub use demo::{run_demo, DemoOptions, DemoReport};
pub use mcp::ConfineMode;
pub use run::{run_probe, RunRequest, RunResult, RunSummary};
