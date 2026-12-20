# qat-forge

Vulnerability discovery, crash triage, harness generation and source patch
synthesis for PROJECT QAT. Everything in this crate is clean-room Rust; the
forge triage notes in `.state/triage/` were used as a design oracle only, with
no third-party source copied.

## Module map

| Module | Responsibility |
|---|---|
| `taint` | Intraprocedural C-like taint auditor: `argv`/`getenv`/`fgets`/`gets`/`scanf`/`recv`/`read`/`fread` sources, assignment propagation, ctype and length sanitizers, `strcpy`/`strcat`/`sprintf`/`memcpy`/`system`/`popen`/`execl` sinks, exact sink line numbers. |
| `triage` | Crash classification (`access_violation`, `stack_overflow`, `abort`, `timeout`, `non_zero_exit`, `unknown`), normalised stack frames, SHA-256 signature, `same_fault` / `dedupe`. |
| `harness` | Deterministic libFuzzer harness (`LLVMFuzzerTestOneInput`) + standalone driver, libFuzzer dictionary text, compiler detection (clang, gcc, MSVC via `vswhere` + `vcvars64.bat`) and compilation. |
| `campaign` | Seeded deterministic mutation campaign (SplitMix64; bit flips, byte replacement, arithmetic, insert/delete, dictionary insert/overwrite, chunk duplication), per-execution timeout, exact crash capture, dedupe and one replay per distinct signature. |
| `patch` | Real line-based [LCS](https://en.wikipedia.org/wiki/Longest_common_subsequence_problem) unified diff (`from_sources` / `render` / `parse` / `apply`), bounded source rewrites, and executed before/after verification with honest `Verified | Failed | Inconclusive` results. |
| `engine` | `ForgeEngine` over `Arc<QatRuntime>`: scope-gated campaigns, ledger records, and the `qat.forge.crash.verified` bus event. |

## Public entry points

```rust
use std::sync::Arc;
use qat_core_lib::QatRuntime;
use qat_forge::{
    CampaignSpec, CrashEvidence, ForgeEngine, TaintAuditor,
};

let runtime = Arc::new(QatRuntime::open(data_dir)?);
let forge = ForgeEngine::new(Arc::clone(&runtime));

// Static audit + Inferred Vulnerability ledger nodes (idempotent).
let taint = forge.audit("src/parser.c")?;

// Pure triage (no capability required, no ledger write).
let signature = forge.triage(CrashEvidence {
    exit_code: Some(134),
    timed_out: false,
    stdout: String::new(),
    stderr: "AddressSanitizer: heap-buffer-overflow\n    #0 0x1 in copy /src/a.c:9:1\n".into(),
    input_sha256: None,
});

// Active fuzzing: requires a `fuzz` capability for Process(file_name) or
// BinarySha256(target sha); default deny.
let campaign = CampaignSpec::for_stdin("tools/fixture.py")
    .with_seeds(vec![b"QAT_PLANTED".to_vec()])
    .with_iterations(64);
let report = forge.run_campaign(&campaign)?;       // deterministic
let recorded = forge.record_crash(&report)?;       // ledger + bus

// Patch proposal + executed verification.
let finding = &taint.findings[0];
let proposal = forge.synthesize_patch(source, finding)?; // strcpy -> snprintf
let verification = forge.verify_patch(&proposal, &plan)?; // Verified only after real runs
forge.record_patch(&proposal, Some(&verification))?;
```

Key types (all reports are `Serialize + Deserialize`):

* `TaintReport { file, sha256, findings, coverage }`,
  `TaintFinding { file, line, source, sink, variable, evidence, severity }`,
  `TaintCoverage { scope, functions_analyzed, lines_scanned, complete, notes }`.
* `CrashSignature { hash, category, summary, frames }`,
  `CrashEvidence { exit_code, timed_out, stdout, stderr, input_sha256 }`.
* `HarnessSpec { target_name, input_mode, max_len, dictionary }`,
  `GeneratedHarness { spec, source, source_sha256, dictionary, target_sources }`,
  `HarnessCompiler::{detect, detect_all, compile, compile_libfuzzer, compile_with_targets, tool_command}`.
* `CampaignSpec { target, input_mode, seeds, iterations, seed, timeout_ms, dictionary }`,
  `CampaignReport { target_sha256, started_at_us, finished_at_us, elapsed_ms,
  iterations_completed, executions, timeouts, unique_crashes, duplicate_crashes,
  corpus_size, crashes, digest, spec }`, `CrashRecord`.
* `PatchProposal { file, original_sha256, original, patched, unified_diff,
  rationale, confidence, preconditions }`, `UnifiedDiff`, `VerifyPlan`,
  `ToolCommand`, `PatchVerification { status, before, after, detail, checks,
  verified_at_us }`, `PatchStatus::{Verified, Failed, Inconclusive}`.
* `ForgeEngine::{new, audit, triage, run_campaign, synthesize_patch,
  verify_patch, record_crash, record_patch, runtime}`;
  `RecordOutcome`, `CrashVerifiedEvent`, `VerifiedCrashRef`.

## Evidence discipline

1. **Static conclusions are `Inferred`.** `ForgeEngine::audit` appends one
   `Vulnerability` node per taint finding with `evidence = Inferred`,
   `coverage_complete = false`, and the source digest. Re-auditing the same
   bytes does not append duplicates.
2. **A crash is `Observed` only after replay.** `CrashRecord::verified` is set
   when a second execution of the exact input produces a signature with the
   same category and top frame. `record_crash` stores verified crashes as
   `Observed`; crashes that did not reproduce are `Inferred` and are excluded
   from the verified event.
3. **The bus topic is a verified-only signal.**
   `qat.forge.crash.verified` carries schema `qat.forge.crash.verified/v1`,
   target hash, report digest, ledger head and one entry per replayed crash
   (`node_id`, `signature_hash`, `category`, `summary`, `input_sha256`,
   `exit_code`, `timed_out`, `evidence_class`).
4. **A patch is `Verified` only after execution.** `verify_patch` applies the
   diff to the original, checks it reproduces `patched`, then runs the
   caller's `VerifyPlan` against both sides (build + reproducer, each under a
   timeout). No `run` command, a baseline that does not crash, or a baseline
   build failure yields `Inconclusive`; an unapplicable diff, a patched build
   failure or a still-crashing patched source yields `Failed`.
5. **Idempotency.** Crash, taint and patch records carry deterministic
   `event_id` attributes; repeated recording returns the existing patch node
   or skips duplicate crashes without appending a second ledger record or bus
   frame.

## Scope

`run_campaign` is an active operation and calls `runtime.authorize("fuzz", …)`
first: a grant for `ScopeTarget::Process(file_name)` or
`ScopeTarget::BinarySha256(sha256(target))` is required. With no token the
call returns `ForgeError::Scope` before any target process starts. Static
audit, triage, diffing and patch synthesis are pure file/compute operations and
need no capability.

## Bounds and caveats

* The taint auditor is deliberately **intraprocedural and heuristic**:
  `TaintCoverage::complete` is always `false`. No preprocessor expansion, no
  interprocedural summaries, struct fields / aliases are approximated by base
  identifier. A ctype whitelist applies only to a simple guarded character
  variable and copies of it (`isdigit((unsigned char)c)`), not to
  `isdigit(s[0])` on a whole string. Length barriers come from enclosing
  `if` guards and early-exit `if` guards (`strlen(src) < sizeof(dst)`,
  `n <= sizeof(dst)`, …). A clean report is not a proof of safety.
* `system`, `popen` and `execl` findings are reported, but
  `PatchSynthesizer::synthesize` returns `ForgeError::UnsupportedPatch` for
  them: no sound generic rewrite exists without an application-specific
  allowlist. The `memcpy` rewrite clamps the length (confidence 0.55) and
  lists truncation and side-effect-freedom as explicit preconditions.
* `UnifiedDiff` preserves the final-newline state through `from_sources`;
  a diff parsed from text has no newline flags and inherits the original
  text's trailing newline.
* A campaign treats any non-zero exit or timeout as a crash; it does not
  know a target's "normal" non-zero exits. Inputs are capped at 4096 bytes,
  source files at 8 MiB, captured output at 256 KiB per stream, and child
  processes are killed when their timeout expires. Replay verification adds
  one execution per distinct crash signature to `executions`.
* The harness forwards bytes to `int target(const uint8_t *data, size_t size)`;
  link the target implementation with `GeneratedHarness::with_target_source`
  or compile it into a libFuzzer binary with `compile_libfuzzer` (clang only).
  Python targets (`.py`) are launched via `QAT_PYTHON`, `python` or `python3`
  and are used by the offline fixture tests.
* `FuzzCampaign::run_with_limits(spec, Some(ms))` stops the mutation loop on
  the wall-clock budget; replay of already-found crashes still runs.

## Tests

`cargo test -p qat-forge` is fully offline. The suite contains 30 unit tests
(taint true/false positives and line accuracy, diff round-trips and rejection,
crash classification/dedupe, harness source shape and determinism, PRNG
determinism, synthesis rewrites), 7 integration tests (default-deny scope then
process/SHA grant, ledger and bus wiring, deterministic Python fixture
campaign, file-arg and timeout capture, compiled harness + dictionary mutation
finding a planted crash, oracle before/after verification, real C
build+reproduce verification), a compiler-matrix test (every compiler that
`detect_all` finds — clang, gcc and MSVC/vcvars on the reference host — builds
a harness and verifies a patch), and one doctest. Compiler-dependent tests
skip cleanly when no compiler is detected; the Python-fixture tests still run.

## Design references (no code copied)

The verification spine (independent replay `same_fault`, named gates,
reportability honesty) follows the FuzzingBrain CRS notes (Apache-2.0) and
the Claude-BugHunter validation/closure discipline (MIT code / CC-BY-4.0
content). The unified-diff and patch-gate ordering follow the public designs
described for the Theori archive (AGPL-3.0), Buttercup (AGPL-3.0-only) and
Atlantis (GPL-3.0); those repositories were treated as reference-only and no
source was copied into this Apache-2.0 crate.
