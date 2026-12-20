# zword — RE/Forge triage

- **Raw:** `raw/zword` (3,565 files, ~125 MB)
- **Verdict:** primary `qat-re` engine. High reuse, Apache-2.0, Rust-native, already MCP-shaped.
- **Purpose:** whole-binary reverse-engineering engine for agents: content-addressed import, function discovery, multi-ISA lifting to IR, SSA, C-like pseudocode with byte/address provenance, durable whole-binary sweeps, one-call MCP/CLI, emulation, patch-diffing and binary patching.
- **Languages/build:** Rust 2024 edition, MSRV 1.98 (`Cargo.toml:4,7`); binaries `zword` + `zword-mcp` (+ optional Tauri desktop under `gui/`). `cargo build`, `cargo test`; `mimalloc` and `bench-switches` are off by default (`Cargo.toml:23-32`). Docs: `docs/install.md`, `docs/cli-reference.md`.
- **License:** Apache-2.0 (`LICENSE`, `Cargo.toml:13`). Third-party crates keep their own terms; release archives include `THIRD-PARTY-NOTICES.txt` (`README.md:249-251`). No root NOTICE file in this checkout.

## Top 8 reusable assets

1. **IR → SSA → structured-pseudocode decompiler with per-token provenance.**
   `src/ir.rs:82` (`IR_SCHEMA_VERSION`), `src/ssa.rs:22` (`SSA_SCHEMA_VERSION`), `src/ssa.rs:150` (`FunctionSsa`), `src/ssa.rs:161` (`build_ssa`), `src/decompile.rs:182` (`DECOMPILATION_SCHEMA_VERSION`), `src/decompile.rs:189` (`DecompilationStatus`), `src/decompile.rs:197` (`Decompilation`), `src/decompile.rs:238` (`SourceLine`), `src/decompile.rs:254` (`SourceSpan`), `src/decompile.rs:408` (`render`). Pipeline is specified in `docs/architecture.md:17-19`. Statuses are complete/partial/unsupported/failed; every line can cite instruction bytes/va. Reuse the schemas verbatim for `qat-re::decompile`.

2. **Resumable whole-binary sweep with OS-lock claims, bounded slices, per-candidate result rows.**
   `src/sweep.rs:5578-5586` (claim/publication contract), `src/sweep.rs:4306` (`prepare_sweep`), `src/sweep.rs:5581` (`run_sweep_slice`), `src/sweep.rs:5606` (`SweepRunner`), `src/sweep.rs:4044` (`SweepStatus`), `src/sweep.rs:4054` (`SweepProgress`), `src/sweep.rs:4169` (`SweepResult`), `src/sweep.rs:4189` (`SweepFailureKind`), `src/sweep_results.rs:579` (`BatchRecord for SweepResult`). Multiple processes can claim different candidates; interrupted runs resume; results are immutable once published (`docs/cli-reference.md:73-80`). Reuse as the qat-re sweep/plan model.

3. **Immutable semantic pack store: artifact ID = SHA-256 of the manifest; chunk/page verification; replay without the input.**
   `src/decomp_store.rs:51` (`SEMANTIC_PROFILE`), `src/decomp_store.rs:110` (`SemanticBlob`), `src/decomp_store.rs:293` (`SavedDecompilation`), `src/decomp_store.rs:350` (`SemanticDocument`), `src/decomp_store.rs:395` (`Manifest`), `src/decomp_store.rs:528` (`save_decompilation`), `src/decomp_store.rs:1232` (`cached_decompilation`), `src/semantic_pack.rs:107` (`append_manifest`), `src/semantic_pack.rs:156` (`read_manifest`). Packs are immutable content-addressed records; pinned reads work after restart and from a copy (see architecture notes). This is the model for qat's chain-of-custody artifact IDs.

4. **Content-addressed snapshots + lazy artifact graph for nested containers.**
   `src/store.rs:930` (`Snapshot`), `src/store.rs:1437` (`PinnedInput`), `src/store.rs:1524` (`snapshot_input`), `src/store.rs:1596` (`snapshot_input_under_root`), `src/artifact.rs:53` (`ArtifactKind`), `src/artifact.rs:99` (`ArchiveEntry`), `src/artifact.rs:158` (`ArtifactInfo`), `src/artifact.rs:478` (`MaterializedEntry`), `src/artifact.rs:504` (`ZipMemberSource`). Containers are identified by content, children opened lazily and materialized with origin/source tracking (`docs/architecture.md:15-16`). Reuse the import/snapshot trail for QAT evidence.

5. **Bounded one-call MCP/CLI protocol: stable JSON, pinned IDs, opaque cursors, `next_call`, `busy` retry.**
   `src/onecall.rs:267-278` (budget/page/byte constants: 32 default / 256 max page, 2 s default budget, 600 s max), `src/onecall.rs:312` (`Target`), `src/onecall.rs:433` (`import_path`), `src/onecall.rs:601` (`resolve_cli_target`), `src/bin/zword-mcp.rs:347` (`COMPACT_DIRECT_TOOLS`), `src/bin/zword-mcp.rs:373` (`COMPACT_SUMMARIES`), `docs/agent-workflow.md:1-8` (bounded results, 16 MiB body cap, `busy`/`retry_after_ms`), `docs/agent-workflow.md:83-115` (one-call table), `docs/cli-reference.md:207-248`. Reuse the envelope/paging shape; do not invent new cursor semantics.

6. **Function index + discovery evidence and executable-coverage accounting.**
   `src/function_index.rs:43` (schema), `src/function_index.rs:64` (`function-index-v6`), `src/function_index.rs:295` (`FunctionExtentCoverage`), `src/function_index.rs:391` (`Function`), `src/function_index.rs:476` (`FunctionIndex`), `src/function_index.rs:1652` (`build`), `src/discovery.rs` (discovery heuristics). `function_coverage` separates declared, inferred-only and unattributed executable bytes (`docs/agent-workflow.md:92,115`). Reuse as qat-re's navigation index and honesty gate.

7. **Patch-diff (`bindiff`): position-independent features + scored, margin-gated function pairing.**
   `src/bindiff/mod.rs:47` (`View`: summary/changed/identical/added/removed/unmatched/pair), `src/bindiff/mod.rs:113` (`Request`), `src/bindiff/mod.rs:275` (`diff`), `src/bindiff/matcher.rs:15` (`MIN_SCORE = 450`), `src/bindiff/matcher.rs:17` (`MARGIN = 50`), `src/bindiff/matcher.rs:545` (`run`), `src/bindiff/features.rs:60-72` (evidence flags), `src/bindiff/features.rs:78` (`Hash`). Reuse for qat-re's "what changed between builds" and for qat-forge patch validation.

8. **Bounded function emulator (argument/register/memory model, stubs, hard limits).**
   `src/emulate.rs:39-78` (instruction/depth/written/heap/stack/trace limits), `src/emulate.rs:105` (`Convention`), `src/emulate.rs:161` (`ArgSpec`), `src/emulate.rs:339` (`Stub`), `src/emulate.rs:460` (`Limits`), `src/emulate.rs:556` (`Request`), `src/emulate.rs:870` (`run`), `docs/agent-workflow.md:129-139`. Accepts ints / `hex:` / `str:` / `buf:` args, records writes and return value. Reuse as qat-re's validation executor, not as a security boundary.

**Also in tree (secondary):** patch engine `src/patch.rs:44-54` (limits/format), `:65` (`OpKind`), `:206` (`PatchSet`), `:472` (`OpRequest`), assemblers `src/patch/asm_x86.rs:1045` and `src/patch/asm_a64.rs:1565`; Ghidra/IDA interop `src/interop.rs:59-67,953`; library signatures `src/libsig.rs:252`; byte/instruction search `src/search.rs:853`; xrefs `src/references.rs:455`; source indexing `src/source_index.rs`; PDB/DWARF types `src/types.rs`; debugger client `src/debugger.rs`.

## Integration plan — qat-re

- **D0 — adopt, don't rewrite.** Add `zword` as a workspace path crate (or a `qat-re/zword` vendored subtree) and keep its `src/lib.rs` public modules as the engine. `qat-re` becomes a facade: `qat-re::store`, `::decompile`, `::sweep`, `::index`, `::bindiff`, `::emulate`, `::patch`. Preserve Apache-2.0 headers/NOTICE and record the upstream commit (`build-commit.txt` / `build.rs`).
- **D1 — identity.** Map `store::Snapshot` + `birth` records onto `qat-core::ArtifactId(Sha256)`; reject/repair every artifact whose manifest does not hash to its ID. Attach UTC `observed_at`, tool version (`lib.rs` identity version) and input digest to every response. Never merge LLM inference into the same field as observed bytes.
- **D2 — MCP surface.** Add `qat-re` tools: `re_import`, `re_inspect`, `re_functions`, `re_decompile`, `re_sweep_prepare/run/page/progress`, `re_read_page`, `re_xrefs`, `re_emulate`, `re_diff`, `re_patch_preview`. Use the bounded response contract from asset 5 (opaque `next_offset`/`next_call_target_offset`, pinned `artifact_id`, 32/256 page limits, a busy/retry result). Put `qat-re`'s envelope (`schema`, `ok`, `findings`, `coverage`, `unknowns`) around each result.
- **D3 — pipeline.** `import → inspect → function index → (a) targeted decompile, (b) sweep → results page`. Wire `run_sweep_slice` as a `qat-core` job with a cancel flag and progress stream; store sweep state in the shared store so a restart resumes.
- **D4 — dynamic validation.** Expose `emulate::run` behind `re_emulate` with hard limits from config and `Stub`-based import hooks; return `return_value`, writes, stop reason and trace. Use it to test hypotheses about decompiled logic; never claim equivalence.
- **D5 — patch loop hooks.** Expose `bindiff::diff` for patch review and `patch::PatchSet`/`assemble` for candidate generation; let `qat-forge` call `qat-re` through the same API rather than shelling out to `zword`.
- **D6 — guardrails/tests.** Restrict exposed formats/ISAs to those with passing upstream tests; surface per-function `status` and `coverage` verbatim; `cargo test` for zword modules + `cargo check` across workspace before enabling an MCP tool. Add a no-network/no-shell policy around `debugger` and `patch::write`.

## License / risk notes

- Apache-2.0 is compatible with a private QAT workspace; if QAT is redistributed, ship zword's LICENSE and any third-party notices and mark modified files. Do not remove copyright headers.
- `Cargo.toml` pulls iced-x86, ra_ap_parser/syntax, object, rmcp, wasmparser, etc.; their licenses are permissive but distinct — materialize `THIRD-PARTY-NOTICES.txt` (not present in this raw snapshot) at release time.
- The engine is large (~200k+ LOC). The lowest-risk integration is wrapping the library/CLI, not porting decompiler internals to a new codebase.
