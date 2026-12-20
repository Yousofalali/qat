# binary-mcp — HUD triage

**Triaged:** 2026-12-20 (UTC) · **Repo root read:** `raw/binary-mcp/` (not nested) · **Verdict:** the best **MCP-server engineering** and **debugger-protocol reference** in the set (167 tools, tool catalog/tags, cross-process jobs, fail-closed command allowlists, output budgets, untrusted-content envelopes). It is **Python + C++**, not Rust; direct reuse means running it as an MCP server, while its patterns are what QAT should port.

## 1. Purpose

An MCP server for reverse engineering that gives an AI assistant 167 tools across Ghidra (headless static analysis), x64dbg (live user-mode debugging), WinDbg/KD (kernel debugging and crash dumps), ILSpyCmd (.NET) and pefile/triage (README:7-20). One server process per connected client; MCP over stdio by default, optional remote HTTP transport; engines sit behind guards, sessions, jobs and a shared cache (README:22-26; `docs/security.md:1-45`). Also contains the `binary-mcp` x64dbg plugin/server C++ source and Ghidra Jython scripts.

## 2. Languages, build, verification

- **Python ≥3.12**, FastMCP 4.x / `mcp[cli]` 2-3, `pefile`, `pyelftools`, `requests`, `capstone`, `asn1crypto` (`pyproject.toml:9-18`); WinDbg extra `pybag>=2.2.16` on win32 (`:30-32`); dev `pytest`, `ruff` (`:43-48`). Server entry `python -m src.server` (README:48-54); `uv sync --extra dev`, `uv run pytest`, `uv run ruff check` (README:90-94).
- **C++** x64dbg plugin/server with CMake (`src/engines/dynamic/x64dbg/plugin/CMakeLists.txt`; server in `src/engines/dynamic/x64dbg/server/main.cpp`, Schannel TLS); Windows-only runtime.
- **Ghidra** headless + Python-2.7 Jython scripts (`src/engines/static/ghidra/scripts/`); **ILSpyCmd** for .NET; PowerShell/Python installers (`install.ps1`, `install.py`).
- Tests: 75 `test_*.py` files under `tests/`, including doc-accuracy pinning (`tests/test_docs_accuracy.py`), allowlist suites (`tests/test_windbg_allowlist.py`, `tests/test_x64dbg_command_gate.py`), jobs, confinement, installer integrity.
- No Rust; host-dependent tool registration hides WinDbg tools off Windows and hides `windbg_execute_command` unless `BINARY_MCP_ENABLE_RAW_WINDBG=1` (`src/server.py:7081-7111`).

## 3. Top 8 reusable artefacts

### 1. MCP server assembly + machine-readable tool catalog (categories/facets)

`src/server.py:198` `FastMCP("binary-mcp", instructions=SERVER_INSTRUCTIONS)`; `:7067-7207` `register_all_tools()` (idempotent; host-gated WinDbg registration at `:7104-7111`; catalog tagging at `:7177-7186`; schema shaping + middleware at `:7188-7201`). `src/tool_catalog.py:37-83` 15 categories (`decompile`, `review`, `analysis-run`, `census`, `detection`, `triage`, `annotation`, `coverage`, `session`, `reporting`, `jobs`, `admin`, `threat-intel`, `reference`, `debugger`) and `:85-110` 4 facets (`code-output`, `pseudocode-derived`, `runs-engine`, `network`); `:131-286` full roster catalog; `:288-314` `classify`/`apply_catalog` (unknown → `category:uncategorized` so a guard fails closed); `:317-337` `build_manifest`; `:344-352` `python -m src.tool_catalog` → `docs/tool-catalog.json`.
→ QAT's MCP router should expose the same tag manifest: consumers (HUD policy, qat-rsi, sandbox) gate on **facets**, not names. Copy the manifest idea and the "unclassified = fail closed" rule.

### 2. Grouped tool surface with `op` dispatch and generated docs

`src/tools/dynamic_tools.py:852-948` — `_UNSET` sentinel, `_op_params`, `build_op_catalog` generates the operation table from the implementation signatures, and `dispatch_op` (a) rejects unknown `op` with a "Did you mean" hint, (b) rejects unexpected arguments, (c) reports missing required arguments with the operation name. `:10119-10139` design comment ("159 tools is well past the point where a model can pick reliably") + `ops` dict; `:10320-10799` 16 `@app.tool` grouped tools (`x64dbg_session`, `_state`, `_execution`, `_breakpoint`, `_memory`, `_context`, `_thread`, `_module`, `_disasm`, `_search`, `_trace`, `_analyze`, `_annotate`, `_symbols`, `_hooks`, `_types`), each taking `op` + the union of operation arguments; `_OP_REGISTRY` at `:10816-10822`.
→ A compact model-facing surface for QAT's qat-re and debugger tools: one tool per domain, auto-generated op catalog, strict argument checking. Avoids hundreds of top-level tools.

### 3. File-backed cross-process job registry (long work outliving an MCP call)

`src/engines/jobs.py:1-62` problem statement (stdio = one process per client; six agents duplicate Ghidra; pids are recyclable); `:81-114` states (`running/succeeded/failed/cancelled/orphaned`), `HEARTBEAT_INTERVAL_SECONDS=15`, `STALE_AFTER_SECONDS=120`, strict `job_id` regex `^[0-9a-f]{1,64}$`; `:286-315` `JobRegistry`; `:645-735` `submit` (attach to existing key or start a thread); `:801-867` run + heartbeat; `:889-921` `cancel`; `:923-947` `sweep`; `:948-960` `list_jobs`; `:268-284` error formatter hook. `src/server.py:1680-1702` `_inline_deadline()` default 25 s via `BINARY_MCP_INLINE_DEADLINE`; `_run_or_degrade` `:1705+`; job MCP tools `src/tools/job_tools.py:46+` (`job_status`, `job_result`, `job_list`, `job_cancel`); design doc `docs/jobs.md`.
→ Port to a QAT `qat-runtime::jobs` crate: attach-by-key, heartbeat, identity-checked reaping, file-backed results. Essential for Ghidra/fuzz/KD work and for HUD job progress.

### 4. Fail-closed debugger command gates (two layers)

`src/engines/dynamic/windbg/allowlist.py:1-80` docstring (allowlist, not denylist; depth caps); `:94-184` allowlist tokens/patterns; `:203-340` string carriers + argument-form denials; `:342-455` `parse_compound` (splits on every WinDbg separator, respects quotes/braces); `:477-548` structural checks; `:658-748` `validate_command()` returning `(bool, reason)`; `docs/security.md:33-45`. x64dbg Python-side gate at `src/engines/dynamic/x64dbg/bridge.py:2615-2735` (`_validate_command` `:2672`, `execute_command` `:2713`); a second authoritative allowlist lives in `src/engines/dynamic/x64dbg/plugin/plugin.cpp` (`docs/security.md:24-31`); raw WinDbg command tool disabled unless the env flag is set (`src/server.py:7081-7083`, `src/tools/windbg_tools.py`).
→ Port `validate_command` shape into QAT (`qat-re::gate`): token allowlist + argument-form denials + recursion into carriers + fail closed on unknown. Also keep an env kill switch and a never-default raw-command tool.

### 5. WinDbg bridge + kernel workflow data model

`src/engines/dynamic/windbg/bridge.py:223+` `WinDbgBridge` (Pybag/dbgeng): connect_net/serial/pipe/local, dump open, execution control, registers/memory, `get_driver_object` `:1248`, `get_device_object` `:1262`, `analyze_pool` `:1269`, `analyze_crash` `:1276`, `decode_ioctl` `:1282`, loaded drivers/processes; `src/engines/dynamic/windbg/kernel_types.py:12-111` `WinDbgMode`, `DriverObject` (device_objects, dispatch_table, start/size), `DeviceObject`, `IOCTLCode`, `PoolAllocation`, `CrashAnalysis`, `IRP`; `src/engines/dynamic/windbg/commands.py:16-45` 28-slot IRP major table; `:129-173` `analyze_driver`; `:175-202` IOCTL handlers; `:204-265` `get_driver_vulnerability_surface`; `:269-316` `analyze_crash_dump`; `:320-373` dispatch-table hook diff. 33 `windbg_*` tools in `src/tools/windbg_tools.py`; design doc `docs/windbg-kernel-debugging.md`.
→ QAT's kernel lane can adopt these data shapes (and the IRP dispatch analysis) directly; initially it can call this server instead of reimplementing dbgeng bindings.

### 6. x64dbg external-process architecture + named-pipe protocol

`docs/x64dbg-architecture.md:7-54` — loader-lock-safe split: tiny plugin DLL in x64dbg (pipe server) ↔ isolated HTTP server process ↔ MCP; `:132-174` protocol table. `src/engines/dynamic/x64dbg/pipe_protocol.h:10-51` — pipe `\\.\pipe\x64dbg_mcp`; **`[u32 length][JSON]`**, max 1 MiB; `RequestType { GET_STATE=1, EXECUTE_COMMAND=2, READ_MEMORY=3, WRITE_MEMORY=4, GET_REGISTERS=5, SET_BREAKPOINT=6, PING=99, SHUTDOWN=100 }`, `Status { SUCCESS=0, FAILED=1, NOT_DEBUGGING=2, INVALID_REQUEST=3 }`; request `{type,data}` / response `{status,data}`. Listener policy in `src/engines/dynamic/x64dbg/server/listener_policy.h` (refuses wildcard binds / non-loopback without TLS; Schannel `src/engines/dynamic/x64dbg/server/schannel_tls.h`; allow-list clients); `docs/x64dbg-architecture.md:93-130`.
→ Blueprint for QAT's debugger bridge process split and a simple length-prefixed wire (very close to DeskDive's IPC framing; unify on one framing helper in QAT).

### 7. Unified analysis session + coverage ledger

`src/engines/session/unified_session.py:83-138` `AnalysisType {static,dynamic,kernel,mixed}`, `UnifiedSessionManager`, 1 h resume window; `:229-331` `ensure_session`/`start_session`/`_resume_session`; `:362-416` `log_tool_call` (sanitised args, tool output kept); `:431-510` save; `:556-632` section reads; `:633-728` find/list; `:760-788` end. `src/engines/static/ghidra/coverage_store.py:325-503` `compute_scope` (denominator), `:515-...` `CoverageStore`, `:794+` `index`, `:1041` `counts`; coverage MCP tools `src/tools/coverage_tools.py`; doc `docs/coverage.md`; cache reuse decision in `src/server.py:824-928` (`_acceptable_cached_context`, `_project_reuse_decision`, `get_analysis_context`). Analysis artifacts: `src/engines/static/ghidra/project_cache.py`.
→ Port the "session = hash + timeline + sections" and "coverage denominator + worklist" ideas. For QAT this becomes the `qat-re` evidence ledger and the HUD/provenance view; coverage accounting also fits the "no claim without evidence" doctrine.

### 8. Model-facing safety layer: untrusted envelope, output budget, path confinement, structured errors

`src/utils/formatters.py:41-135` sentinels `⟦ ⟧`, terminator escaping, `:210-317` `neutralise_untrusted_delimiters` + `wrap_untrusted` (sample text is inert; closing text cannot be spoofed); `src/utils/output_budget.py:30-69` `cap_output()` (24,000-char budget, notice at top, line-boundary cut, keeps envelope closed), `:72-113` FastMCP middleware applied only to `code-output` tools (fixed list from `tool_catalog`); `src/utils/security.py:266-298` `SecurityError`/`PathTraversalError`/`HardLinkError`/`FileSizeError`, `:393` `sanitize_binary_path`, `:722` `sanitize_output_path`, `:925` `validate_state_id` (rejects path traversal in ids); `src/utils/structured_errors.py:22-92` error-code enum, `:94+` `StructuredError` with suggestions; policy: `docs/security.md:96-159` (quarantine allow-list default, symlink/hard-link handling, crash dumps excluded).
→ QAT's MCP output layer should reuse all four: untrusted text can never close its envelope, truncation is explicit and top-anchored, artifact paths are confined, errors are structured. Also tag `code-output`-like facets.

## 4. Runner-ups worth a second look

- `src/utils/pdb_fetcher.py` — symbol-server fetching with `BINARY_MCP_AUTO_PDB` policy (`docs/security.md:176+`).
- `src/engines/static/ghidra/runner.py`, `src/engines/static/ghidra/scripts/core_analysis.py`, `src/engines/static/ghidra/project_cache.py` — Ghidra invocation, cache, project reuse.
- `src/server.py:928-1640` — the whole analysis-context/cache merge path (delta runs, locks, manifests).
- `src/engines/dynamic/windbg/output_parser.py`, `src/engines/dynamic/windbg/session_state.py`, `src/engines/dynamic/windbg/error_logger.py` — parser and structured error plumbing.
- `docs/remote-access.md` + `src/utils/remote.py` — optional remote MCP transport and its gate.
- `install.ps1` / `install.py` — supply-chain verification (pinned hashes; `tests/test_installer_integrity.py`).

## 5. Licensing note

- **Apache License 2.0** (`LICENSE:1-4`; README:99-101). No `NOTICE` file at repo root (checked) — preserve the licence text and add attribution in QAT's own NOTICE.
- Dependencies: `mcp`, `fastmcp`, `pefile`, `pyelftools`, `capstone`, `asn1crypto`, `requests` (permissive); optional `pybag` (Windows only); ILSpyCmd and Ghidra are separate upstream installs fetched by the installer — their own licences (Apache-2.0 / MIT etc.) apply when distributed.
- The x64dbg plugin includes third-party/public code per its own headers; no copyleft was identified in the inspected files, but the plugin/server should be reviewed before redistributing.

## 6. Integration plan — QAT Flutter HUD / Rust engine

**Near-term (recommended): wrap, don't port.** QAT's MCP router may spawn `binary-mcp` as a stdio MCP server (`python -m src.server`, after `uv sync --extra dev`) on Windows hosts that have Ghidra/x64dbg/WinDbg. QAT then reuses all 167 tools immediately and keeps the Rust engine small. Do not add this as a hard dependency of the HUD.

**Port (high-leverage patterns, Rust):**
1. `qat-runtime::jobs` — from `src/engines/jobs.py`: attach-by-key, heartbeat, `sweep`, identity-checked kill, file result. Expose job state to the HUD as `JobView { job_id, kind, state, progress, started_at, finished_at, result_digest }`; add `job_list`/`job_result`/`job_cancel` MCP tools.
2. `qat-mcp::catalog` — category/facet tags from `src/tool_catalog.py`; `code-output` facet gates output budgeting; unclassified tools fail closed.
3. `qat-re::gate` — port `windbg/allowlist.py::validate_command` semantics; keep `windbg_execute_command` disabled by env default and ensure both QAT-side and debugger-plugin-side gates agree.
4. `qat-mcp::render` — port `wrap_untrusted`, `cap_output` (24k default, top notice, closed envelopes), structured errors; apply only to output-facing tools.
5. `qat-engine` evidence — adopt session/hash/timeline + coverage denominator ideas for chain-of-custody. Every job result gets sha256 + UTC timestamp; HUD shows job progress and links to the artifact, not raw attacker text.

**HUD/Flutter:** add a "Jobs" rail fed by `job_list`/`job_status` (state chips: running/succeeded/failed/cancelled/orphaned, progress text), a "Debug" panel showing `WinDbgMode` / debugger state from the 33 `windbg_*` tools, and a session/coverage summary. Keep all debugger output inside the untrusted envelope styling and the 24k budget.

**Do not copy:** `src/server.py` (308 KB), Ghidra Jython scripts (Python 2.7), the full Ghidra cache/merge machinery, the download/install scripts, and the Python provider bridges — too much for the HUD; QAT's re engine can own them separately.
