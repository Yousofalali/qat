# qat-re — static & dynamic reverse engineering for PROJECT QAT

`qat-re` is the evidence-producing RE engine. It wraps the Apache-2.0 **zword
v0.2.3** decompiler at `qat/tools/zword.exe` through a bounded CLI process
wrapper and returns real typed-C pseudocode, a CFG derived from zword's
labels/gotos, and a call graph derived from its call sites. zword's answer
statuses are carried through verbatim; nothing is fabricated.

## Public API (`qat_re`)

| Module | Exports |
| --- | --- |
| `artifact` | `ArtifactKind` (PE, ELF, Mach-O, WASM, APK, ASAR, .NET, PCAP, firmware, Electron, unknown), `Tool` (zword, objdump, jadx, ilspycmd, asar, tshark, binwalk, frida, rizin), `ToolStatus`, `PlanStep`, `ArtifactPlan`, `ToolOutput`, `ArtifactRouter::{detect, plan, available_tools, run_tool}`, `validate_tool_args`, `validate_rizin_commands`, free aliases `detect_artifact`, `plan_artifact`, `available_tools`, `locate_tool` |
| `zword` | `ZwordAnalyzer::{new, with_binary, discover, from_env, inspect, decompile, import_file, pe_imports, import_symbols, callers, callees}`, `ZwordInspect`, `Decompilation`, `CallNeighbors` (+`to_call_graph`), `NeighborCall`, `ImportListing`, `ZwordImport`, `EntryPoint`, `SegmentSummary`, `locate_zword`, `default_store_dir` |
| `cfg` | `Cfg`, `CfgBlock`, `CallGraph`, `CallEdge`; `Cfg::from_pseudocode`, `CallGraph::from_pseudocode` |
| `dynamic` | `FridaMode`, `FridaRequest`, `script_for`, `DynamicBridge::{new, script_for, run_frida, run_rizin}`, `DynamicOutput` |
| `engine` | `ReEngine::{new, with_store_dir, inspect, analyze, zword, dynamic}`, `BinaryReport`, `ReReport`, `LedgerRefs`, `EventRef`, `ANALYZED_TOPIC` |
| `error` | `ReError` (thiserror; `ToolUnavailable { tool, hint }` for absent tools) |

All report types derive `Serialize`/`Deserialize` for FFI. `ReEngine::new` is
infallible; tool discovery happens per call.

### Decompilation shape

`Decompilation` carries the fields in the Wave-1 contract and preserves zword's
answer verbatim:

* `binary_id` — zword `binary_id` (file SHA-256 fallback only if the reply has
  none); `function` / `address` / `artifact_id` / `confidence` are optional.
* `status` — the **top-level** zword answer status (`complete`, `partial`,
  `not_found`, `unsupported`, `failed`, `preparing`, `busy`, ...), untouched.
* `pseudocode`, `artifact_id`, `line_count`, `partial`, `evidence` (assembled
  only from fields zword returned).
* `pseudocode_status` (`decompilation.status`), `ir_status`, `graph_status`,
  `analysis_status`, `graph_artifact_id`, `next_offset`, `message`.
* `cfg: Cfg` and `call_graph: CallGraph`, both derived from the returned
  pseudocode text.

### CFG and call graph conventions

* `CfgBlock { id: usize, label, address, text, successors }`. Labeled zword
  output (`L_<hex>:` / `goto L_<hex>;`, `jump_indirect(...); /* inferred
  destinations: ... */`) becomes one block per label, with goto, inferred
  indirect, and non-terminal fallthrough successors. Structured output without
  labels becomes one block named `entry` whose text is the whole pseudocode.
  `Cfg::entry` is `entry` or the first label.
* `CallGraph { nodes: Vec<String>, edges: Vec<CallEdge> }` with `CallEdge
  { caller, callee, inferred }`. Comments/string literals are stripped; C
  keywords and zword `__`-prefixed intrinsics are excluded. `call(0x...)`
  becomes `sub_<hex>` with `inferred = true`; `call(expr)` becomes
  `indirect(<expr>)` with `inferred = true`; named calls have `inferred =
  false`. The caller is node 0.

### zword integration

Executable lookup order: `QAT_ZWORD_BIN` (authoritative when set; a bad value
is a typed error and never falls back), `<exe_dir>/tools/zword.exe`, ancestor
`tools/` directories, crate-relative `crates/qat-re/../../tools/zword.exe`,
`<cwd>/tools/zword.exe`, then `PATH`. Store: `QAT_RE_ZWORD_STORE`, else
`<qat data dir>/re/zword-store` (`QAT_HOME` aware; `discover()` falls back to a
temp store if the preferred directory cannot be created). Explicit-store
constructors are used by `ReEngine` (`<data_dir>/re/zword-store`) and tests.

Every invocation is `Command::new(program).args(explicit_argv)` — no shell,
stdin null, piped stdout/stderr drained on helper threads with an 8 MiB cap per
stream, 120 s overall decompile deadline (30 s inspect, 60 s import listings),
and the child is killed at the deadline. `decompile` passes `--store`,
`--detail full`, `--max-bytes 524288`, and `--budget-ms` (≤ 20 s per call),
retrying `preparing`/`busy` under the overall deadline and returning the last
verbatim status if the retry budget ends. `inspect` does not accept `--store`
in zword's CLI and is invoked without it.

### Routing and allowlists

`ArtifactRouter::detect` uses content magic first (PE/PE+.NET via the COM
descriptor, ELF, Mach-O incl. fat magic disambiguated from Java class files,
WASM, PCAP/pcapng, ASAR pickle header, ZIP central-directory Android markers,
firmware magics, Electron launcher/`resources/app.asar` layout) with extension
fallbacks. `plan` emits the ordered leanrea matrix:

| Kind | Planned tools |
| --- | --- |
| PE / ELF / Mach-O | zword, objdump, rizin |
| WASM | zword, binwalk |
| APK | jadx, zword, rizin |
| ASAR | asar, binwalk |
| .NET | ilspycmd, zword, objdump |
| PCAP | tshark, binwalk |
| firmware | binwalk, zword, objdump |
| Electron | asar, zword, binwalk |
| unknown | binwalk, zword, objdump |

`run_tool` validates arguments and the path **before** spawning, copies the
input to a private snapshot, then calls
`runtime.authorize("analyze", ScopeTarget::BinarySha256(<snapshot sha256>))`.
The tool opens that snapshot, not the original path. Default-deny returns
`ReError::ScopeDenied` and no subprocess starts. Per-tool
allowlists reject non-read-only/dangerous switches (`binwalk -e`, `tshark -X`,
rizin `!`, redirects, `e cmd.*`, unknown flags), option-looking values, and
control characters. The input path is made absolute and must be a regular
file. Missing tools return `ReError::ToolUnavailable { tool, hint }` where
`hint` is the installer guidance. `ToolOutput.command` records the exact
program + argv that was executed.

### Dynamic bridges

`FridaRequest { module, function, address, mode }` produces real Frida
JavaScript (`Interceptor.attach`, `Module.findExportByName`,
`DebugSymbol.fromName`, `Process.findModuleByName`, `send` + `console.log`)
for trace and intercept modes. `DynamicBridge::run_frida(pid_or_path, script,
timeout)` writes the script under `<data_dir>/re/scripts`, invokes `frida -p
<pid>` or `frida -f <path>` with `-l`, and removes the file. `run_rizin(path,
commands, timeout)` invokes `rizin -q -e scr.color=false -c <cmd>... <path>`.
Both call `runtime.authorize("instrument", ScopeTarget::Process(<name>))`
(numeric pid for a pid target, executable file name for a path) before tool
lookup; default-deny returns `ReError::ScopeDenied`. Rizin command strings are
read-only-allowlisted and reject shell/metaprogramming characters.

### Evidence and ledger

`ReEngine::inspect` streams SHA-256, gets size/kind, authorizes
`analyze` against that digest, then runs zword `inspect`,
then imports native files (`zword import`) and pages up to 48 PE imports
(`pe-imports`) or ELF/Mach-O import symbols (`symbols --view imports`),
recording truncation. `ReEngine::analyze` calls inspect + decompile and:

* appends `NodeKind::Binary` (`EvidenceClass::Observed`) with digest, paths,
  kind, format/architecture, entries, segments, imports, zword ids and
  evidence string;
* appends `NodeKind::Symbol` (`EvidenceClass::Inferred`, parent = Binary node)
  with function/address, verbatim statuses, artifact pins, line count,
  confidence, pseudocode SHA-256, CFG block count, call-edge count/nodes;
* publishes `qat.re.analyzed` (`schema: qat.re.analyzed.v1`) on the runtime
  bus with both node ids, artifact id, status, partial flag, ledger head.

## Verification evidence (Windows, 2026-12-20 UTC)

* `qat/tools/zword.exe --version` → `zword 0.2.3 (commit 1d2f55fbc66b,
  x86_64-pc-windows-msvc)`; binary SHA-256
  `b6b1582389e1e6fb6904d81368ebaaeb475288f20e1cc71df843b603d30854e0`;
  `tools/zword.BUILD_COMMIT.txt` = `1d2f55fbc66bf86f6896452122d0f94e26955190`;
  `tools/zword.LICENSE` is the Apache-2.0 licence.
* `cargo test -p qat-re` → **25 passed, 0 failed**: 1 unit, 6 allowlist, 6 CFG,
  2 dynamic, 6 router, 3 real zword integration, 1 doctest.
* Real integration (`tests/zword_integration.rs`, on
  `std::env::current_exe()`): `inspect` → `format=pe`, `arch=x86_64`,
  `entries=4`, `segments=6`; `decompile --entry` → `status=partial`,
  `line_count=5`, `cfg_blocks=1`, `call_edges=0`, non-empty pseudocode,
  `binary_id == SHA-256(current_exe)`, `artifact_id =
  69fe1f1059c2b7f93381a1771a47b1ae294f5df15ad3baa4ae17efb3018c666d` (this id
  changes with the rebuilt test exe; the test always recomputes the digest).
  `callers` → `status=partial, rows=0`; `callees` → `status=partial, rows=2`.
* `ReEngine::analyze` on the same exe → imports `48` (`truncated=true`),
  one `Binary` node (`Observed`) and one `Symbol` node (`Inferred`, parent id
  checked), ledger `verify().valid == true`, ledger head matches report, and
  the `qat.re.analyzed` mesh frame decodes with matching digest/node ids.
* Generated Frida JS is validated with `node --check` when Node.js is present.
* `cargo clippy -p qat-re --all-targets` has no qat-re warnings; `cargo fmt -p
  qat-re` applied.

Run the real test without a skip switch; `QAT_SKIP_ZWORD_TESTS=1` is the only
skip. Without zword and without that variable the integration test fails with
the locator error. To exercise without a host `PATH`, the built binary is found
crate-relatively.

## Caveats

* On this host only zword is installed. objdump/jadx/ilspycmd/asar/tshark/
  binwalk/frida/rizin routing, allowlists and typed absence are tested; their
  actual external invocation is not exercised here (Frida/rizin bridges are
  exercised through scope denial, allowlist rejection and typed
  `ToolUnavailable`).
* zword's `--entry` answer for the Rust test executable is `partial` with a
  short entry stub (5 lines). This is zword's own coverage statement and is
  preserved; a larger real function can be requested by name/address.
* zword is consumed as an external v0.2.3 binary (not linked as a library), so
  the runtime needs `tools/zword.exe` (or `QAT_ZWORD_BIN`) and a writable
  store. On Windows zword creates a private-ACL store; a fresh directory is
  required (zword refuses unsafe pre-existing stores itself).
* `.NET` is a PE with a non-empty COM descriptor; Electron detection is the
  `resources/app.asar` layout/`app.asar` string heuristic; ASAR is the Chromium
  pickle header. Unknown ZIPs (e.g. plain JARs) are `Unknown`.
* CFG fallthrough/terminal classification is a documented heuristic over
  printed C; structured output without labels is intentionally a single
  `entry` block. Call graph excludes `__` intrinsics and does not resolve
  function-pointer targets beyond zword's `call(...)` text.
* `ReEngine::inspect` requires zword (returns `ToolUnavailable` when absent);
  only routing (`ArtifactRouter`) works without it.
* Cargo added qat-re's workspace dependency edges to `Cargo.lock` (chrono,
  hex, qat-core, qat-ledger, qat-scope, serde, serde_json, sha2, tempfile,
  thiserror); no new third-party crates were introduced.
