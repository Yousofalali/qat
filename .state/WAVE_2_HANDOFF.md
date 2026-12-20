# WAVE 2 HANDOFF — Five engines and closed-loop cybernetics

**Status:** engines implemented; workspace test gate green (`492 passed / 0 failed`).
**Evidence:** `.state/evidence/wave2-workspace-tests.log`, `.state/evidence/wave1-workspace-check.log`,
`.state/evidence/wave2-cybernetics-first.log`, `.state/evidence/wave2-ledger-cybernetics-retest.log`.
`pytest` evidence is recorded under `.state/evidence/` and `bench/results/` as QAT Bench runs land.

## Engines (all use `Arc<QatRuntime>` from `qat_core_lib`; active operations call `runtime.authorize`)

### `qat-hud` — Windows perception / hands / safety (79 tests + 6 env-gated live)

- `HudState` (9 states, `aggregate_state`: awaiting > working > processing > idle).
- `KillSwitchMachine` + real `KillSwitchHandle::install()` on a dedicated `WH_KEYBOARD_LL`
  message-loop thread; 900 ms double-Esc window, Esc up/down edge filtering, monotonic
  generation, `armed()/triggered()/reset()/uninstall()`. Live test injected Esc×2 via
  `keybd_event` → generation 1.
- GDI `capture_primary() -> CaptureFrame` (BGRA, SHA-256, luma thumbnail); UIA
  `capture_uia_tree(max_nodes)` using `uiautomation`, password values redacted, node cap;
  `TargetBinding { pid, start_time }` + latching `FrameGuard`; Windows Job Object
  `IsolatedProcess`; fail-closed debugger allowlist + `DebugBridge` (no debugger installed here).
- `HudEngine` publishes `qat.hud.{state,killswitch,capture,uia}`. Host has real Intel Arc 140T
  iGPU and Intel AI Boost NPU detected by doctor; UIA/capture/hook live-verified.

### `qat-re` — real zword + leanrea routing (25 tests)

- Wraps the Apache-2.0 **zword v0.2.3** binary `tools/zword.exe` (commit
  `1d2f55fbc66bf86f6896452122d0f94e26955190`, SHA-256
  `b6b1582389e1e6fb6904d81368ebaaeb475288f20e1cc71df843b603d30854e0`) through a bounded
  CLI process wrapper (`QAT_ZWORD_BIN` override; writable store; timeout/output caps).
- `ZwordAnalyzer::{inspect,decompile,callers,callees,import_file,pe_imports,...}` returns real
  typed-C pseudocode with zword statuses verbatim; `Cfg`/`CallGraph` derived from
  labels/gotos/calls; `ArtifactRouter::plan/run_tool` for PE/ELF/Mach-O/WASM/APK/ASAR/.NET/
  PCAP/firmware/Electron with argv allowlists and truthful `ToolUnavailable` hints.
- `DynamicBridge` generates Frida JS and runs scope-gated frida/rizin; `ReEngine::analyze`
  appends Observed `Binary` + Inferred `Symbol` nodes and publishes `qat.re.analyzed`.
- Real zword test on `current_exe()`: inspect PE/x86_64, partial decompile with non-empty
  pseudocode, matching SHA-256/binary_id, CFG blocks, call edges, ledger valid.
- Other RE tools (jadx/ilspycmd/asar/tshark/binwalk/objdump) are routed but not installed here.

### `qat-forge` — taint → harness → fuzz → crash → patch (39 tests)

- `TaintAuditor::audit_source/audit_path`: lexer-based intraprocedural C taint
  (argv/getenv/fgets/gets/scanf/recv/read/fread → propagation → ctype/length guards →
  strcpy/strcat/sprintf/memcpy/system/popen/execl), line-accurate findings, coverage complete=false.
- `FuzzHarnessGenerator` emits real C libFuzzer harnesses; `HarnessCompiler` detects
  clang/gcc/MSVC via vswhere + vcvars; all three compiled on this host.
- `FuzzCampaign` deterministic SplitMix64 mutations, stdin/file-arg targets, timeouts,
  exact crash input + stdout/stderr SHA-256, `CrashTriage` classes + dedupe/same_fault.
- `PatchSynthesizer`: real LCS unified diffs, strcpy→snprintf/strcat/sprintf/memcpy rewrites,
  `VerifyPlan` executed before/after checks with Verified/Failed/Inconclusive.
- `ForgeEngine::{audit,triage,run_campaign,record_crash,record_patch,verify_patch}`:
  scope `fuzz` required; append-only ledger nodes (`Vulnerability`, `Patch`);
  `qat.forge.crash.verified` published only for replay-verified crashes.

### `qat-strike` — scope-gated control plane, not an offence framework (44 tests)

- `StrikeEngine::{recon,record_recon,plan_mission,validation_plan,counter_recon,redteam_suite,record_redteam}`.
  Real loopback-verified recon (DNS pinning + TCP + passive banner + HTTP title/server,
  redirects disabled, proxies ignored); scope denied before any socket; `recon` minted
  capability required, domain targets require resolved-IP grants too.
- `SwarmPlanner` → MissionPlan DAG (recon → binary analysis/inspect → fuzz → validation);
  hash-chained persisted `AgentMemory` at `<data_dir>/strike/agent_memory.json`.
- Real JSON-RPC 2.0 `McpClient` + `ScopedMcpRouter` (`mcp:<tool>` authorization + facet
  catalog, unregistered tools denied by policy unless explicitly allowed).
- `BeaconBroker`/`ControlPlane`: loopback-only operator register/poll/complete broker with
  bearer session tokens, leases, audit ring — no implant/execution path.
- 36 bilingual probes (14 Ar + 14 En attacks + 8 benign) deterministic `GuardrailPolicy`
  (built-in recall 1.0, 0 FP; explicitly a phrase/mixed-script rule baseline, not a model).

### `qat-ring0` + `qat-ring0-ebpf` — policy, DNS sinkhole, decoy mesh (87 tests)

- Host-neutral `BpfLsmPolicy`/`BpfRule`/`LsmHook`/`BpfAction`, deterministic SHA-256 policy id,
  default-deny `PolicyEvaluator`; Windows `probe()==Unsupported` and every decision
  `enforced=false, backend="advisory"`. `render_ebpf_source` emits real clean-room BPF-LSM C
  with `SEC("lsm/...")`, ringbuf/maps and `-EPERM` deny actions. eBPF artifacts are explicitly
  **GPL-2.0-only** (`crates/qat-ring0-ebpf/bpf/README.md`, LICENSE.GPL-2.0); Rust host Apache-2.0.
- Linux aya loader is `cfg(target_os="linux")`; **UNVERIFIED** — WSL2 not installed, no clang/libbpf,
  no BPF object loaded/attached. `cargo check --target x86_64-unknown-linux-gnu -p qat-ring0-ebpf`
  type-checks only; no runtime claim.
- Real UDP DNS sinkhole (`DnsSinkhole`): RFC1035 parse/build, suffix allow/block, label entropy
  heuristics, NXDOMAIN+SOA / sinkhole A, hits into observed `DecoyNode` + `qat.ring0.trap.dns`.
- Real loopback HTTP `DecoyMesh` (`/admin`, `/.env`, `/env`, `/actuator*`), minted honeytokens,
  token replay escalation, adaptive persona templates, hits into observed `DecoyNode`.
- `Ring0Engine::{generate_policy_for_crash,emit_policy,start_dns_sinkhole,start_decoy_mesh}`;
  policy emitted as Inferred `SyscallEvent` + `qat.ring0.policy`.
- Known ledger float canonicalisation quirk worked around: DNS hit `entropy` stored as string
  plus `entropy_millibits` integer (canonical JSON replay must stay idempotent).

### `qat-rsi` — real Wasm synthesis + hot swap + signed skills (32 unit + 3 tests + 2 tests + 1 doc)

- wasmtime **36.0.8** (patched; RUSTSEC-2026-0114 resolved), WIT `qat:tool@0.1.0` / world
  `tool { export run: func(input: string) -> string; }`; `#![no_std]` guest template, empty
  linker, no WASI imports.
- `RsiEngine::{synthesize_and_mount,invoke,distill_episode_from_mount}` + `HotToolRegistry`;
  real `cargo build --target wasm32-wasip2 --release --locked`; sandbox fuel/epoch/memory/
  input/output limits; hot-swap generation; 320 concurrent invocations raced a swap.
- `AutoSynthesizer`: real `HybridRouter::complete` (DeepSeek) path tested against a real
  loopback OpenAI-compatible server; offline falls back to `TemplateSynthesizer` with honest
  `backend`/`fallback_reason` (no fabricated model claim).
- `SkillDistiller`: Ed25519-signed `SKILL.md` + `tool.wasm` + `source.rs` + `skill.json` +
  `skill.sig`; signature over BLAKE3 canonical manifest; tamper detected; SkillArtifact ledger
  nodes and bus events. Default `QAT_RSI_SKILLS_DIR` → `<QAT_HOME>/skills` → `~/.agents/skills`.

### `qat-cybernetics` — closed-loop coordinator (3 integration tests, all green)

`QatEngine` + `discovery_cycle` / `crash_cycle` / `trap_cycle`:

- `discovery_cycle`: scope-gated recon → record → mission DAG → `ReEngine::analyze` on binary →
  `ForgeEngine::audit` on C source; regression test runs a real loopback HTTP probe and a real
  zword decompile of the test executable plus taint finding; ledger verifies.
- `crash_cycle`: `CrashSignature` → scope-bound `ValidationPlan` (`exploit`) → `BpfLsmPolicy`
  + Inferred SyscallEvent + patch proposal from taint finding + Patch ledger node; optional
  campaign report drives verified crash recording; Windows policy `enforced=false`.
- `trap_cycle`: default-deny before any socket; minted `recon` then `counter_recon` → observed
  Host/Service nodes + `qat.strike.trap.counter` on the local rkyv bus.

## CLI + FFI integration

- `crates/qat-cli` (`qat.exe`) implements `doctor`, `scope mint/list/check/revoke`,
  `ledger append/edge/seed/verify/list`, `replay` (with `--proof`), `proof verify`,
  `mesh serve/join`, `ui`; no-arg launch discovers Flutter HUD (`QAT_HUD_BIN`, sibling
  `qat-hud.exe`, or `app/build/.../qat.exe`).
- `qat-ffi` now embeds `QatEngine`, `RsiEngine`, and the real `qat-hud` kill switch. FFI smoke
  (`cargo run -p qat-ffi --example ffi_smoke -- <home>`) did init → zword analyze (partial
  5-line entry, real CFG/pseudocode) → RSI template compile/mount/invoke `"hello"` → signed
  skill → arm/reset double-Esc hook → snapshot verified → `.qat-proof` export; explicit
  `std::process::exit(0)` avoids the Windows hook thread keeping the console example alive.
  Log: `.state/evidence/smoke-ffi-engine.log` (successful run saved below).

## Caveats to carry forward

1. No WSL2/Linux runner: eBPF, Linux installers/CI and any kernel enforcement claim are
   **UNVERIFIED / BLOCKED**. Linux aya code type-checks only.
2. `qat-strike` recon of a domain needs both the domain grant and a CIDR grant covering each
   resolved IP. Default recon timeouts apply; HTTP probes run on every open TCP port.
3. `qat-ffi` now links wasmtime 36 + ORT + all engines; `qat_core.dll` is ~43.7 MB and the HUD
   process working set is ~1 GB at startup. This is a real cost; document under limitations.
4. Ledger float canonicalisation quirk (see ring0 workaround) — use decimal strings for
   non-integer measured attributes where canonical replay matters.
5. `aixcc-afc-atlantis-main`, buttercup, archive, ARTEX, etc. are clean-room concept sources
   only; no AGPL/GPL/NC code copied. eBPF is the only GPL-2.0-only carve-out.
