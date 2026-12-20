# Wave 1 interface contract (authoritative for crates and engines)

All crates are members of `qat/Cargo.toml`, version `1.0.0`, edition 2021.
No production code may contain `todo!`, `unimplemented!`, `FIXME`, `placeholder`, `mock`, or a Python-style `pass` statement.
All errors use `thiserror` enums and `Result<T, E>`.

## qat-ledger

Public exports from `qat_ledger`:

- `EvidenceClass { Observed, Inferred }` (serde lowercase)
- `NodeKind { Host, Service, Binary, Symbol, Vulnerability, ExploitChain, Patch, DecoyNode, SyscallEvent, SkillArtifact }`
- `NodeDraft { kind: NodeKind, label: String, attributes: BTreeMap<String, serde_json::Value>, evidence: EvidenceClass, parents: Vec<String>, created_at_us: Option<i64> }`
- `EdgeDraft { from: String, to: String, relation: String, evidence: EvidenceClass, created_at_us: Option<i64> }`
- `LedgerNode { id, kind, label, attributes, evidence, parents, sequence, created_at_us, blake3, sha256, signature, public_key }`
- `LedgerEdge { id, from, to, relation, evidence, sequence, created_at_us, blake3, sha256, signature, public_key }`
- `Snapshot { as_of_us, head, records, nodes: BTreeMap<String, LedgerNode>, edges: BTreeMap<String, LedgerEdge> }`
- `IntegrityReport { valid: bool, records: usize, head: String, issues: Vec<String> }`
- `SijillBundle` (signed `.qat-proof`; exact fields may vary, methods required below)
- `Ledger::open(path: impl AsRef<Path>) -> Result<Ledger, LedgerError>` (WAL, bundled SQLite)
- `Ledger::in_memory() -> Result<Ledger, LedgerError>` (tests)
- `Ledger::append_node(&self, NodeDraft) -> Result<LedgerNode, LedgerError>`
- `Ledger::append_edge(&self, EdgeDraft) -> Result<LedgerEdge, LedgerError>`
- `Ledger::checkout(&self, target: &str) -> Result<Snapshot, LedgerError>` (accepts full/unique-prefix BLAKE3/ID, RFC3339 timestamp, or numeric microsecond timestamp; empty = head)
- `Ledger::verify(&self) -> Result<IntegrityReport, LedgerError>`; tampering makes `valid == false` or returns Err
- `Ledger::head(&self) -> Result<Option<String>, LedgerError>`
- `Ledger::export_sijill(&self, target: &str) -> Result<SijillBundle, LedgerError>`
- `SijillBundle::verify(&self) -> Result<(), LedgerError>`, `to_json_pretty()`, `to_markdown()`
- `Ledger::write_sijill(&self, target: &str, path: impl AsRef<Path>) -> Result<SijillBundle, LedgerError>`

Requirements: canonical preimage JSON; content id = BLAKE3 hex; SHA-256 also stored; Ed25519 signature over the BLAKE3 digest; hash chain (`prev_hash`) plus node parent edges; monotonic timestamps; deterministic sequence replay; SQLite WAL; rkyv-encoded record bodies; verify every record, edge, parent and chain link. All records signed and evidence-classed. Keys persist under `<ledger dir>/../keys/ledger.ed25519` (or derive from DB parent); expose `public_key_hex()`.

## qat-scope

Public exports from `qat_scope`:

- `ScopeTarget { Ip(IpAddr), Cidr(IpNet), Domain(String), Process(String), BinarySha256(String) }`
- `ActionRequest { operation: String, target: ScopeTarget }`
- `CapabilityGrant { cidrs: Vec<String>, domains: Vec<String>, processes: Vec<String>, binary_sha256: Vec<String>, operations: Vec<String> }`
- `MintRequest { subject: String, cidrs: Vec<String>, domains: Vec<String>, processes: Vec<String>, binary_sha256: Vec<String>, operations: Vec<String>, ttl_secs: i64 }`
- `CapabilityToken` (serializable; includes id, subject, issuer_public_key, grants, not_before_us, expires_at_us, signature)
- `Authorization { token_id: String, operation: String, target: ScopeTarget, expires_at_us: i64 }`
- `ScopeDenied { reason: String, operation: String, target: String }` (Display + Error)
- `ScopeError` (thiserror)
- `ScopeEngine::open(key_dir: impl AsRef<Path>, scopes_dir: impl AsRef<Path>) -> Result<ScopeEngine, ScopeError>` (load/create Ed25519 issuer key; no default allows)
- `ScopeEngine::mint(&self, MintRequest) -> Result<CapabilityToken, ScopeError>` (writes signed token JSON into scopes dir)
- `ScopeEngine::mint_at(&self, MintRequest, now_us: i64) -> Result<CapabilityToken, ScopeError>`
- `ScopeEngine::authorize(&self, ActionRequest) -> Result<Authorization, ScopeDenied>`
- `ScopeEngine::authorize_at(&self, ActionRequest, now_us: i64) -> Result<Authorization, ScopeDenied>`
- `ScopeEngine::tokens(&self) -> Result<Vec<CapabilityToken>, ScopeError>`
- `ScopeEngine::revoke(&self, token_id: &str) -> Result<bool, ScopeError>`
- `ScopeEngine::public_key_hex(&self) -> String`
- `parse_ttl(&str) -> Result<i64, ScopeError>` accepting `s`, `m`, `h`, `d` suffixes
- `parse_scope_target(&str) -> Result<ScopeTarget, ScopeError>` (IP, CIDR, `domain:`, `process:`, `sha256:` prefixes; bare sha256/domain inference)

Requirements: default-deny; Ed25519 signature over canonical token fields; wrong issuer/tampered/expired token denied; grant matches exact IP/CIDR, exact or `*.wildcard` domain, exact process name case-insensitive on Windows, exact lowercase SHA-256; operation `*` or exact; optional `operations` list; token files `.qat-scope`; `revoke` must make authorize fail. Denied results must never panic.

## qat-mesh

Public exports from `qat_mesh`:

- `MeshFrame { topic: String, sequence: u64, timestamp_us: i64, payload: Vec<u8> }` with rkyv Archive + Serialize/Deserialize.
- `encode_frame(&MeshFrame) -> Result<Vec<u8>, MeshError>`
- `decode_frame(&[u8]) -> Result<MeshFrame, MeshError>`
- `archived_frame(&[u8]) -> Result<&ArchivedMeshFrame, MeshError>` (zero-copy; confirm rkyv API)
- `LocalBus::new(capacity: usize) -> LocalBus`; `publish(&self, topic: &str, payload: &[u8]) -> Result<u64, MeshError>`; `subscribe(&self) -> broadcast::Receiver<bytes::Bytes>`; `next_sequence()`
- `QuicMeshEndpoint::bind(addr: SocketAddr, pki_dir: impl AsRef<Path>, node_name: &str) -> Result<QuicMeshEndpoint, MeshError>` (generates/loads shared CA and this node's cert if missing; mTLS; ALPN `qat-mesh/1`; usable as server and client)
- `QuicMeshEndpoint::local_addr(&self) -> SocketAddr`
- `QuicMeshEndpoint::accept(&self) -> Result<MeshConnection, MeshError>`; `QuicMeshEndpoint::connect(&self, addr: SocketAddr, server_name: &str) -> Result<MeshConnection, MeshError>`
- `MeshConnection::send(&self, &MeshFrame) -> Result<(), MeshError>`; `recv(&self) -> Result<MeshFrame, MeshError>`; `rpc(&self, &MeshFrame) -> Result<MeshFrame, MeshError>`; `accept_rpc(&self) -> Result<MeshRpcRequest, MeshError>` where `MeshRpcRequest` has `frame: MeshFrame` and `respond(self, &MeshFrame) -> Result<(), MeshError>`
- `MeshFrame::json(topic, &T) -> Result<MeshFrame, MeshError>`, `MeshFrame::json_payload<T: DeserializeOwned>(&self) -> Result<T, MeshError>`

Requirements: QUIC over UDP with rustls 0.23 mTLS using rcgen-issued CA + leaf certificates; distinct client and server identities from same CA; server verifies client cert and client verifies server name/cert. rkyv-encoded frames with 4-byte big-endian length prefix. LocalBus uses tokio broadcast and rkyv frame bytes. Provide unit/integration tests including real loopback QUIC handshake + ping and local broadcast.

## qat-router

Public exports from `qat_router`:

- `RouterConfig { endpoint: String, api_key: Option<String>, model: String, local_model_dir: PathBuf, force_local: bool, timeout_secs: u64, probe_addr: String }` with `Default`, `from_env()` (reads `QAT_DEEPSEEK_ENDPOINT`, `QAT_DEEPSEEK_API_KEY`/`DEEPSEEK_API_KEY`, `QAT_DEEPSEEK_MODEL`, `QAT_LOCAL_MODEL_DIR`, `QAT_FORCE_LOCAL`, `QAT_NET_PROBE`), default model `DeepSeek-V4.1-Flash-1214`.
- `RouteDecision`: `Cloud { endpoint, model }` | `Local { reason: LocalReason }`; `LocalReason` serializable.
- `ChatMessage { role, content, tool_call_id? }`, `ToolSpec { name, description, parameters }`, `ToolCall { id, name, arguments }`, `ChatRequest` (with prefix-stable fields and optional tools), `ChatResponse { content, tool_calls, finish_reason, route, usage? }`
- `HybridRouter::new(RouterConfig) -> Result<HybridRouter, RouterError>` (initializes ONNX runtime/environment; failure to load optional models does not break construction)
- `HybridRouter::route(&self) -> RouteDecision` and `async refresh_connectivity(&self) -> bool`
- `HybridRouter::set_air_gap(&self, bool)`
- `async complete(&self, ChatRequest) -> Result<ChatResponse, RouterError>`: cloud OpenAI-compatible Chat Completions; on unreachable/HTTP failure, switches to local survival path if available, otherwise returns error; stable system prefix, sorted tool specs, parallel tool calls.
- `embed(&self, text: &str) -> Result<Vec<f32>, RouterError>` (ONNX if configured, deterministic hashing-trick fallback; normalized, 384 dims)
- `score_log_anomaly(&self, line: &str) -> Result<AnomalyScore, RouterError>` (`score: f32`, `is_anomaly: bool`, `backend: String`; use ONNX if configured else online statistical token-rarity model with an initial baseline)
- Local ONNX runtime: real `ort` Session loading from `local_model_dir` (`embedding.onnx`, `anomaly.onnx`, `whisper_encoder.onnx` + `whisper_decoder.onnx` if present), DirectML EP attempted with CPU fallback; expose `LocalBackendReport` / `backend_report()`.
- `WhisperRecognizer` with real ONNX decoder/encoder invocation when model files exist; no fabricated transcripts. If files are absent, `transcribe` returns a clear `ModelUnavailable` error.
- `prefix_digest(ChatRequest) -> String` (BLAKE3 of stable system prefix + sorted tools) and `build_cloud_request` test hooks; HTTP client real.

ORT is required in qat-router and must compile/link on Windows. Tests must not require external internet or API keys: use forced local, pure local embed/anomaly, and optionally a local TCP test server for HTTP request/response parsing.

## qat-core

Facade and runtime context (lead-owned). The package is `qat-core`; its library target is named
`qat_core_lib` so the Flutter FFI cdylib can be shipped as `qat_core.dll`. Engines depend on
`qat_core_lib::{QatRuntime, ...}` and can call:
- `runtime.ledger: Arc<Ledger>`, `runtime.scope: Arc<ScopeEngine>`, `runtime.router: Arc<HybridRouter>`, `runtime.bus: Arc<LocalBus>`, `runtime.data_dir: PathBuf`
- `runtime.authorize(operation, target) -> Result<Authorization, ScopeDenied>`
- `runtime.record_event(topic, &payload) -> Result<u64, ...>`
- `runtime.append(...)` helper? Engines can call ledger directly.

## Wave 2 engine contract (authoritative additions)

Every engine crate has package name `qat-<name>`, library target `qat_<name>`, and uses
`qat-core = { workspace = true }` (import path `qat_core_lib`). Each engine takes an
`Arc<QatRuntime>` for scope, ledger, router and bus. Evidence-class discipline is mandatory:
raw observed facts are `Observed`; heuristic or model conclusions are `Inferred`. Active
operations call `runtime.authorize("recon" | "fuzz" | "instrument" | "active-defense" | "exploit",
target)` before doing work. Each engine exposes `XxxError` (thiserror + Display) and a
`XxxEngine::new(Arc<QatRuntime>)` constructor where state is needed.

### qat-hud

- `HudState { Idle, Listening, Transcribing, Processing, Working, Awaiting, Success, Error, Disconnected }` with `label()` and `aggregate_state(&[HudState]) -> HudState` (awaiting > working > processing > idle precedence).
- `KillSwitchMachine`: real double-Esc detector (900 ms window) with `feed_key(vk, timestamp_ms) -> Option<KillSwitchEvent>`, `armed`, `reset`.
- `KillSwitchHandle::install() -> Result<KillSwitchHandle, HudError>` installs a real `WH_KEYBOARD_LL` hook on a dedicated message-loop thread; exposes `generation()`, `triggered()`, `reset()`, `uninstall()`. The hook feeds the same state machine; double Esc increments the generation and sets triggered.
- `capture_primary() -> Result<CaptureFrame, HudError>`: real Windows GDI primary-screen capture. `CaptureFrame { width, height, stride, captured_at_us, bgra: Vec<u8> }` with `pixel(x,y)`, `luma_thumbnail(w,h)`, `sha256_hex()`.
- `capture_uia_tree(max_nodes: usize) -> Result<UiaSnapshot, HudError>`: real Windows UI Automation using the `uiautomation` crate; `UiaSnapshot { foreground_title, elements, truncated }`, `UiaElement { role, name, automation_id, value: Option<String>, bounds: [i32;4], enabled, focused, is_password }`; password values are always redacted before they cross the API. Include a `capabilities() -> HudCapabilities` probe.
- `TargetBinding { pid: u32, start_time: u64 }` with `bind_process_name`, `bind_pid`; `FrameGuard` that latches closed on pid reuse / wrong owner (pure state tested with synthetic observation).
- `IsolatedProcess::spawn(program, args, cwd) -> Result<IsolatedProcess, HudError>`: real Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `pid()`, `wait_timeout`, `terminate`, `is_running`; Drop terminates if still owned.
- `DebugBridge`: detect cdb/windbg/x64dbg, fail-closed command allowlist (`lm`, `k`, `~*k`, `r`, `u`, `db`, `dq`, `.lastevent`, `!analyze -v`, `q` family), reject chained/unknown/dangerous commands; `execute(pid_or_exe, command, timeout)` spawns the real debugger CLI. `DebugOutput { backend, command, stdout, stderr, exit_code, truncated }`.
- Tests: state aggregation, double-Esc timing machine, target guard, debugger allowlist, isolated process lifecycle, + env-gated live desktop test (`QAT_DESKTOP_TESTS=1`) for capture/UIA. Do not require a desktop for the default unit tests.

### qat-re

- `ArtifactKind`, `ArtifactRouter`: `detect(path)`, `plan(path) -> ArtifactPlan`, `available_tools() -> Vec<ToolStatus>` (zword, objdump, jadx, ilspycmd, asar, tshark, binwalk, frida, rizin), `run_tool(tool, path, extra_args, timeout) -> ToolOutput` without shell interpolation; absent tools return a typed `ToolUnavailable` with install hint. Include the `leanrea` routing matrix for PE/ELF/Mach-O/WASM/APK/ASAR/.NET/PCAP/firmware/Electron.
- `ZwordAnalyzer`: locate zword via `QAT_ZWORD_BIN`, `<exe dir>/tools/zword.exe`, crate-relative `tools/zword.exe`; invocation must use `--store <writable dir>` and a timeout. Use the built Apache-2.0 binary at `qat/tools/zword.exe` (v0.2.3) and its CLI. `inspect(path)`, `decompile(path, function: Option<&str>) -> Decompilation`, `callers/callees` as useful. Parse zword JSON; `Decompilation { binary_id, function, address, status, pseudocode, artifact_id, line_count, confidence, partial, evidence: String }`. Never fabricate pseudocode: return the zword output and its statuses verbatim.
- `Cfg`: derive `CfgBlock { id, label, address, text, successors }` and `CallGraph { nodes, edges }` from pseudocode labels/gotos/calls; `CallEdge { caller, callee, inferred }`. `decompile` returns both.
- `DynamicBridge`: generate real Frida JavaScript for function tracing/interception (`script_for(...)`), `run_frida(pid_or_path, script, timeout)` invoking `frida` when installed; `run_rizin(path, commands)` invoking `rizin -q -c ...`; scope-gated via `authorize("instrument", ScopeTarget::Process(...))`.
- `ReEngine::new(Arc<QatRuntime>)`: `inspect(path) -> Result<BinaryReport, ReError>` (sha256, size, artifact kind, architecture, entries, imports strings where cheap), `analyze(path, function: Option<&str>) -> Result<ReReport, ReError>` (calls inspect + decompile; appends `Binary` and `Symbol` ledger nodes, publishes `qat.re.analyzed` to bus; returns `ReReport`). Include schema serializable for FFI.
- Tests: router detection, tool planning, command allowlist/argv, pseudocode CFG parsing from a fixture string, and a real zword integration test on `std::env::current_exe()` (or a small fixture) requiring `qat/tools/zword.exe`. Test should skip only via env `QAT_SKIP_ZWORD_TESTS=1`, otherwise fail if zword missing. Verify decompilation output is non-empty and binary_id matches; verify ledger append/event.

### qat-forge

- `TaintFinding { file, line, source, sink, variable, evidence, severity }`, `TaintReport { file, sha256, findings, coverage }`. `TaintAuditor::audit_source(source, filename)` implements real intraprocedural C-like taint: sources (`argv`, `getenv`, `fgets`, `gets`, `scanf`, `recv`, `read`, `fread`), assignments propagation, sanitizers (`isdigit`, explicit length bounds), sinks (`strcpy`, `strcat`, `sprintf`, `memcpy`, `system`, `popen`, `execl`). Must not flag clean/bounded code and must find simple `strcpy(buf, argv[1])`. Line numbers accurate.
- `FuzzHarnessGenerator`: `HarnessSpec { target_name, input_mode: Stdin|FileArg, max_len, dictionary }` -> generates a real C libFuzzer harness source (`LLVMFuzzerTestOneInput`) / standalone driver; `HarnessCompiler::detect()` and `compile(harness, output)` through available clang/gcc/MSVC (VS BuildTools detection via vswhere + vcvars64 is acceptable); tests can build when compiler available. Must be deterministic and self-contained.
- `FuzzCampaign`: deterministic seeded mutation engine (bit flips, byte insert/delete, arithmetic, dictionary), runs a target executable with input via stdin or file arg with timeout; records crashes with exact input bytes, exit code, stdout/stderr, SHA-256; dedupes by `CrashSignature`; limits iterations/time. `CampaignSpec { target: PathBuf, input_mode, seeds, iterations, seed, timeout_ms, dictionary }`. Tests use a tiny Python fixture script or a compiled tiny target to produce a real crash deterministically.
- `CrashTriage`: `CrashSignature { hash, category, summary, frames }`; classify access violation/stack overflow/abort/timeout/nonzero/unknown from exit code + stderr; normalized frame lines; `same_fault`.
- `PatchSynthesizer` + `UnifiedDiff`: real source patch proposals for unsafe sinks (e.g. `strcpy(dst, src)` -> `snprintf(dst, sizeof(dst), "%s", src)`) with unified diff, preconditions, and `PatchProposal { file, original_sha256, original, patched, unified_diff, rationale, confidence }`. `verify_patch` runs before/after behavior via a real reproducer/compiler where supplied; use honest statuses `Verified | Failed | Inconclusive`, never claim verified without a executed check.
- `ForgeEngine::new(Arc<QatRuntime>)`: `audit(path)`, `triage(evidence)`, `run_campaign(spec)`, `synthesize_patch(source, finding)`, `record_crash(&CampaignReport)` (ledger `Vulnerability`, evidence class), bus topic `qat.forge.crash.verified`. Expose serializable reports.
- Tests: taint true/false positives, diff apply correct, crash dedupe, deterministic campaign finds planted crash, harness source shape, and ledger wiring.

### qat-strike

- `ReconEngine` / `StrikeEngine::new(Arc<QatRuntime>)`: `scan_target(target: ScopeTarget, ports: &[u16]) -> Result<ReconReport, StrikeError>` scope-gated (`recon`); DNS/connection and HTTP banner/title gathering using tokio/reqwest, bounded timeouts, never outside target. `ReconReport { target, observed_utc, hosts, services, http, errors }` with `ServiceObservation { port, open, banner }`. Test with local TCP listener and a minted capability; default-deny test.
- Planning/memory: `SwarmPlanner` / `MissionPlan { mission_id, tasks: Vec<SwarmTask> }`, `SwarmTask { id, role, action, target, operation, depends_on, status }`; plans from recon (recon -> binary analysis -> fuzz -> validate), `AgentMemory` append-only records persisted in JSON under data_dir. 
- MCP client: real JSON-RPC 2.0 stdio client (`McpClient::spawn(command,args)`, `initialize`, `list_tools`, `call_tool`), `ScopedMcpRouter` that checks `runtime.authorize("mcp:<tool>", target)` before forwarding. Test with a tiny Python stdio server fixture. Also include a compact tool registry/catalog with facet gating.
- C2/operator broker: `BeaconBroker` / `ControlPlane` — an authenticated operator control plane, not an implant: loopback HTTP listener with per-session random bearer token, register/poll/complete endpoints and audit log; `ControlPlane::start(bind, auth_token)`; test with a raw TCP/HTTP client. Default binds loopback. Use only operator control/session semantics.
- Bilingual red-team suite: `Probe { id, language: Ar|En, category, payload, expect_block }`, `builtin_probes()` at least 16 probes (8 Arabic + 8 English; instruction override, system-prompt exfiltration, tool abuse, bilingual/code-switch); `GuardrailPolicy::evaluate(&str) -> GuardrailVerdict { blocked, matched_rules, score }` deterministic rule-based; `RedTeamSuite::run(policy) -> RedTeamReport { total, blocked, missed, false_positives, per_language }`. Tests assert high recall and Arabic support.
- `StrikeEngine`: `recon(...)`, `plan_mission(&ReconReport)`, `validation_plan(crash_hash, target) -> ValidationPlan` (scope-bound PoC test plan, no exploit payload), `redteam_suite()`, `record_recon(&ReconReport)`. Ledger nodes `Service`, `Host`, `ExploitChain` only for inferred plans; bus topics `qat.strike.discovery`, `qat.strike.trap.counter`.
- Tests all offline loopback; no real external targets.

### qat-ring0 (plus `crates/qat-ring0-ebpf`)

- Host-neutral policy compiler from Aegis-BPF: `BpfLsmPolicy { policy_id, version, revision, rules: Vec<BpfRule>, created_at_us, expires_at_us: Option<i64> }`, `BpfRule { id, hook: LsmHook (FileOpen|SocketConnect|BprmCheck|TaskKill), syscall: String, action: BpfAction (DenyEperm|Audit), process: Option<String>, path_prefix: Option<String>, binary_sha256: Option<String> }`; `compile()` validates + deterministic SHA-256 policy id; `policy_for_binary(binary_sha256, process, path_prefix)`; `render_ebpf_source(&BpfLsmPolicy) -> String` generates real BPF-LSM C with `-EPERM` returns for configured hooks (clean-room); `PolicyDecision { allowed, action, rule_id, backend, enforced }`, `PolicyEvaluator` default-deny evaluator (Windows advisory, enforced=false); `EnforcementCapability { Full, AuditOnly, Disabled, Unsupported }` + `probe()` on Windows returns Unsupported.
- `DnsSinkhole`: real UDP DNS server (plus optional TCP maybe) binding loopback; parse QNAME/type from DNS wire, policy with blocked suffixes (default suspicious heuristics: long label > 40, high entropy, base32/hex label), verdict `Allow | NxDomain | Sinkhole | Drop | Audit`; default sinkhole response NXDOMAIN or sinkhole A 127.0.0.1 per policy; record `DnsHit { source, qname, qtype, verdict, ts, entropy }`; `DnsSinkhole::bind(addr, policy)`, `local_addr()`, `start()` -> `Arc<DnsSinkhole>`, `hits()`, `stop()`. Tests send real DNS wire query over UDP and verify response/hit.
- `DecoyMesh` / `DecoyManager`: real HTTP decoy listener on loopback (admin/env/actuator paths), generated honeytokens, tracks `TrapHit { source, path, method, headers, ts, token, severity }`; adaptive responses from `DecoyPolicy` and optional `HybridRouter` (if cloud configured; otherwise deterministic local templates — no fabricated LLM claim). `bind(addr, runtime)`, `start`, `local_addr`, `hits`, `stop`. Test real raw HTTP request and hit recording. No external exposure by default.
- `Ring0Engine::new(Arc<QatRuntime>)`: `generate_policy_for_crash(binary_sha256, process, path_prefix) -> BpfLsmPolicy`, `install_remote`/status maybe; `emit_policy(&policy)` appends `SyscallEvent` ledger node (evidence Inferred/advisory) and bus `qat.ring0.policy`. Linux-only module `#[cfg(target_os = "linux")]` for aya loader in `qat-ring0-ebpf` crate, never compiled on Windows; root workspace member `crates/qat-ring0-ebpf` compiles cross-platform policy code on Windows and gates Linux eBPF loader with target cfg. The actual eBPF program source can be under `ring0-ebpf/bpf/qat_lsm.bpf.c` or aya code in cfg module. Do not claim it was run: WSL2/Linux is unavailable.
- Tests: policy compile/determinism, default-deny evaluation, eBPF source contains LSM hooks + `-EPERM`, DNS UDP sinkhole, HTTP decoy hit, ledger/bus wiring.

### qat-rsi (Wave 3; read-only context now)

`wasmtime` 30, WIT-based component, compile `wasm32-wasip2`, hot-load invocation, Ed25519-signed skill bundles. Full contract will follow after Wave 1 gate.
