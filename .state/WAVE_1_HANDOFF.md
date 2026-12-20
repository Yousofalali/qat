# WAVE 1 HANDOFF — Cryptographic spine and core runtime

**Version:** QAT 1.0.0 · **Status:** core crates implemented and tested on Windows.
**Authoritative state:** `.state/WAVE_STATE.json` · `.state/WAVE_1_INTERFACES.md`.

## Toolchain actually verified (2026-12-20, host DESKTOP-SQC5678)

Rust 1.100.1 / Cargo 1.100.1 · targets `x86_64-pc-windows-msvc`, `wasm32-wasip2` ·
Python 3.13.17 · uv 0.13.9 · Flutter 3.50.3 / Dart 3.14.3 (installed at `C:\flutter`) ·
Visual Studio Build Tools 2022 17.14.45 (MSVC 14.44.35207, Windows SDK 10.0.26100.0) ·
`flutter_rust_bridge_codegen` 2.13.0 · Node 24.20.0 ·
zword v0.2.3 built from `raw/zword` (Apache-2.0) to `tools/zword.exe`.

**WSL2 is NOT installed** (`wsl --status`: "The Windows Subsystem for Linux is not installed").
Linux/Ring-0 runtime verification is **UNVERIFIED**; Linux-only code must stay behind
`cfg(target_os = "linux")`. Do not install WSL2 or claim a Linux gate.
Evidence: `.state/evidence/wave0-toolchain.log`.

## Crate map (all under `crates/`)

| Crate | Library | Files / purpose |
|---|---|---|
| `qat-ledger` | `qat_ledger` | `src/{ledger,model,canonical,codec,keys,store,verify,sijill,error}.rs`; SQLite WAL journal + rkyv body codec + BLAKE3/SHA-256/Ed25519 signed hash chain with parent DAG, deterministic `checkout`, signed Sijill proof export/verify |
| `qat-scope` | `qat_scope` | `src/{engine,token,target,ttl,error}.rs`; default-deny Ed25519 capability tokens stored as `<scopes>/<uuid>.qat-scope`; issuer key `<keys>/scope.ed25519`; revoke tombstones |
| `qat-mesh` | `qat_mesh` | `src/{frame,bus,quic,pki,error}.rs`; rkyv frames, `LocalBus` (tokio broadcast), quinn 0.11 + rustls 0.23 mTLS QUIC (rcgen ECDSA P-256 CA), ALPN `qat-mesh/1` |
| `qat-router` | `qat_router` | `src/{router,cloud,prefix,config,types,embedding,anomaly,ort_backend,whisper,error}.rs`; real DeepSeek-compatible HTTP client + ONNX Runtime (DirectML→CPU) with hashing/statistical fallback + forced local/air-gap |
| `qat-core` | **`qat_core_lib`** | `src/lib.rs`; `QatRuntime` facade + errors + stats. Package remains `qat-core`; the lib name is `qat_core_lib` so the Flutter cdylib can ship as `qat_core.dll`. |

**Important import path:** engines use `qat_core_lib::{QatRuntime, ...}` (not `qat_core`).
Re-exports are modules: `qat_core_lib::ledger::*`, `::scope::*`, `::mesh::*`, `::router::*`.

## Exact core signatures you can rely on

```rust
// qat-core
pub struct QatRuntime {
    pub data_dir: PathBuf,
    pub ledger: Arc<Ledger>,
    pub scope: Arc<ScopeEngine>,
    pub router: Arc<HybridRouter>,
    pub bus: Arc<LocalBus>,
}
impl QatRuntime {
    pub fn open(data_dir: impl AsRef<Path>) -> QatResult<Self>;
    pub fn open_default() -> QatResult<Self>;
    pub fn authorize(&self, operation: impl Into<String>, target: ScopeTarget)
        -> Result<Authorization, ScopeDenied>;
    pub fn record_event<T: Serialize>(&self, topic: &str, payload: &T)
        -> Result<u64, MeshError>;
    pub fn append_node(&self, draft: NodeDraft) -> QatResult<LedgerNode>;
    pub fn stats(&self) -> QatResult<RuntimeStats>;
    pub fn node_census(&self) -> QatResult<BTreeMap<String, usize>>;
    pub fn count_kind(&self, kind: NodeKind) -> QatResult<usize>;
}
pub fn data_dir() -> PathBuf; // QAT_HOME, else USERPROFILE/.qat (HOME on Unix)
```

### qat-ledger (57 tests green)

- `Ledger::open(path)` opens a SQLite file (an existing directory path becomes
  `<dir>/ledger.sqlite3`); WAL + `synchronous=FULL`; keys at
  `<db parent>/keys/ledger.ed25519`; `:memory:` maps to `Ledger::in_memory()`.
- `append_node(NodeDraft) -> LedgerNode`, `append_edge(EdgeDraft) -> LedgerEdge`.
  Those return the new node/edge; `checkout` returns a `Snapshot`.
- `Snapshot { as_of_us: i64, head: String /* empty when empty */, records: Vec<LedgerRecord>,
  nodes: BTreeMap<String, LedgerNode>, edges: BTreeMap<String, LedgerEdge> }`.
  `Head` is `String`; convert empty to `None` for UI.
- `LedgerRecord` is `#[serde(tag = "record_type")] enum { Node { prev_hash, node }, Edge { prev_hash, edge } }`.
  `LedgerNode { id, kind, label, attributes: BTreeMap<String, Value>, evidence,
  parents: Vec<String>, sequence, created_at_us, blake3, sha256, signature, public_key }`.
- `NodeDraft { kind, label, attributes, evidence, parents, created_at_us: Option<i64> }`,
  with `NodeDraft::new(kind,label,evidence)`, `.attribute(k,v)`, `.parent(id)`, `.at(us)`.
- `Ledger::checkout(&str)` accepts empty=head, full/unique-prefix BLAKE3 id, `id:`/`blake3:`,
  RFC3339 timestamp, or numeric microsecond timestamp. Deterministic replay, no signature
  check inside checkout; call `verify()` for integrity.
- `Ledger::verify() -> Result<IntegrityReport>`; tamper yields `Ok(report)` with
  `valid=false` and `issues`. Row deletion/insertion and metadata anchor tamper are detected.
- `Ledger::export_sijill(target) -> SijillBundle`; `write_sijill(target, path)` chooses JSON
  for `.qat-proof`/other extensions and Markdown for `.md`; `SijillBundle::verify()`,
  `to_json_pretty()`, `to_markdown()`, `head()`, `record_count()`.
- `NodeKind`: Host, Service, Binary, Symbol, Vulnerability, ExploitChain, Patch, DecoyNode,
  SyscallEvent, SkillArtifact. `EvidenceClass::{Observed, Inferred}`.
- Key limitation: a coordinated rewrite of records + metadata is not detectable without
  pinning a proof head/key out of band; `verify_with_public_key` supports pinning.
- Tests: `.state/evidence/wave1-base-tests.log` (57 ledger + 46 scope + 19 mesh + 1 core),
  `.state/evidence/wave1-router-tests.log` (51 router). Files: `tests/{ledger_api,sijill_proof,tamper,wal_keys}.rs`.

### qat-scope (46 tests green)

- `ScopeEngine::open(key_dir, scopes_dir) -> Result<ScopeEngine, ScopeError>`;
  `mint(MintRequest)` / `mint_at(MintRequest, now_us)`;
  `authorize(ActionRequest)` / `authorize_at(ActionRequest, now_us)`.
- `CapabilityToken { id, subject, issuer_public_key, grants: CapabilityGrant,
  not_before_us, expires_at_us, signature }`.
- `MintRequest { subject, cidrs, domains, processes, binary_sha256, operations, ttl_secs }`.
  `ScopeTarget::{Ip(IpAddr), Cidr(IpNet), Domain(String), Process(String), BinarySha256(String)}`.
  `parse_scope_target(&str)`, `parse_ttl(&str)`.
- Default deny; operations exact or `*`; target kinds exact with CIDR containment, wildcard
  domains `*.example.com` (strict subdomains), case-insensitive process names on Windows,
  lowercase SHA-256; half-open validity window. Tampered/wrong-issuer tokens ignored/denied.
  `revoke(id)` tombstones and prevents replanting.
- Token files: `<scopes>/<uuid>.qat-scope`; issuer seed `<keys>/scope.ed25519`; revocation
  tombstones `<keys>/scope-revocations.json`. `public_key_hex() -> String`.
- Tests: `tests/scope.rs` (35 integration) + 9 unit + 2 doc; log above.

### qat-mesh (19 tests green)

- `MeshFrame { topic, sequence, timestamp_us, payload: Vec<u8> }`;
  `encode_frame(&MeshFrame) -> Result<Vec<u8>>` produced a **complete wire buffer including
  the 4-byte big-endian length prefix**; `decode_frame`/`archived_frame` expect that same
  complete buffer. `archived_frame` returns `&ArchivedMeshFrame` (zero-copy; `rkyv`
  `unaligned` feature is enabled workspace-wide).
- `LocalBus::new(capacity)`; `publish(topic,&[u8]) -> Result<u64>` (1-based sequence);
  `subscribe() -> broadcast::Receiver<Bytes>`; `next_sequence()` is the next value to assign.
  Bus writes rkyv frames; `decode_frame` works on received `Bytes`.
- QUIC: `QuicMeshEndpoint::bind(addr, pki_dir, node_name) -> Result<Self>`,
  `local_addr()`, async `accept()`, async `connect(addr, server_name)`;
  `MeshConnection` async `send`, `recv`, `rpc`, `accept_rpc -> MeshRpcRequest` with
  `respond`. mTLS, same CA; ALPN `qat-mesh/1`; loopback tests assert different-CA rejection.
- PKI layout: `<pki_dir>/ca.cert.pem`, `ca.key.pem`, `nodes/<name>.cert.pem`, `nodes/<name>.key.pem`.
- API details: `MeshError { Encode, Decode, Archive, InvalidFrame(String), FrameTooLarge,
  Json, Io, Certificate, Tls, Transport, InvalidNodeName, IncompletePki, EndpointClosed,
  InvalidServerName }`. `MeshFrame::json(topic,&T)` / `json_payload::<T>()`.
- Tests: `tests/{frame,bus,quic_mesh}.rs`; log above.

### qat-router (51 tests green)

- `RouterConfig { endpoint, api_key, model, local_model_dir, force_local, timeout_secs,
  probe_addr, .. }`; `RouterConfig::from_env()` reads `QAT_DEEPSEEK_ENDPOINT`,
  `QAT_DEEPSEEK_API_KEY`/`DEEPSEEK_API_KEY`, `QAT_DEEPSEEK_MODEL`, `QAT_LOCAL_MODEL_DIR`,
  `QAT_FORCE_LOCAL`, `QAT_NET_PROBE`; default model `DeepSeek-V4.1-Flash-1214`.
- `HybridRouter::new(config) -> Result<Self, RouterError>`, `route() -> RouteDecision`,
  `set_air_gap(bool)`, `async refresh_connectivity() -> bool`,
  `async complete(ChatRequest) -> Result<ChatResponse, RouterError>`,
  `embed(&str) -> Result<Vec<f32>>` (384-d normalized), `score_log_anomaly(&str) ->
  Result<AnomalyScore>`, `backend_report() -> LocalBackendReport`, `transcribe(...)`.
- `RouteDecision` serde: `{"kind":"cloud","endpoint","model"}` or
  `{"kind":"local","reason":"air_gap" ...}` (`kind` tag). `LocalReason::{ForcedLocal,
  AirGap, NoApiKey, Offline, CloudUnreachable, CloudHttpError, CloudProtocolError}`.
- `ChatRequest` has `system: Option<String>`, `model: Option<String>`, `messages`, `tools`,
  `temperature`, `max_tokens`; constructors `ChatRequest::user`, `::system_user`, `::new`,
  builders `.with_system`, `.with_tools`, `.with_temperature`, `.with_max_tokens`,
  `.with_model`; `ChatMessage { role, content, tool_call_id }`; `ToolCall.arguments` is
  `serde_json::Value`; `ChatResponse { content, tool_calls, finish_reason, route, usage }`.
- Real ORT 2.0.0-rc.15 + DirectML attempted with CPU fallback; on this host report:
  `ort_runtime_available=true`, `directml_build_supported=true`, `directml_attempted=true`,
  `directml_active=true`, `cpu_fallback_used=true` (mixed sessions). Optional models:
  `embedding.onnx`, `anomaly.onnx`, `whisper_encoder.onnx`, `whisper_decoder.onnx` under
  `<QAT_HOME>/models`; absent models fall back to hashing/statistical and return
  `ModelUnavailable` for Whisper. Local survival is an honest deterministic brief, not an LLM.
- Tests: unit + `tests/router_integration.rs` (20, including real loopback TCP HTTP server) +
  `tests/onnx_fixtures.rs` (3 generated ONNX models exercising real ORT). Log above.

## Flutter entrypoint prep (already verified baseline)

`app/` is a standalone Flutter project based on the FRB 2.13 template. Its Rust package is
`app/rust` (`qat_core`, cdylib); `app/rust_builder/windows/CMakeLists.txt` invokes Cargokit
with package `qat_core`, so the DLL is **`qat_core.dll`**. Generated Dart stem is `qat_core`.
Baseline `flutter build windows --release` produced `app/build/windows/x64/runner/Release/qat.exe`
and `qat_core.dll`; log `.state/evidence/wave4-baseline-build.log`.
`crates/qat-ffi` is the JSON service layer; `app/rust/src/api/qat_api.rs` exposes the FRB
functions listed in `.state/WAVE_1_INTERFACES.md` / generated `app/lib/src/rust/api/qat_api.dart`.
`qat-ffi` currently projects live ledger/scope/router data and returns explicit errors for
engine hooks until Wave 2 wiring lands.

## Wave 2 entry points

Engine implementations are in flight in `crates/qat-{hud,re,strike,forge,ring0,ring0-ebpf}`,
`crates/qat-rsi`, and `app/lib`. The authoritative contract for their exports is the
“Wave 2 engine contract” section in `.state/WAVE_1_INTERFACES.md`. Every engine receives
`Arc<QatRuntime>`, calls `runtime.authorize(...)` before active work, appends evidence-classed
ledger records, and publishes typed events through `runtime.record_event(...)`.

Next closing steps: engine tests → `qat-cybernetics` closed-loop orchestrator → `qat-ffi`
engine wiring → `crates/qat-cli` unified CLI → `python/qat_bench` pytest suite → Wave 2 gate
(`cargo test --workspace`, `pytest`) → Wave 3 RSI gate → Wave 4 Flutter gate → Wave 5
release/installers/docs/final smoke.

## Gate closure (captured)

- `cargo check --workspace` → exit 0. Log: `.state/evidence/wave1-workspace-check.log`.
- `cargo test --workspace` → exit 0: **492 passed, 0 failed**, 59 test-result groups
  (ledger 57, scope 46, mesh 19, router 51, re 25, hud 79 + 6 live, forge 39, strike 44,
  ring0+ebpf 87, rsi 32+doc, cybernetics 3, cli 2, ffi 1, core 1).
  Log: `.state/evidence/wave2-workspace-tests.log`. The 6 live-desktop tests are env-gated and
  were separately exercised with `QAT_DESKTOP_TESTS=1 QAT_DESKTOP_KEY_TESTS=1` (6/6 passed,
  including GDI capture 2880×1800, UIA 200-node cap + redaction, real WH_KEYBOARD_LL Esc×2).
- Wave 1 is complete; engine implementation details are in `WAVE_2_HANDOFF.md`.
