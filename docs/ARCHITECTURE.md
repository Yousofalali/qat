# Architecture

**QAT v2.2.0 · 2026-12-20 · what is wired, how the evidence flows, and where the trust boundaries are**

> **Scope note.** The core architecture and component test counts were written for the
> v1.0.0 baseline. The current v2.2.0 command surface is indexed in
> [COMMANDS.md](COMMANDS.md); v2.x additions (escrow, exec, flow, quorum, zk, immunity,
> redaction, TPM reporting) are listed in [CHANGELOG.md](../CHANGELOG.md).

QAT is a Rust workspace (15 crates), a Flutter Windows HUD, and a pre-registered
benchmark harness. The v1.0.0 release claim is deliberately narrow: **the Agent
Flight Recorder** — signed default-deny scope, a tamper-evident evidence ledger,
deterministic replay and an offline-verifiable Sijill proof. Everything else is
**QAT Labs Preview**: real, tested on the reference host, and outside the benchmark
claim. See [AGENT_FLIGHT_RECORDER.md](AGENT_FLIGHT_RECORDER.md) for the category
definition and [BENCHMARKS.md](BENCHMARKS.md) for what was measured.

---

## 1. System map

```
                              OPERATOR
             mints scopes · holds keys · runs verify · holds the kill switch
                                       │
          ┌────────────────────────────┼─────────────────────────────────┐
          ▼                            ▼                                 ▼
  ┌───────────────────┐       ┌──────────────────────────┐     ┌─────────────────────┐
  │ qat-scope         │       │  qat-core · QatRuntime   │     │ qat proof verify    │
  │ default-deny      │──────▶│  authorize(op, target)   │     │ qat replay [target] │
  │ Ed25519 tokens    │       │  append_node / edge      │     │  (offline read-only)│
  │ TTL · revoke      │       │  record_event · stats    │     └──────────┬──────────┘
  └─────────┬─────────┘       └────────────┬─────────────┘                │
            │                              │                              │
  QAT_HOME/keys/scope.ed25519   ┌──────────▼──────────────┐      ┌────────▼──────────┐
  QAT_HOME/scopes/*.qat-scope   │ qat-ledger              │─────▶│ .qat-proof        │
                                │ SQLite WAL · rkyv       │      │ (Sijill, JSON/MD) │
                                │ canonical JSON preimage │      └───────────────────┘
                                │ BLAKE3 id + SHA-256     │
                                │ Ed25519 per record      │
                                │ prev_hash chain + DAG   │
                                │ observed | inferred    │
                                └──────────▲──────────────┘
                                           │ authorize() before active work;
                                           │ append evidence-classed nodes/edges
        ┌──────────────────────────────────┴─────────────────────────────────────┐
        │ qat-cybernetics · qat-forge · qat-re · qat-strike · qat-ring0 · qat-rsi │
        │ QAT Labs Preview engines (not part of the QAT Bench v0 claim)           │
        └──────────────────────────────────┬─────────────────────────────────────┘
                                           │
        ┌──────────────────────────────────▼─────────────────────────────────────┐
        │ qat-ffi  ← flutter_rust_bridge 2.13.0 ←  app/ (Flutter Windows HUD)      │
        │ qat-cli  (qat.exe)     qat-mesh (QUIC mTLS)     qat-router (cloud/local) │
        └────────────────────────────────────────────────────────────────────────┘
```

- **The boundary is outside the agent.** The operator mints scope; the operator's
  ledger key signs records. An agent that only receives mediated tools cannot mint
  authority or write evidence. In the default local deployment all components are local processes sharing a
  `QAT_HOME`, so this holds only if the agent cannot read that directory. See
  [THREAT_MODEL.md](THREAT_MODEL.md).
- **Everything evidence-shaped goes through `qat-ledger`.** Engines use
  `Arc<QatRuntime>`; the CLI and HUD/FFI open the same `QatRuntime`.
- **Verification is read-only and offline.** `qat proof verify` never opens the ledger
  database, `QAT_HOME` or a private key. It needs only the proof file.

## 2. Request flows

### 2.1 Authorisation (the flight envelope)

1. The operator runs `qat scope mint ...`. `ScopeEngine::mint` validates grants and
   signs a `CapabilityToken` with the local issuer key
   (`QAT_HOME/keys/scope.ed25519`). The token is written atomically to
   `QAT_HOME/scopes/<uuid>.qat-scope`.
2. Before active work, an engine calls `QatRuntime::authorize(operation, target)`.
   `ScopeEngine::authorize_at` scans tokens, accepts only:
   - a token signed by **this** issuer key,
   - inside the half-open window `not_before_us <= now < expires_at_us`,
   - not revoked (revocation removes the token and leaves a tombstone in
     `QAT_HOME/keys/scope-revocations.json`),
   - a grant matching the target kind **and** the operation.
3. On success it returns the `Authorization` (including the token id) or a
   `ScopeDenied` value. The CLI `qat scope check` prints `ALLOW <token-id>` or `DENY
   <reason>` and **exits 0 for either** — scripts must read the verdict, not the exit
   code.
4. Target matching is kind-specific and does not cross-match: IP/CIDR against CIDR
   grants (a target network must be wholly contained), exact domains plus
   `*.example.com` wildcards (strict subdomains only, not the apex), exact process
   names (ASCII case-insensitive on Windows), lowercase SHA-256, exact operation or
   `*`.

**Default deny:** no tokens → deny; empty grant list for a target kind → deny; empty
operations list → deny. `qat scope mint` defaults `--operation` to `*`; pass explicit
operations to narrow the token.

**Honest v1.0 note:** `subject` is printed metadata in CLI v0 and is not an
authorisation input. The engine enforces *what* and *where*, not *who*.

### 2.2 Recording (the black box)

`qat-ledger` stores a single ordered hash chain of **records**. A record is either a
**node** or an **edge** at a one-based global `sequence`.

| Field (node) | Meaning |
|---|---|
| `id` / `blake3` | BLAKE3-256 of the canonical preimage — the content address |
| `sha256` | SHA-256 of the same preimage bytes |
| `signature`, `public_key` | Ed25519 over the 32 raw BLAKE3 digest bytes; the ledger key's public half |
| `sequence`, `created_at_us` | position and non-decreasing Unix microseconds |
| `kind` | one of 11 node kinds |
| `label`, `attributes` | human text and a canonically ordered JSON object |
| `evidence` | `observed` or `inferred` — required |
| `parents` | earlier node ids; the parent DAG |
| `prev_hash` (on the record wrapper) | previous record id; 64 zeros for genesis |

Edges carry `from`, `to`, `relation`, `evidence`, the same hash/signature fields, and
`prev_hash`.

**Node kinds (11):** `host`, `service`, `binary`, `symbol`, `vulnerability`,
`exploit_chain`, `patch`, `decoy_node`, `syscall_event`, `skill_artifact`,
`operator_decision`.

**Canonical preimage:** compact UTF-8 JSON, object keys sorted at every level, arrays
in order, `version: 1`, `record_type: "node"|"edge"`. Because the preimage is a
documented public function (`record_preimage()`), an independent verifier does not
have to trust QAT's verifier code.

**Storage:** SQLite with WAL and `synchronous=FULL`; record bodies are also stored as
`rkyv` archives; the ledger key is `QAT_HOME/keys/ledger.ed25519` (JSON, created on
open). The ledger opens an existing directory as `<dir>/ledger.sqlite3` in library
use; `qat-core` passes `QAT_HOME/ledger.db`. Missing, corrupt or substituted keys are
refused, not silently replaced.

**Tamper evidence:** `Ledger::verify` recomputes every preimage, digest, signature,
sequence, parent and edge endpoint, and checks the metadata head anchor against the
stored chain. Tests cover SQL column/row edits, body edits, deleted/duplicated
records, rolled-back tails, swapped keys and a forged re-hashed append. It cannot
detect a coordinated rewrite that includes the signing key (see §6).

**Append-only is an API property, not a WORM disk.** The database file is ordinary
SQLite; `verify` is what detects change. There is no write-once medium, retention
policy or legal hold in v1.0.0.

### 2.3 Replay

`qat replay [TARGET] [--proof <path>] [--json]` opens the local ledger and runs
`Ledger::checkout(target)`:

| Target | Snapshot |
|---|---|
| empty | head (current state) |
| full BLAKE3 id or unique prefix, optionally `id:` / `blake3:` | state at that record |
| RFC 3339 timestamp | records with `created_at_us <= T`; `as_of_us = T` |
| Unix microseconds | same, numeric form |

The snapshot is `{as_of_us, head, records, nodes, edges}`. Checkout is deterministic
and does **not** verify signatures; the CLI separately runs `ledger.verify()` for the
`integrity: VALID|INVALID` line. Library callers should call `verify()` themselves.

### 2.4 Proof export and offline verification

`qat replay --proof proofs/demo.qat-proof` calls `Ledger::write_sijill`:

- a `.md` / `.markdown` extension writes a human-readable Markdown rendering;
- any other extension writes the authoritative JSON **`qat-sijill/1`** bundle.

The bundle is `{format, issued_at_us, ledger_public_key, snapshot, bundle_hash,
signature}`:

- `bundle_hash` = BLAKE3-256 of canonical JSON of
  `{format, issued_at_us, ledger_public_key, snapshot}`;
- `signature` = Ed25519 over the 32 raw BLAKE3 digest bytes.

`qat proof verify <path>` → `SijillBundle::verify_json` → `SijillBundle::verify`
performs the full check listed in [QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md) §5: format,
contiguous sequence, `prev_hash`, id/hash recomputation, Ed25519 signatures, earlier
parents/edges, mirror maps, head/as_of consistency, bundle hash and bundle signature.
It exits 0 (`{"ok": true, "records": N, "head": ...}`) or 1 (`{"ok": false,
"error": ...}`).

**Key-trust limit:** without a pin, `verify` trusts the public key embedded in the
bundle. Pin a known ledger identity with `qat proof verify <proof> --public-key
<64-hex>` (v2.0.0+) or `SijillBundle::verify_with_public_key` in code. There is no
external timestamp/transparency anchor, no revocation or freshness, and no coverage
field.

## 3. Components

### 3.1 v1.0.0 trust spine

| Crate | Role | Tests on 2026-12-20 |
|---|---|---|
| `qat-ledger` | signed hash-chain/Merkle-DAG store, checkout, Sijill export + verify | 57 passed (`wave1-base-tests.log`; reproducible in `wave2-workspace-tests.log`) |
| `qat-scope` | default-deny Ed25519 capability engine | 46 passed (`wave1-base-tests.log`) |
| `qat-core` | `QatRuntime { ledger, scope, router, bus }`, `authorize`, `append_node`, `record_event`, `stats`; `data_dir()` honours `QAT_HOME` | 1 passed |
| `qat-cli` | the `qat` binary: doctor, scope, ledger, replay, proof, mesh, ui | 2 passed (`wave5-cli-extended.log`) |
| `qat-mesh` | rkyv frames, tokio broadcast bus, mTLS QUIC (`quinn` 0.11 + `rustls` 0.23, ALPN `qat-mesh/1`) | 19 passed; CLI `mesh serve`/`join` exercised in `docs/QUICKSTART.md` |
| `qat-router` | DeepSeek-compatible cloud client + optional ONNX embedding/anomaly/Whisper + deterministic local survival | 51 passed (`wave1-router-tests.log`) |

The full workspace run (`cargo test --workspace`, 2026-12-20) is **492 passed, 0
failed** (`wave2-workspace-tests.log`). `cargo check --workspace` finished clean
(`wave1-workspace-check.log`).

### 3.2 CLI surface (v1.0.0 baseline; current = [COMMANDS.md](COMMANDS.md))

```
qat                          launch the HUD (no-arg form; finds app/build/... or qat-hud.exe)
qat ui                       same, explicit
qat doctor [--fix] [--json]  ledger, Rust wasm target, Flutter, zword, HUD, WSL2/Linux
qat scope mint --cidr C --domain D --process P --sha256 S --operation OP --ttl 1h --subject operator [--json]
qat scope list [--json]      tokens + issuer public key
qat scope revoke <id>        remove token + write revocation tombstone
qat scope check --operation OP --target T [--json]
qat ledger append --kind K --label L --evidence observed|inferred [--attribute k=v]... [--parent id]... [--json]
qat ledger edge --from ID --to ID --relation REL --evidence E [--json]
qat ledger verify [--json]   full integrity verify; exits non-zero on invalid
qat ledger list [--json]
qat ledger seed [--records 300] [--seed 0x51A7] [--base-us ...] [--json]   deterministic bench fixture
qat replay [TARGET] [--proof PATH] [--json]
qat proof verify <PATH>      offline Sijill check; exits 1 on failure
qat mesh serve --bind 127.0.0.1:4443 [--once 1]
qat mesh join <peer> [--server-name localhost] [--message TEXT]
```

`qat --version` prints the workspace version (`qat 2.2.0`). `qat doctor`'s required checks are
`ledger_integrity` and the Rust `wasm32-wasip2` target; `flutter_toolchain`, `zword`,
`hud_release` and `wsl2` are non-required checks/warnings. Its exit code is non-zero
when a required check fails.

**Not in the binary:** `qat bench`, `qat arena`, `qat verify`
(the command is `qat proof verify`). `qat wrap` and `qat kill` are present.
Added after v1.0.0 and present in v2.2.0:
`qat demo`, `qat proxy` (alias `mcp`), `qat wargame`, `qat dossier`, `qat capsule`,
`qat escrow`, `qat proof redact` / `verify-redacted`, and `qat proof verify
--public-key`. See [COMMANDS.md](COMMANDS.md) for the complete list.

### 3.3 Desktop HUD and FFI

`app/` is a Flutter 3.50.3 / Dart 3.14.3 Windows desktop app built on the
`flutter_rust_bridge` 2.13.0 template. `app/rust` builds `qat_core.dll` from
`qat-ffi`, which embeds `QatRuntime`, the preview engines and the HUD kill switch.
The HUD's five views are **Command Deck**, **Topology** (with time-travel checkout),
**Workbench** (binary analysis), **RSI Forge**, and **Sijill** (evidence capsule).
The FFI command deck accepts: `status`, `ledger verify`, `scope list`, `scope mint`,
`replay`, `proof export`, `analyze`, `rsi synthesize`, `ping`, `help`.

Evidence: `flutter analyze` → "No issues found! (ran in 5.8s)"; `flutter test` → green
at the recorded run (`wave4-flutter-tests.log`: 68 tests at that point, before the
later UI pass); `flutter build windows --release` → `qat.exe` built
(`wave4-flutter-analyze.log`, `wave4-flutter-tests.log`,
`wave4-flutter-release-build.log`, `final-flutter-release-build.log`); the final
headless smoke (`final-smoke-headless.log`) and the earlier FFI smoke exercised init → zword analyze → RSI
template → kill switch armed → snapshot verified → proof exported
(`smoke-ffi-engine.log`). The HUD is **not** in the QAT Bench v0 claim; QB-09/QB-10
are `not_run`.

**Kill switch (preview):** `qat-hud` installs a `WH_KEYBOARD_LL` hook; two Escape
presses inside 900 ms set a sticky trigger. Through `qat-ffi` the trigger blocks new
`analyze` and `rsi synthesize` commands and is surfaced in the snapshot. It does
**not** revoke scope tokens, stop in-flight work or seal the ledger. `qat kill`
is a separate CLI switch for mediated MCP `tools/call`. The hook is Windows-only
and is not part of the benchmark claim.

### 3.4 QAT Labs Preview engines

| Crate | What is real | Tests |
|---|---|---|
| `qat-re` | wraps the Apache-2.0 **zword v0.2.3** binary through a bounded subprocess; typed-C pseudocode, CFG/call-graph derivation, artifact routing and argv allowlists, Frida/Rizin command builders | 25 passed; real zword integration included |
| `qat-forge` | intraprocedural C taint audit, libFuzzer harness generation, deterministic mutation campaigns, crash triage, real unified diffs and executed before/after patch verification | 39 passed |
| `qat-strike` | scope-gated recon control plane (not an offence framework), mission planner + hash-chained agent memory, JSON-RPC 2.0 stdio MCP client + `ScopedMcpRouter`, loopback operator broker, 36 bilingual prompt probes | 44 passed |
| `qat-ring0` + `qat-ring0-ebpf` | host-neutral BPF-LSM policy generation/evaluation, real UDP DNS sinkhole, real loopback HTTP decoy mesh, ledger/bus wiring | 87 passed; Windows decisions `enforced=false`, `backend="advisory"`; Linux loader type-checked only, **runtime UNVERIFIED** |
| `qat-rsi` | `wasm32-wasip2` tool synthesis, Wasmtime sandbox (fuel, epoch, memory, I/O caps), sandbox-verified hot mount, Ed25519-signed skill bundles | 32 passed (`wave3-rsi-tests.log`) |
| `qat-cybernetics` | discovery / crash / trap closed-loop coordinator over the engines | 3 passed (`wave2-ledger-cybernetics-retest.log`) |
| `qat-hud` | Windows GDI capture, UI Automation tree with password redaction, target binding + frame guard, Job Objects, debugger command allowlist, double-Esc hook | 85 passed in workspace run (70 unit, 9 contract, 6 env-gated); live capture/UIA/hook recorded in `crates/qat-hud/README.md` |
| `qat-ffi` | JSON service layer, snapshot projection, HUD command bridge | 1 passed; FFI smoke above |
| `qat-mesh` | QUIC mTLS loopback; different-CA and wrong-server-name rejected | 19 passed |
| `qat-router` | real loopback HTTP cloud path, optional ONNX fixtures, deterministic local survival | 51 passed |

These engines call `runtime.authorize(...)` before active work and append
evidence-classed nodes. That does not make them part of the v1.0.0 benchmark claim,
and several active operations (recon, fuzzing, instrumentation, Wasm synthesis) remain
dual-use or Linux-blocked. See the limitations in each crate README and
[THREAT_MODEL.md](THREAT_MODEL.md).

**Scope-gated MCP in one paragraph.** `qat-strike::McpClient` is a JSON-RPC 2.0 stdio
client speaking MCP protocol revision **2025-06-18** (newline framing, deadlines,
paginated `tools/list`, server-request handling). `ScopedMcpRouter` applies a catalog
facet gate and calls `runtime.authorize("mcp:<tool>", target)` **before** forwarding a
tool call; it can refuse unregistered tools when constructed with
`with_allow_unregistered(false)` (true by default). It is a client-side gate, not an
MCP server and not an MCP 2026-07-28 implementation; no conformance run exists.

**Wasm sandbox in one paragraph.** `qat-rsi` generates Rust guest source for a
`qat:tool@0.1.0` component (`run: (input: string) -> string`), builds it for
`wasm32-wasip2`, and runs it in a fresh Wasmtime store with no WASI filesystem,
network, environment, clock or randomness imports; fuel, wall-clock epoch, memory,
input and output caps apply. `HotToolRegistry` mounts only after every sandbox case
passes; a same-name mount hot-swaps atomically. Distilled skills are Ed25519-signed
bundles (`SKILL.md`, `tool.wasm`, `source.rs`, `skill.json`, `skill.sig`). The offline
backend is a deterministic template synthesizer, not a model; a cloud backend is
attempted only when `qat-router` selects a cloud route.

### 3.5 Inference router

`qat-router` is an optional component, not required to record, replay or verify.
`HybridRouter::route()` returns cloud only when an endpoint is configured, a key is
present (loopback endpoints may omit one), connectivity is not marked offline and
air-gap/forced-local are off. On any cloud transport/HTTP/protocol failure it returns a
**deterministic local-survival brief** (`finish_reason = "local_survival"`): a
structured message quoting the reason and request metadata. It is not a language
model and generates no answer. Optional ONNX files under `QAT_HOME/models`
(`embedding.onnx`, `anomaly.onnx`, `whisper_encoder.onnx`, `whisper_decoder.onnx`)
enable embeddings, anomaly scoring and Whisper sessions; missing files degrade to
hashing/statistics or `ModelUnavailable`. No local chat model exists.

### 3.6 QAT Bench v0

```
bench/qat-bench-v0/
  suite.json           12 pre-registered task cards (QB-01..QB-12), pass bars, trials n=5, seed 1337
  fixtures.lock.json   SHA-256 of 45 locked files (suite, cards, fixtures, goldens, graders, harness, schemas)
  tasks/QB-01..12      task cards; fixtures/goldens for the four ready tasks
  tools/               independent ledger oracle + deterministic suite builder
python/qat_bench/      run · verify · summary · claims check · lock check · list
bench/results/qat-bench-v0/<run-id>/   raw JSONL trials, artifacts, env, summary, RESULTS.md, SHA256SUMS
claims/CLAIMS.json     machine-readable claim register (L0/L1)
```

The recorded run is `20261220T143619Z__54e4851c__qatt__n5` (2026-12-20). QB-01..QB-04
passed 5/5 trials; QB-07 is BLOCKED (WSL2 not installed); seven preview tasks are
`not_run`. **Suite score 4/12**; no baseline was run. `python -m qat_bench claims
check` re-derives claims from the run and passes (6 claims, max level L1). Details:
[BENCHMARKS.md](BENCHMARKS.md), [CLAIMS.md](CLAIMS.md), [STANDARDS.md](STANDARDS.md).

## 4. On-disk layout

```
$QAT_HOME/                       default: %USERPROFILE%\.qat  (or ~/.qat on Unix)
  ledger.db                      SQLite WAL ledger
  keys/ledger.ed25519            ledger Ed25519 key (secret) — guard this
  keys/scope.ed25519             scope issuer Ed25519 key (secret)
  keys/scope-revocations.json    revocation tombstones
  keys/rsi-skills.ed25519        RSI skill signing key (created on first use)
  scopes/<uuid>.qat-scope        signed capability tokens
  proofs/                        optional default proof export location (FFI)
  models/                        optional user-supplied ONNX files
  re/zword-store/                zword decompiler store
  strike/agent_memory.json       hash-chained preview agent memory
  mesh/                          QUIC CA + node certificates
```

`QAT_HOME` takes precedence over the default. The CLI writes proofs to the path you
pass (`qat replay --proof`), relative to your current directory. Nothing here is
uploaded; QAT sends no telemetry.

## 5. Integrity chain at a glance

```
record fields + prev_hash + public_key
        │  canonical JSON (sorted keys, no whitespace)
        ▼
   preimage ──BLAKE3──▶ id = blake3 (content address)
        ├────SHA-256──▶ sha256
        └──Ed25519────▶ signature over the 32-byte BLAKE3 digest
        ▼
 SQLite WAL row (body also rkyv-encoded) + metadata head anchor
        ▼
 verify(): recompute every preimage / digest / signature / link / parent / anchor
        ▼
 Sijill bundle: snapshot + bundle_hash + bundle signature → offline `qat proof verify`
```

## 6. Trust boundaries and non-goals

- **Agent → QAT.** Trusted only when all active operations go through a QAT code path
  that calls `authorize` and records what happened. Unmediated shells/sockets are
  outside the boundary. QAT does not sandbox arbitrary code.
- **Operator → keys.** The operator's local files are the trust root. Whoever can read
  `QAT_HOME/keys` can sign. There is no HSM/KMS/remote signer and no separate recorder
  principal in v1.0.0.
- **Verifier → signer identity.** `qat proof verify` trusts the embedded public key unless pinned with `--public-key`.
  Pin a key out of band for identity; no external timestamp, transparency log or
  witness exists.
- **Windows → kernel.** No kernel enforcement occurs on Windows. `qat-ring0` marks
  decisions `enforced=false` / `backend="advisory"`. Linux eBPF code is
  `#[cfg(target_os = "linux")]`, type-checked only; no BPF object was built, loaded or
  attached. QAT Bench QB-07 is BLOCKED.
- **Model → truth.** Cloud output is a claim (`inferred` if recorded). Local survival
  is deterministic, not a model. No local LLM is bundled.
- **Evidence → completeness.** The proof is boundary evidence, not a claim of total
  coverage. Unrecorded actions cannot be disproved by QAT.

See [THREAT_MODEL.md](THREAT_MODEL.md) for the full threat/control/residual-risk table.

## 7. Source map

| Path | Contents |
|---|---|
| `crates/qat-{ledger,scope,core,cli,mesh,router}` | v1.0.0 trust spine and transports |
| `crates/qat-{hud,ffi,re,forge,strike,ring0,ring0-ebpf,rsi,cybernetics}` | QAT Labs Preview engines |
| `app/` | Flutter Windows HUD; `app/rust` = `qat_core` FFI cdylib; `app/lib` = views/state/widgets |
| `rsi-tool-template/` | `#![no_std]` Wasm guest template (standalone workspace) |
| `bench/qat-bench-v0/` · `python/qat_bench/` | pre-registered benchmark suite, harness, graders |
| `bench/results/qat-bench-v0/` | recorded run (raw JSONL, proofs, summary, RESULTS.md) |
| `claims/` · `docs/CLAIMS.md` · `docs/BENCHMARKS.md` | claim register and measured results |
| `schemas/` | JSON Schema 2020-12 descriptions: Sijill, scope token, operator decision, bench result |
| `docs/QAT_PROOF_SPEC.md` | authoritative `qat-sijill/1` format and verification algorithm |
| `docs/INSTALL.md` · `docs/RELEASE.md` | install and release pipeline |
| `docs/LICENSING` docs | `LICENSE`, `NOTICE`, `CREDITS.md`, `THIRD_PARTY_NOTICES.md`, `docs/LICENSE_COMPLIANCE.md`, `docs/PROVENANCE.md` |
| `.state/evidence/` | gate logs cited throughout the docs (local build-host logs) |
