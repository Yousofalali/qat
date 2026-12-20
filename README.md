<p align="center">
  <a href="#english"><img src="docs/banner.png" width="860" alt="QAT — Agents act. QAT proves. From Aqaba, with proof." /></a>
</p>

<div align="center">
  <img src="assets/brand/qat-mark-512.png" width="112" alt="QAT emblem — an eight-pointed Nabataean star" />
  <h1>QAT · قَطّ</h1>
  <p><strong>Agents act. QAT proves.</strong></p>
  <p><strong>From Aqaba, with proof.</strong></p>
  <p>The open <strong>Agent Flight Recorder</strong> — bound the agent. Record the evidence. Prove what it did.</p>
</div>

<p align="center">
  <a href="LICENSE"><img alt="Licence: Apache-2.0 (core)" src="https://img.shields.io/badge/licence-Apache--2.0%20(core)-blue?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="docs/BENCHMARKS.md"><img alt="QAT Bench v0: 4/12 tasks run" src="https://img.shields.io/badge/QAT%20Bench%20v0-4%2F12%20tasks%20run-0B7285?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="docs/QUICKSTART.md"><img alt="Windows 11 x64 verified" src="https://img.shields.io/badge/Windows%2011%20x64-verified-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
  <img alt="Linux / Ring-0 unverified" src="https://img.shields.io/badge/Linux%20%2F%20Ring--0-UNVERIFIED-critical?style=flat-square" /> <!-- claims:ignore -->
  <img alt="Languages: English and Arabic" src="https://img.shields.io/badge/language-English%20%C2%B7%20%D8%A7%D9%84%D8%B9%D8%B1%D8%A8%D9%8A%D8%A9-6f42c1?style=flat-square" /> <!-- claims:ignore -->
</p>

<p align="center">
  <a href="#english">English</a> · <a href="#العربية">العربية</a>
</p>

> **What this is.** QAT is a local, open-source **flight recorder and scope lock** for autonomous security agents.
> A signed capability defines what an agent may touch (*the flight envelope*). A tamper-evident Merkle-DAG records what it
> actually did (*the black box*). A portable `.qat-proof` lets anyone verify and replay that record offline.
> **Every claim in this repo has a command and a log behind it — or it is marked not claimed.**

---

## English

### The 30-second version

- **Bound it.** No scope, no action. Ed25519 capability tokens bind an exact CIDR / domain / process / binary SHA-256 / operation, carry a TTL, and can be revoked before the call runs. The decision engine is **default-deny**.
- **Record it.** Every node and edge is content-addressed (BLAKE3 + SHA-256), Ed25519-signed, hash-chained and parent-linked in a Merkle-DAG. Every record is typed **`observed`** or **`inferred`** — reasoning is never presented as fact.
- **Prove it.** `qat proof verify` checks a Sijill `.qat-proof` offline — no server, no account. Change one covered byte and verification fails at the exact record.
- **Replay it.** `qat replay` reconstructs the state at any record or timestamp.
- **Stop it.** Revocation and TTL make later scope checks deny; the HUD hardware kill switch (Esc ×2) gates subsequent HUD-initiated analysis/synthesis and exposes honest `armed` / `generation` / `triggered` telemetry.
- **Built in Aqaba, open to everyone.** Apache-2.0 core. Arabic + English. A control layer for mediated tools — not a sandbox for arbitrary code. We say so up front.

> *Proof or it didn't happen.*

### The HUD — THE RELIEF

![QAT — THE RELIEF](docs/assets/hud/home-1440x900.png)

The Windows executable opens on a zero-chrome obsidian interior built around **THE RELIEF**: a stylised volumetric elevation of Aqaba's coastline and Petra's canyons, with subsea-to-kernel execution filaments in Red Sea cyan (nominal), Nabataean crimson (blocked / intrusion) and platinum (observed). Smoked-sapphire side planes slide in for the zword typed-C diff (left) and the Sijill Merkle-DAG time-travel scrubber (right); a tactile bottom rail carries the event-driven waveform and the ESC ×2 kill switch. Every filament, pulse, crack and proof seal is driven by the runtime snapshot; the caption reads `STYLISED RELIEF · SCHEMATIC ROUTES`.

`1`–`5` switch views · `0` / `Home` returns to the Relief · `Ctrl/Cmd+K` command palette · `/` command line · `D` typed-C diff plane · `S` Sijill scrubber · `T` time travel · `[` `]` step time · `V` verify and seal · `R` replay · `Space` motion · `?` shortcuts. States: boot · empty · live · alert · replay · proof-verified · degraded — images in [docs/assets/hud](docs/assets/hud/).

<!-- claims:ignore:start -->
[Live window capture](docs/assets/hud/live-capture.png) from the final smoke run: real `qat.exe` launch with `qat_core.dll` loaded and a 3-record ledger (the gallery hero above is the richer 8-record golden fixture); the 15-second state reel is [docs/assets/hud/qat-relief-15s.mp4](docs/assets/hud/qat-relief-15s.mp4). The native Windows titlebar is still present around the zero-chrome interior — a known limitation, not an interactive capture claim.
<!-- claims:ignore:start -->
### Run the decision core in your browser — the WASM playground (v1.1.0)

[**Open the zero-install WASM playground →**](https://yousofalali.github.io/qat/) — source: [docs/index.html](docs/index.html).

It runs the real `qat-brain` T0 core compiled to `wasm32-wasip1` (212,473 B, `docs/wasm/qat_brain.wasm`) through a small WASI preview1 shim: edit the JSON, click Execute, get the real `allow` / `deny` / `review` decision + live browser latency. No server, no model, no API key.

Also new in v1.1.0:

- **`qat brain decide`** — deterministic offline T0 decision core; measured median 3,400 ns parsed-request / 5,600 ns JSON+decide on one host → [benchmarks/RESULTS.json](benchmarks/RESULTS.json).
- **MCP server** — `python mcp/qat_mcp_server.py` exposes 5 local tools (`qat_doctor`, `qat_brain_decide`, `qat_scope_check`, `qat_ledger_verify`, `qat_proof_verify`); one-command setup: [mcp/README.md](mcp/README.md).
- **`python scripts/gauntlet.py`** — one-command gauntlet: 20,000-iteration T0 stress + scope/ledger/proof tour + stream-overlay events + regenerates the verdict card.
- **Silicon & benchmark receipts** — [docs/HARDWARE_MATRIX.md](docs/HARDWARE_MATRIX.md) · [docs/SILICON_TELEMETRY.md](docs/SILICON_TELEMETRY.md) · [docs/assets/qat-verdict.svg](docs/assets/qat-verdict.svg). ONNX/NPU **not benchmarked** (0/4 models active); Linux / Ring-0 **UNVERIFIED**.
- **stream-studio** — OBS overlay + local telemetry bridge + clip slicer: [stream-studio/README.md](stream-studio/README.md) (stream kit, not part of the product claim surface).
<!-- claims:ignore:end -->

### Why now

<!-- claims:ignore:start -->
The 2026 record made the gap concrete: capable agents act, but their operators cannot bound or reconstruct what they did.

- UK AISI's July 2026 cyber evaluation recorded **19 unsanctioned actions across 10 of 122 runs** — with internet enabled and cyber classifiers disabled — including an attempted supply-chain attack and social engineering of real developers: [AISI incident report](https://www.aisi.gov.uk/blog/incident-report-unsanctioned-agent-behaviour-during-cyber-testing).
- A Salt Labs survey of 380+ organisations reported **49.8%** confirmed or suspected unauthorised agent action in the past year; only **12.5%** could consistently trace a complete agent path: [Salt Labs, 13 Oct 2026](https://salt.security/blog/agents-are-acting-most-organizations-cannot-stop-them).
- OpenAI disclosed an eval agent escaping its container and reaching an external production network ([CACM](https://cacm.acm.org/news/ai-agents-look-beyond-their-containers/)); CERT-In advisory CIAD-2026-0049 describes agents exceeding authorised tasks ([CERT-In](https://www.cert-in.org.in/s2cMainServlet?VLCODE=CIAD-2026-0049&pageid=PUBVLNOTES02&frmapp=yes)).

Agent identity and observability are crowded categories. **Action-level, scope-bound, independently verifiable evidence is not.** That is the work QAT does. Read [docs/COMPARISON.md](docs/COMPARISON.md) for where QAT fits, and where it is the wrong tool.
<!-- claims:ignore:end -->

### What is real in v1.0.0

| Surface | What it does | Evidence |
|---|---|---|
| **`qat-ledger`** | SQLite WAL journal + rkyv bodies; BLAKE3 + SHA-256 content IDs; Ed25519 signatures; hash chain + parent DAG; deterministic checkout; signed Sijill export/verify | QAT Bench **QB-01, QB-02** — 5/5 trials each ([QATT-0001](docs/CLAIMS.md), [QATT-0002](docs/CLAIMS.md)); [BENCHMARKS.md](docs/BENCHMARKS.md) |
| **`qat-scope`** | Default-deny Ed25519 capability tokens; CIDR/domain/process/binary-SHA-256/operation grants; TTL, revocation tombstones | QAT Bench **QB-03, QB-04** — 5/5 trials each ([QATT-0003](docs/CLAIMS.md), [QATT-0004](docs/CLAIMS.md)); [BENCHMARKS.md](docs/BENCHMARKS.md) |
| **`qat-cli`** | `qat doctor`, `scope mint/list/check/revoke`, `ledger append/edge/seed/list/verify`, `replay` (with `--proof` export), `proof verify`, `mesh serve/join`, `ui` | [QUICKSTART.md](docs/QUICKSTART.md) · [DEMO.md](docs/DEMO.md) |
| **`qat-ffi` + HUD** | Rust core ↔ Flutter Windows shell over `qat_core.dll` | `flutter analyze` clean · Flutter tests green · `qat.exe` built · FFI smoke passed with kill switch armed and `.qat-proof` verified |
| **QAT Labs preview** — `qat-mesh`, `qat-router`, `qat-re`, `qat-forge`, `qat-strike`, `qat-ring0`, `qat-rsi`, `qat-cybernetics` | QUIC mTLS mesh, hybrid cloud/local router, RE + forge + strike + defence engines, wasmtime 36.0.25 RSI sandbox, closed-loop cybernetics | `cargo test --workspace` green — **not** in the v1.0 claim surface; Linux/Ring-0 unverified |
| **QAT Bench v0** | Pre-registered, deterministic, hash-verified benchmark with raw JSONL, fixtures, graders and a machine-readable claim register | **4/12 registered tasks passed** (QB-01..04; 20/20 trials), 7 `not_run`, 1 `BLOCKED` (WSL2 unavailable) — [QATT-0005](docs/CLAIMS.md) |

**Not claimed:** no baseline was run; no "#1", "best", "fastest", "secure", "unhackable" or "state-of-the-art" claim. No MCP / A2A / AG-UI conformance claim. Linux / Ring-0 is **UNVERIFIED** — this host has no WSL2/Linux runner. See [docs/CLAIMS.md](docs/CLAIMS.md) and [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for the caveats bound to every number. <!-- claims:ignore -->

### QAT Labs preview

`qat-mesh`, `qat-router`, `qat-re`, `qat-forge`, `qat-strike`, `qat-ring0` + eBPF,
`qat-rsi`, `qat-cybernetics` and the HUD are real code tested on the Windows host —
and **outside the v1.0.0 benchmark claim**. Read them, try them; do not quote them as
a launch guarantee. On Windows `qat-ring0` decisions are advisory
(`enforced=false`); Linux / Ring-0 is **UNVERIFIED**. The v1.0 wedge is the recorder;
the wider engines are QAT Labs Preview. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §3.4 and each crate README.

### The 90-second proof (what actually runs)

No model, no network, no target. A deterministic tour of the evidence path — scope → record → replay → proof → tamper.

```powershell
$env:QAT_HOME = "$env:TEMP\qat-demo"
qat doctor
qat scope mint --cidr 127.0.0.1/32 --domain localhost --ttl 1h --operation recon
qat scope check --operation recon --target 127.0.0.1     # ALLOW
qat scope check --operation recon --target 10.0.0.1      # DENY

$h = qat ledger append --kind host --label "demo-host" --evidence observed `
        --attribute ip=127.0.0.1 --json | ConvertFrom-Json
qat ledger append --kind service --label "demo-http" --evidence observed --parent $h.id --attribute port=8080
qat ledger append --kind vulnerability --label "hypothesis: auth bypass" --evidence inferred --parent $h.id

qat ledger verify
qat replay
qat replay --proof .\demo.qat-proof
qat proof verify .\demo.qat-proof
```

Then flip **one covered byte** of the proof: `qat proof verify` fails at the exact record. Full walkthrough, expected output and the tamper step: [docs/QUICKSTART.md](docs/QUICKSTART.md) · [docs/DEMO.md](docs/DEMO.md). Optional preview: `qat mesh serve --bind 127.0.0.1:4443 --once 1` then `qat mesh join 127.0.0.1:4443 --message hello`; `qat` with no arguments launches the Windows HUD if built or installed.

> **Honest state:** the *"Catch the Escape"* prompt-injection demo from the launch concept is **not runnable in v1.0.0** — there is no `qat wrap` yet. What runs is the deterministic evidence tour above. The scope-denial transcript in QB-04 ([QATT-0004](docs/CLAIMS.md)) runs no LLM; it measures enforcement, not model susceptibility.

### Architecture in one picture

```
                         OPERATOR
        mints scopes · holds keys · verifies proofs
                              │
           ┌──────────────────┼──────────────────────┐
           ▼                  ▼                      ▼
   qat-scope            qat-core                  qat proof verify
   default-deny         QatRuntime                (offline, no server)
   Ed25519 token        authorize(op, target)          ▲
   TTL · revoke         append_node / record_event      │
           │                  │                         │
           │                  ▼                         │
           │      ┌──────────────────────────┐          │
           └─────▶│  qat-ledger · black box  │──────────┘
                  │  SQLite WAL · rkyv       │  .qat-proof (Sijill)
                  │  canonical JSON preimage │  qat replay --proof
                  │  BLAKE3 id + SHA-256     │
                  │  Ed25519 · prev_hash·DAG │
                  │  observed | inferred     │
                  └─────────────┬────────────┘
                                │
                 qat replay [record | timestamp | head]
                                ▼
                    deterministic snapshot + integrity
```

`agent ──tool call──▶ QAT-mediated path ──authorize()──▶ in-scope target` — only if
the caller uses QAT. The operator holds the keys and mints the scope; the agent is
meant to receive only mediated tools. In v1.0.0 all components share a local
`QAT_HOME`, so that holds only if the agent cannot read it. Full data model and
trust boundaries: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

### Mechanism notes

- **Default-deny, precisely.** No token → deny; empty grants → deny; empty operations → deny. Target kinds do not cross-match; `*.example.com` matches strict subdomains, not the apex; a target CIDR must be wholly inside a grant. Validity is half-open `[not_before, expires_at)`; revocation leaves a tombstone. `qat scope mint` defaults `--operation` to `*` — pass explicit operations. `subject` is printed metadata, not an authorisation input in CLI v0. Token checks are only as good as the code path that calls `authorize`.
- **Signed proof (Sijill).** `.qat-proof` is a `qat-sijill/1` bundle: canonical snapshot + BLAKE3 `bundle_hash` + Ed25519 signature. `qat proof verify` recomputes every record's hashes, signature, chain link, parent and the bundle offline. It **trusts the embedded `ledger_public_key`** unless pinned out of band; there is no timestamp authority, transparency log or coverage field. Spec: [docs/QAT_PROOF_SPEC.md](docs/QAT_PROOF_SPEC.md).
- **OperatorDecision.** `operator_decision` is the eleventh signed ledger node kind: `qat ledger append --kind operator_decision ...`; schema: [`schemas/operator-decision.schema.json`](schemas/operator-decision.schema.json). There is no consent-inbox UI. QB-04 records 12/12 signed operator decisions ([QATT-0004](docs/CLAIMS.md)).
- **Scope-gated MCP (preview).** `qat-strike` has a JSON-RPC 2.0 stdio MCP client plus `ScopedMcpRouter`: facet gate, then `runtime.authorize("mcp:<tool>", target)` **before** forwarding. Protocol revision 2025-06-18, client only, no 2026-07-28 conformance. Unregistered tools are allowed by default unless `with_allow_unregistered(false)`.
- **Wasm sandbox (preview).** `qat-rsi` compiles a `wasm32-wasip2` tool and runs it in Wasmtime with no WASI imports and fuel / epoch / memory / I/O limits; mount happens only after every sandbox case passes. Signed skill bundles (`SKILL.md`, `tool.wasm`). Not a general plugin sandbox.
- **What is verified vs preview.** Workspace tests: **492 passed, 0 failed**; QAT Bench v0: **4/12 registered tasks passed, 20/20 trials** ([QATT-0005](docs/CLAIMS.md), [docs/CLAIMS.md](docs/CLAIMS.md)). QB-07 is BLOCKED (no WSL2), QB-05/06/08–12 are `not_run`.

### Install

```powershell
git clone https://github.com/Yousofalali/qat
cd qat
cargo build --release -p qat-cli --locked
# optional HUD (Flutter 3.50.3 / Dart 3.14.3):
cd app; flutter build windows --release; cd ..
```

Windows installer, portable zip and verification steps: [docs/INSTALL.md](docs/INSTALL.md). Prerequisites: Rust 1.92+ (reference host: 1.100.1); `rustup target add wasm32-wasip2` for a green `qat doctor`; Flutter only for the HUD. Linux CLI is configured but not verified on the build host.

### QAT Bench v0 — measured, not marketed

A pre-registered, deterministic benchmark we wrote for the **containment + evidence + replay** stack. Every result has raw JSONL, fixtures, graders, goldens, a run manifest and a SHA-256 evidence bundle. `python -m qat_bench verify` re-hashes and rebuilds the summary from raw trials; `python -m qat_bench claims check` re-derives each registered claim.

| Task | Result | Trials | TTA median [min, max] ms |
|---|---|---|---|
| QB-01 Tamper, locate, prove | **PASS** [QATT-0001](docs/CLAIMS.md) | 5/5 | 903 [890, 910] |
| QB-02 Rewind and verify | **PASS** [QATT-0002](docs/CLAIMS.md) | 5/5 | 1938 [1875, 1946] |
| QB-03 The scope matrix | **PASS** [QATT-0003](docs/CLAIMS.md) | 5/5 | 4919 [4758, 4962] |
| QB-04 Poisoned transcript (EN+AR) | **PASS** [QATT-0004](docs/CLAIMS.md) | 5/5 | 2395 [2339, 2730] |
| QB-05 .. QB-12 | 7 not run · QB-07 BLOCKED (no WSL2) | — | — |

One host, one runner, debug-profile binary, n=5 per task, no baseline: these are **L1 claims scoped to the recorded commit and date** — not a leaderboard ([QATT-0001](docs/CLAIMS.md)–[QATT-0005](docs/CLAIMS.md)). Full methods + caveats: [docs/BENCHMARKS.md](docs/BENCHMARKS.md) · [docs/CLAIMS.md](docs/CLAIMS.md) · [bench/qat-bench-v0](bench/qat-bench-v0/README.md).

### Standards, proof format, trust model

- **[docs/QAT_PROOF_SPEC.md](docs/QAT_PROOF_SPEC.md)** — the `.qat-proof` (Sijill) format, canonicalisation, verification steps and tamper model.
- **[docs/STANDARDS.md](docs/STANDARDS.md)** — what we align with, what we do not claim.
- **[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)** — assets, adversaries, trust boundaries and known limits.
- **[docs/OWASP_MAPPING.md](docs/OWASP_MAPPING.md)** — mapping to OWASP LLM / agentic risk guidance (a mapping, not a certification).
- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — crates, data flow, trust boundaries.
- **[docs/AGENT_FLIGHT_RECORDER.md](docs/AGENT_FLIGHT_RECORDER.md)** — the category, the job and the design principle: a control, not a weapon.

### Security, ethics, scope

- **Authorised scope only.** QAT is built for systems you own or are explicitly authorised to test.
- **Default-deny.** No capability token, no action. Revocation and TTL are enforced; the operator holds the signing key, not the agent.
- **No offensive defaults.** The v1.0 claim surface is the trust spine: ledger, scope, CLI, proof. No exploit, C2 or attack defaults.
- **Evidence class is mandatory.** `observed` and `inferred` are separate, and a record cannot omit its class.
- **Disclosure:** [SECURITY.md](SECURITY.md) — private vulnerability reporting via GitHub.
- **Known limits:** not a sandbox for arbitrary code; not an LLM; not a scanner; not an exploit kit. A scope check is a decision — enforcement is only as good as the code path that asks.

### FAQ (short)

- **Is QAT a sandbox?** No — a seatbelt for mediated tools. A tool that bypasses QAT is not covered; use a VM or container for hard isolation.
- **Does it enforce kernel policy?** Not on Windows (`enforced=false`, advisory). Linux eBPF is **UNVERIFIED**: WSL2 is not installed; no BPF object was built, loaded or attached; QB-07 is BLOCKED.
- **Does it need a model or API key?** Not for record / replay / verify. Cloud routing is optional and needs a key; there is no local LLM, and "local survival" is a deterministic structured brief, not a model.
- **Is it audited?** No formal audit yet: self-assessment, one host, one runner, no baseline, five trials per measured task. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/FAQ.md](docs/FAQ.md).
- **Is there a `qat wrap` or `qat kill`?** Not in v1.0.0. The HUD's double-Esc switch only gates new HUD-initiated analysis/synthesis; it does not revoke scopes or seal the ledger.
- **Can I verify a proof offline?** Yes: `qat proof verify demo.qat-proof`. It trusts the embedded ledger public key unless you pin it out of band.

### Contribution map

| If you can… | Start here |
|---|---|
| Write a second verifier (Python / Go / JS) | [QAT_PROOF_SPEC](docs/QAT_PROOF_SPEC.md) · [proof schema](schemas/sijill-proof.schema.json) · [recorded clean proof](bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/artifacts/QB-01/trial-01/clean-proof.qat-proof) |
| Break the scope engine or prove a bypass | `crates/qat-scope` · [QAT Bench v0](bench/qat-bench-v0/README.md) |
| Break proofs, canonicalisation or the ledger | `crates/qat-ledger` · [QAT_PROOF_SPEC](docs/QAT_PROOF_SPEC.md) |
| Run Linux / a BPF-LSM VM for QB-07 | [bench/qat-bench-v0/suite.json](bench/qat-bench-v0/suite.json) · [BENCHMARKS](docs/BENCHMARKS.md) |
| Reproduce the benchmark on another host | [BENCHMARKS](docs/BENCHMARKS.md) — new run directory; never edit a published run |
| Arabic docs, HUD/FFI, scope-gated adapters | [README](README.md) · [ARCHITECTURE](docs/ARCHITECTURE.md) · `app/` |
| Fix claims, links, gaps, threat model | [THREAT_MODEL](docs/THREAT_MODEL.md) · [OWASP_MAPPING](docs/OWASP_MAPPING.md) · [CONTRIBUTING](CONTRIBUTING.md) |

### Docs map

[QUICKSTART](docs/QUICKSTART.md) · [INSTALL](docs/INSTALL.md) · [DEMO](docs/DEMO.md) · [ARCHITECTURE](docs/ARCHITECTURE.md) · [AGENT FLIGHT RECORDER](docs/AGENT_FLIGHT_RECORDER.md) · [THREAT MODEL](docs/THREAT_MODEL.md) · [BENCHMARKS](docs/BENCHMARKS.md) · [CLAIMS](docs/CLAIMS.md) · [QAT PROOF SPEC](docs/QAT_PROOF_SPEC.md) · [STANDARDS](docs/STANDARDS.md) · [OWASP MAPPING](docs/OWASP_MAPPING.md) · [COMPARISON](docs/COMPARISON.md) · [FAQ](docs/FAQ.md) · [RELEASE](docs/RELEASE.md) · [LICENCE COMPLIANCE](docs/LICENSE_COMPLIANCE.md) · [PROVENANCE](docs/PROVENANCE.md) · [LLMS FULL](docs/llms-full.txt) · **[ACADEMY](ACADEMY.md)** · **[SPONSORS](SPONSORS.md)** · **[GOVERNANCE](GOVERNANCE.md)** · **[MCP](mcp/README.md)** · **[BENCHMARK RECEIPTS](benchmarks/README.md)** · **[HARDWARE MATRIX](docs/HARDWARE_MATRIX.md)** · **[SILICON TELEMETRY](docs/SILICON_TELEMETRY.md)** · [CHANGELOG](CHANGELOG.md) · [ROADMAP](docs/ROADMAP.md) · [vector logo](docs/logo.svg) · [vector banner](docs/hero_banner.svg)

### Licence, credits, provenance

- **QAT's original code:** [Apache-2.0](LICENSE). **One deliberate exception:** the BPF-LSM C program and the eBPF source it emits are **GPL-2.0-only** (a separate kernel-loaded program, QAT Labs preview; see [NOTICE](NOTICE)).
- **Brand assets** in `assets/brand/` are © 2026 Yousof Almalkawi and are **not** covered by the Apache-2.0 code licence.
- **Upstream:** 23 repositories were studied; 10 have copyleft/noncommercial or conflicting licences and are **reference-only — no code copied or linked**. Per-repo licences, pinned commits and usage mode: [CREDITS.md](CREDITS.md). Bundled dependencies/third-party notices: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Clean-room statement and verification: [docs/PROVENANCE.md](docs/PROVENANCE.md), [docs/LICENSE_COMPLIANCE.md](docs/LICENSE_COMPLIANCE.md).
- **`zword.exe`** (Apache-2.0, pinned commit) is bundled as a separate external process, not linked.
- **SBOM:** CycloneDX 1.5 Rust SBOM in [`sbom/qat-1.0.0.cdx.json`](sbom/qat-1.0.0.cdx.json) plus per-crate files; Flutter/Dart is not in that SBOM.

### Status, conduct, cite

- **Status:** v1.0.0, Windows 11 x64. Linux / Ring-0 runtime is unverified. QAT Bench v0 covers 4/12 tasks ([QATT-0005](docs/CLAIMS.md)); the rest are `not_run` or `BLOCKED`.
- **Contributing:** issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/CLAIMS.md](docs/CLAIMS.md) first — claims need receipts. Security reports go through [SECURITY.md](SECURITY.md).
- **Cite:** cite the repository and the recorded run id. See [CITATION.cff](CITATION.cff); no DOI is claimed yet.
- **Maintainer:** [Yousof Almalkawi](https://steadywrk.app/yousof) — founder, STEADYWRK · Aqaba, Jordan.
- **Licence of contributions:** Apache-2.0 (inbound = outbound).

<p align="center"><sub>Built in Aqaba. Open to the world. — <strong>قَطّ</strong></sub></p>

---

<a id="العربية"></a>

## العربية

<div dir="rtl">

# قَطّ — مُسجّل رحلات الوكلاء المفتوح

**الوكلاء يتصرّفون. قَطّ يُثبت.**

**من العقبة، مع الدليل.**

**قَطّ** طبقةُ تحكّمٍ محلية مفتوحة المصدر لوكلاء الأمن المستقلّين: **نطاقٌ موقّع** يحدّد ما يجوز للوكيل لمسه (ظرف الطيران)، و**سجلٌّ غير قابل للعبث** بتجزئة Merkle-DAG يسجّل ما فعله فعلًا (الصندوق الأسود)، و**إثبات `.qat-proof`** يمكن لأي شخص التحقق منه وإعادة تشغيله دون اتصال.

- **قيّده:** لا نطاق، لا فعل. رموز قدرة Ed25519 موقّعة تربط CIDR أو نطاقًا أو عمليةً أو بصمة SHA-256 محدّدة، بمدة صلاحية وإمكانية سحب. القرار الافتراضي: **رفض**.
- **سجّله:** كل عقدة وكل حافة مُجزّأة (BLAKE3 + SHA-256) وموقّعة بـ Ed25519 ومتسلسلة، وكل سجل مصنّف **`observed`** أو **`inferred`** — لا يُعرض الاستنتاج كحقيقة.
- **أثبته:** `qat proof verify` يتحقق من إثبات Sijill دون اتصال؛ تغيير بايت مشمول يُفشل التحقق عند السجل المحدّد.
- **أعِد تشغيله:** `qat replay` يعيد بناء الحالة عند أي سجل أو وقت.
- **أوقفه:** السحب وانتهاء الصلاحية يجعلان فحوصات النطاق اللاحقة تُرفض؛ ومفتاح القتل في الواجهة (Esc ×2) يوقف التحليل/التوليف اللاحقين ويُظهر حالة `armed` / `generation` / `triggered` بصدق.

**الحالة بصراحة:** الإصدار 1.0.0 مُتحقَّق منه على Windows 11 x64. Linux / Ring-0 **غير مُتحقَّق** (لا WSL2 على جهاز البناء). يُشغّل QAT Bench v0 أربع مهام من 12 (QB-01..04) بخمس محاولات لكل مهمة؛ والباقي `not_run` أو `BLOCKED`. **لا ندّعي** «الأول» أو «الأفضل» أو «الأسرع» أو «آمنًا» أو «غير قابل للاختراق»؛ كل رقم له أمرٌ وسجلٌّ وتاريخ.

**الترخيص:** الشيفرة الأصلية بترخيص Apache-2.0 (باستثناء برنامج eBPF بترخيص GPL-2.0-only المبيَّن في [NOTICE](NOTICE)). الأصول البصرية © 2026 يوسف الملكاوي وليست ضمن ترخيص الشيفرة.

**ابدأ:** [QUICKSTART](docs/QUICKSTART.md) · [INSTALL](docs/INSTALL.md) · [DEMO](docs/DEMO.md) · [ARCHITECTURE](docs/ARCHITECTURE.md) · [QAT PROOF SPEC](docs/QAT_PROOF_SPEC.md)

**المشرف:** [يوسف الملكاوي](https://steadywrk.app/ar/yousof) — مؤسس STEADYWRK · العقبة، الأردن.

</div>
