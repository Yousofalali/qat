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
  <a href="https://doi.org/10.5281/zenodo.25463794"><img alt="DOI: 10.5281/zenodo.25463794" src="https://zenodo.org/badge/DOI/10.5281/zenodo.25463794.svg" /></a> <!-- claims:ignore -->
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

**Try it now:** [QAT Shield demo](#qat-shield--30-second-attack-simulation) · [WASM playground](https://yousofalali.github.io/qat/) · [forensic verifier](https://yousofalali.github.io/qat/verify.html) · [5-level arena](https://yousofalali.github.io/qat/arena.html) · [MCP server (stdio)](mcp/README.md) · [90-second proof](#the-90-second-proof-what-actually-runs) · [compliance pack](docs/compliance/README.md) · [https://qat.steadywrk.app](https://qat.steadywrk.app)

**One-line install:** Linux/macOS `curl -fsSL https://raw.githubusercontent.com/Yousofalali/qat/main/install.sh | bash` · Windows `irm https://raw.githubusercontent.com/Yousofalali/qat/main/install.ps1 | iex` · source `git clone https://github.com/Yousofalali/qat && cd qat && cargo build --release -p qat-cli --locked`. Prefer the browser? The playground runs the real `qat-brain` T0 core with no install. Canonical site: [https://qat.steadywrk.app](https://qat.steadywrk.app).

<!-- Structured data (JSON-LD): entity graph + the genuine README FAQ. Companion copy: docs/assets/qat-schema.jsonld. GitHub's README renderer strips script tags; the JSON stays in the raw file. -->
<!-- claims:ignore:start -->
<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@graph": [
    {
      "@type": "Organization",
      "@id": "https://steadywrk.app/#organization",
      "name": "STEADYWRK",
      "url": "https://steadywrk.app/",
      "founder": { "@id": "https://steadywrk.app/yousof#person" },
      "sameAs": ["https://github.com/Yousofalali"]
    },
    {
      "@type": "Person",
      "@id": "https://steadywrk.app/yousof#person",
      "name": "Yousof Almalkawi",
      "alternateName": ["Yousof Alali", "يوسف الملكاوي"],
      "url": "https://steadywrk.app/yousof",
      "sameAs": [
        "https://steadywrk.app/yousof",
        "https://steadywrk.app/ar/yousof",
        "https://github.com/Yousofalali"
      ],
      "worksFor": { "@id": "https://steadywrk.app/#organization" },
      "knowsAbout": ["AI agent security", "agent flight recorder", "digital forensics", "cyber defense"]
    },
    {
      "@type": "SoftwareSourceCode",
      "@id": "https://github.com/Yousofalali/qat#software",
      "name": "QAT (قَطّ) — the open Agent Flight Recorder",
      "description": "A local-first agent flight recorder: signed default-deny capability scope, tamper-evident evidence ledger, deterministic replay, and portable .qat-proof bundles verifiable offline.",
      "codeRepository": "https://github.com/Yousofalali/qat",
      "url": "https://github.com/Yousofalali/qat",
      "sameAs": ["https://github.com/Yousofalali/qat"],
      "programmingLanguage": ["Rust", "Dart", "Python"],
      "runtimePlatform": ["Windows 11 x64"],
      "license": "https://www.apache.org/licenses/LICENSE-2.0",
      "version": "2.4.0",
      "author": { "@id": "https://steadywrk.app/yousof#person" },
      "publisher": { "@id": "https://steadywrk.app/#organization" },
      "keywords": ["agent flight recorder", "agent security", "tamper-evident ledger", "Ed25519", "BLAKE3", "offline proof", "MCP server"]
    },
    {
      "@type": "SoftwareApplication",
      "@id": "https://yousofalali.github.io/qat/#app",
      "name": "QAT — Agent Flight Recorder",
      "description": "Zero-install WASM playground for QAT's qat-brain T0 decision core; the repository ships the CLI, HUD and stdio MCP server.",
      "applicationCategory": "SecurityApplication",
      "operatingSystem": "Windows 11 x64",
      "url": "https://yousofalali.github.io/qat/",
      "softwareVersion": "2.4.0",
      "isAccessibleForFree": true,
      "license": "https://www.apache.org/licenses/LICENSE-2.0",
      "offers": { "@type": "Offer", "price": "0", "priceCurrency": "USD" },
      "author": { "@id": "https://steadywrk.app/yousof#person" }
    }
  ]
}
</script>
<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "FAQPage",
  "@id": "https://github.com/Yousofalali/qat#faq",
  "mainEntity": [
    {
      "@type": "Question",
      "name": "Is QAT a sandbox?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "No — a seatbelt for mediated tools. A tool that bypasses QAT is not covered; use a VM or container for hard isolation."
      }
    },
    {
      "@type": "Question",
      "name": "Does it enforce kernel policy?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "Not on Windows (enforced=false, advisory). Linux eBPF is UNVERIFIED: WSL2 is not installed; no BPF object was built, loaded or attached; QB-07 is BLOCKED."
      }
    },
    {
      "@type": "Question",
      "name": "Does it need a model or API key?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "Not for record / replay / verify. Cloud routing is optional and needs a key; there is no local LLM, and \"local survival\" is a deterministic structured brief, not a model."
      }
    },
    {
      "@type": "Question",
      "name": "Is it audited?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "No formal audit yet: self-assessment, one host, one runner, no baseline, five trials per measured task. See docs/THREAT_MODEL.md and docs/FAQ.md."
      }
    },
    {
      "@type": "Question",
      "name": "Is there a qat wrap or qat kill?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "Not shipped as of v2.4.0. The HUD's double-Esc switch only gates new HUD-initiated analysis/synthesis; it does not revoke scopes or seal the ledger."
      }
    },
    {
      "@type": "Question",
      "name": "Can I verify a proof offline?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "Yes: qat proof verify demo.qat-proof. It trusts the embedded ledger public key unless you pin it with --public-key <64-hex>."
      }
    }
  ]
}
</script>
<!-- claims:ignore:end -->

---

## English

### v2.4.0 — the current release

**QAT v2.4.0** is current ([release](https://github.com/Yousofalali/qat/releases/tag/v2.4.0)). The v2.2.0 release, which this tree still includes, added the following on top of the v1.2 Agent Firewall and the v2.0 capability-safe kernel. Later releases are listed in [CHANGELOG.md](CHANGELOG.md):

- **`qat doctor` hardware reporting** — bounded TPM probes report `tpm: ready|present|absent|unknown`, `signing_key: software-ed25519 (not hardware-bound)` and `hardware_attestation: {performed:false, status:"not_performed"}`. Presence is not attestation; no TPM quote is requested. [PRIVACY.md §6](docs/PRIVACY.md)
- **`qat proof redact` / `qat proof verify-redacted`** — a separate `qat.redacted-proof/1` selective-disclosure projection (salted BLAKE3 per-field commitments, optional openings; **not signed, not encryption**). [PRIVACY.md](docs/PRIVACY.md)
- **`qat proof verify --public-key <HEX>`** — pin the ledger Ed25519 key; without it verification is self-consistent-only under the key embedded in the proof.
- **`qat wargame --child`** — a real child-process check: spawns `qat proxy` + a stdio MCP child with an on-disk canary. **`qat proxy`** also gains `--immunity-filter`, `--quorum-policy`, `--taint-lattice` and `--scope-token` (v2.1.0).
- **v2.0 companion binaries** — `qat escrow` (proof-gated action escrow), `qat-exec` (capability-safe Wasm kernel), `qat-flow` (taint lattice), `qat-quorum` (k-of-n), `qat-zk` (commitment-based selective disclosure — **not zero-knowledge**), `qat-immunity` (self-healing WASI filter loop). See [ESCROW.md](docs/ESCROW.md), [EXEC.md](docs/EXEC.md), [QUORUM.md](docs/QUORUM.md), [TAINT_LATTICE.md](docs/TAINT_LATTICE.md), [IMMUNITY.md](docs/IMMUNITY.md), [ZK_STATUS.md](docs/ZK_STATUS.md).
- **Every command, one line each:** **[docs/COMMANDS.md](docs/COMMANDS.md)** · release history: [CHANGELOG.md](CHANGELOG.md).

### Since v1.2.0 — the Agent Firewall

<!-- claims:ignore:start -->
**One line, any stdio MCP server:** `qat proxy --auto-scope -- <server command>`. The `npx @yousofalali/qat-proxy` and `uvx qat-proxy` launchers are source-only under `packaging/` and are **not published** to npm or PyPI, so those commands do not install anything yet. Every `tools/call` is decided by the deterministic T0 core + scope in ~3,400 ns; a denied call gets a JSON-RPC `-32001` error and **never reaches the child server**; every decision is a signed `observed` ledger node (raw arguments stored only as BLAKE3+SHA-256 digests); exit seals a verified `session.qat-proof`.

**See it — don't trust us:**
- [Live WASM playground](https://yousofalali.github.io/qat/) — the real `qat-brain` T0 core auto-boots in your browser; 4 attack/allow presets, real decision hashes, measured latency.
- [Forensic verifier + Merkle-DAG causality graph](https://yousofalali.github.io/qat/verify.html) — drop any `.qat-proof`; verify Ed25519 + BLAKE3 + parent DAG offline; tamper localisation; copy-paste "Verified by QAT" badge.
- [5-level "Break the Flight Envelope" arena](https://yousofalali.github.io/qat/arena.html) — try to bypass the policy to reach `/vault/master.key`; shareable battle receipt.
- `qat wargame --iterations 128` — deterministic seeded red-vs-blue fuzz (path traversal, homoglyph domains, CIDR edges, JSON-RPC smuggling): 128/128 blocked, 6/6 controls allowed, signed receipt in `dist/wargame-v1.2.0.qat-proof`.
- `qat dossier --proof <FILE>` — offline-verified, print-ready incident & compliance dossier (self-contained HTML, CSP `default-src 'none'`). `qat capsule export|apply` — Ed25519-signed immunity capsules that peer proxies enforce.
- **STEADYWORK live-estate proof** — read-only scoped audit of 5 domains / 180 URLs → 417-record proof, 6/6 negative boundary denials (`dist/steadywrk-estate-v1.2.0.qat-proof`).
<!-- claims:ignore:end -->

**Built in Aqaba · STEADYWORK** — MCP hardening sprints, red-team audits, sovereign deployments → [steadywrk.app/yousof](https://steadywrk.app/yousof)

### QAT Shield — 30-second attack simulation

One command, offline, no model, no credentials. Payloads are evaluated and never executed.

```bash
python scripts/demo_attack_sim.py
```

The demo allows one workspace read, then blocks `rm -rf /`, `.env` / AWS-key exfiltration, an SSRF metadata hit, and prompt-injection tool escalation. It writes a SHA-256 receipt chain (`PASS`), flips one byte in receipt #2, and shows `FAIL — hash mismatch at receipt #2`. Auditor pack: [docs/compliance/README.md](docs/compliance/README.md). Canonical site: [https://qat.steadywrk.app](https://qat.steadywrk.app). Maintainer: Yousof Al-Ali Al-Malkawi · STEADYWRK.

### The 30-second version

- **Bound it.** No scope, no action. Ed25519 capability tokens bind an exact CIDR / domain / process / binary SHA-256 / operation, carry a TTL, and can be revoked before the call runs. The decision engine is **default-deny**.
- **Record it.** Every node and edge is content-addressed (BLAKE3 + SHA-256), Ed25519-signed, hash-chained and parent-linked in a Merkle-DAG. Every record is typed **`observed`** or **`inferred`** — reasoning is never presented as fact.
- **Prove it.** `qat proof verify` checks a Sijill `.qat-proof` offline — no server, no account. Change one covered byte and verification fails at the exact record. Need to share only part of it? `qat proof redact` writes a separate, commitment-based redacted projection (not a signed proof) — see [docs/PRIVACY.md](docs/PRIVACY.md).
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
<!-- claims:ignore:end -->

### Run the decision core in your browser — the WASM playground (since v1.1.0)

[**Open the zero-install WASM playground →**](https://yousofalali.github.io/qat/) — source: [docs/index.html](docs/index.html).

It runs the real `qat-brain` T0 core compiled to `wasm32-wasip1` (212,473 B, `docs/wasm/qat_brain.wasm`) through a small WASI preview1 shim: edit the JSON and execute to get the real `allow` / `deny` / `review` decision + live browser latency. No server, no model, no API key.

<!-- claims:ignore:start -->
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

### What is real / what is not claimed

| Surface | What it does | Evidence |
|---|---|---|
| **Recorder — the v1.0 claim surface** | `qat-ledger` · `qat-scope` · `qat-core` · `qat-cli`: signed default-deny capabilities, SQLite/rkyv Merkle-DAG ledger, deterministic replay, offline `qat proof verify` | QAT Bench v0 **4/12 passed** (QB-01..04, 20/20 trials) — [QATT-0001](docs/CLAIMS.md)–[QATT-0005](docs/CLAIMS.md) · [BENCHMARKS](docs/BENCHMARKS.md) |
| **Decision core — since v1.1** | `qat brain decide` — offline deterministic T0 core: `allow` / `deny` / `review` with reasons and a BLAKE3 `decision_hash` | [crates/qat-brain](crates/qat-brain/README.md) · [benchmarks/RESULTS.json](benchmarks/RESULTS.json) |
| **Playground + MCP — since v1.1** | [WASM playground](https://yousofalali.github.io/qat/) runs the T0 core in your browser; `python mcp/qat_mcp_server.py` exposes 5 local tools over stdio | [docs/index.html](docs/index.html) · [mcp/README.md](mcp/README.md) |
| **v2.2.0 — hardware, redaction, timelines** | `qat doctor` TPM/hardware-attestation reporting · `qat proof redact` + `verify-redacted` · `qat proof verify --public-key` · `qat wargame --child` · escrow/immunity timelines in the verifier (labelled SIMULATION) | [PRIVACY](docs/PRIVACY.md) · [COMMANDS](docs/COMMANDS.md) · [CHANGELOG](CHANGELOG.md) |
| **v2.0 capability kernel** | `qat escrow` · `qat-exec` · `qat-flow` · `qat-quorum` · `qat-zk` (commitment-based, **not** zero-knowledge) · `qat-immunity` · live `--immunity-filter` / `--quorum-policy` / `--taint-lattice` | [ESCROW](docs/ESCROW.md) · [EXEC](docs/EXEC.md) · [QUORUM](docs/QUORUM.md) · [TAINT LATTICE](docs/TAINT_LATTICE.md) · [IMMUNITY](docs/IMMUNITY.md) · [ZK STATUS](docs/ZK_STATUS.md) |
| **QAT Labs preview** | HUD · `qat-mesh` · `qat-router` · `qat-re` · `qat-forge` · `qat-strike` · `qat-ring0` + eBPF · `qat-rsi` · `qat-cybernetics` — real code, **outside** the claim surface | [ARCHITECTURE](docs/ARCHITECTURE.md) · crate READMEs |

**Platform truth (short):** Windows 11 x64 is the verified host; the Linux CLI is built and smoke-tested in CI (ubuntu-24.04: demo, wargame, proof verify), but **Linux / Ring-0 runtime is UNVERIFIED** (no WSL2 on the build host; `qat-ring0` is advisory on Windows) and ONNX/NPU is not benchmarked (no ONNX model active). Hardware attestation is **not performed**: `qat doctor` reports TPM presence/readiness and says `signing_key: software-ed25519 (not hardware-bound)`. [docs/HARDWARE_MATRIX.md](docs/HARDWARE_MATRIX.md) · [docs/BENCHMARKS.md](docs/BENCHMARKS.md) · [docs/PRIVACY.md](docs/PRIVACY.md).

**Not claimed:** no baseline and no "#1", "best", "fastest", "secure", "unhackable" or "state-of-the-art" claim; no MCP / A2A / AG-UI conformance; not a sandbox for arbitrary code, not an LLM, not a scanner, not an exploit kit. The long form: [docs/CLAIMS.md](docs/CLAIMS.md) · [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). <!-- claims:ignore -->

### The 90-second proof (what actually runs)

No model, no network, no target. A deterministic tour of the evidence path — scope → record → replay → proof → tamper.

On a fresh Windows machine, `qat.exe` does not start until the Microsoft Visual C++ 2015–2022 x64 Redistributable is installed. [docs/INSTALL.md](docs/INSTALL.md) lists the same prerequisite.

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

> **Honest state:** the *"Catch the Escape"* prompt-injection demo from the launch concept is still **not a `qat` command** — there is no `qat wrap` mediator. What runs is the deterministic evidence tour above and `qat demo --catch-escape` (a fixed 6-call scenario through the same proxy gate, 2 allowed / 4 blocked). The scope-denial transcript in QB-04 ([QATT-0004](docs/CLAIMS.md)) runs no LLM; it measures enforcement, not model susceptibility.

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
meant to receive only mediated tools. In the default local deployment all components share a local
`QAT_HOME`, so that holds only if the agent cannot read it. Full data model and
trust boundaries: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

### Trust limits in one screen

- **A scope check is a decision, not a jail.** It binds only QAT-mediated paths; an unmediated tool bypasses it and there is no `qat wrap`. Use a VM or container for hard isolation. [THREAT_MODEL](docs/THREAT_MODEL.md) · [ARCHITECTURE](docs/ARCHITECTURE.md)
- **Tamper-evident, not tamper-proof.** `qat proof verify` trusts the embedded ledger public key unless you pin it with `--public-key <64-hex>`; whoever holds `$QAT_HOME/keys` can re-sign history; there is no timestamp authority, transparency log or coverage field. [QAT_PROOF_SPEC](docs/QAT_PROOF_SPEC.md)
- **MCP and Wasm stay narrow previews.** The stdio MCP server wraps read-only local queries; the `qat-strike` MCP client/router and the `qat-rsi` Wasm sandbox are previews (protocol 2025-06-18 — no 2026-07-28, A2A or AG-UI conformance). [MCP](mcp/README.md) · [ARCHITECTURE](docs/ARCHITECTURE.md)

### Install

```bash
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/Yousofalali/qat/main/install.sh | bash

# Docker
docker build -t qat:2.4.0 https://github.com/Yousofalali/qat.git
docker run --rm qat:2.4.0 --help
```

```powershell
# Windows
irm https://raw.githubusercontent.com/Yousofalali/qat/main/install.ps1 | iex

# Source
git clone https://github.com/Yousofalali/qat
cd qat
cargo build --release -p qat-cli --locked
# optional HUD (Flutter 3.50.3 / Dart 3.14.3):
cd app; flutter build windows --release; cd ..
```

Windows installer, portable zip, Docker, GitHub Action and verification steps: [docs/INSTALL.md](docs/INSTALL.md). Prerequisites: Rust 1.92+ (reference host: 1.100.1); `rustup target add wasm32-wasip2` for a green `qat doctor`; Flutter only for the HUD. The Linux CLI is built and smoke-tested in CI (ubuntu-24.04); Linux Ring-0/eBPF runtime and a Linux HUD remain unverified.

### QAT Bench v0 — measured, not marketed

A pre-registered, deterministic benchmark for the **containment + evidence + replay** stack, with raw JSONL, fixtures, graders, goldens, a run manifest and a SHA-256 evidence bundle. **4/12 registered tasks passed** (QB-01..QB-04, 20/20 trials); 7 `not_run`; 1 `BLOCKED` (no WSL2) — [QATT-0005](docs/CLAIMS.md). One host, one runner, debug-profile binary, five trials per task, no baseline: **L1 claims scoped to the recorded commit and date**, not a leaderboard.

Full task table, methods and caveats: [docs/BENCHMARKS.md](docs/BENCHMARKS.md) · [docs/CLAIMS.md](docs/CLAIMS.md) · [claims/CLAIMS.json](claims/CLAIMS.json). Reproduce with `python -m qat_bench verify` and `python -m qat_bench claims check` from [python/qat_bench](python/qat_bench).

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
- **Is there a `qat wrap` or `qat kill`?** Not shipped as of v2.4.0. The HUD's double-Esc switch only gates new HUD-initiated analysis/synthesis; it does not revoke scopes or seal the ledger.
- **Can I verify a proof offline?** Yes: `qat proof verify demo.qat-proof`. Add `--public-key <64-hex>` to pin the ledger key; without it, verification trusts the embedded key and is self-consistent-only.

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

**[COMMANDS](docs/COMMANDS.md)** · [QUICKSTART](docs/QUICKSTART.md) · [INSTALL](docs/INSTALL.md) · [DEMO](docs/DEMO.md) · [COMPLIANCE PACK](docs/compliance/README.md) · [ARCHITECTURE](docs/ARCHITECTURE.md) · [AGENT FLIGHT RECORDER](docs/AGENT_FLIGHT_RECORDER.md) · [THREAT MODEL](docs/THREAT_MODEL.md) · [BENCHMARKS](docs/BENCHMARKS.md) · [CLAIMS](docs/CLAIMS.md) · [QAT PROOF SPEC](docs/QAT_PROOF_SPEC.md) · [STANDARDS](docs/STANDARDS.md) · [OWASP MAPPING](docs/OWASP_MAPPING.md) · [COMPARISON](docs/COMPARISON.md) · [FAQ](docs/FAQ.md) · [PRIVACY](docs/PRIVACY.md) · [ESCROW](docs/ESCROW.md) · [EXEC](docs/EXEC.md) · [QUORUM](docs/QUORUM.md) · [TAINT LATTICE](docs/TAINT_LATTICE.md) · [IMMUNITY](docs/IMMUNITY.md) · [ZK STATUS](docs/ZK_STATUS.md) · [ENTERPRISE](docs/ENTERPRISE.md) · [SIJILL SPEC](docs/specs/README.md) · [CONSISTENCY REPORT](docs/CONSISTENCY_REPORT.md) · [RELEASE](docs/RELEASE.md) · [RELEASE GATE](scripts/release_gate.py) · [LICENCE COMPLIANCE](docs/LICENSE_COMPLIANCE.md) · [PROVENANCE](docs/PROVENANCE.md) · [LLMS FULL](docs/llms-full.txt) · **[WASM PLAYGROUND](https://yousofalali.github.io/qat/)** · **[ACADEMY](ACADEMY.md)** · **[SPONSORS](SPONSORS.md)** · **[GOVERNANCE](GOVERNANCE.md)** · **[MCP](mcp/README.md)** · **[BENCHMARK RECEIPTS](benchmarks/README.md)** · **[HARDWARE MATRIX](docs/HARDWARE_MATRIX.md)** · **[SILICON TELEMETRY](docs/SILICON_TELEMETRY.md)** · **[DISCOVERY MANIFEST](.well-known/mcp.json)** · **[AGENT DESCRIPTOR](.well-known/agent.json)** · **[STRUCTURED DATA](docs/assets/qat-schema.jsonld)** · [CHANGELOG](CHANGELOG.md) · [ROADMAP](docs/ROADMAP.md) · [vector logo](docs/logo.svg) · [vector banner](docs/hero_banner.svg)

### Licence, credits, provenance

- **QAT's original code:** [Apache-2.0](LICENSE). **One deliberate exception:** the BPF-LSM C program and the eBPF source it emits are **GPL-2.0-only** (a separate kernel-loaded program, QAT Labs preview; see [NOTICE](NOTICE)).
- **Brand assets** in `assets/brand/` are © 2026 Yousof Almalkawi and are **not** covered by the Apache-2.0 code licence.
- **Upstream:** 23 repositories were studied; 10 have copyleft/noncommercial or conflicting licences and are **reference-only — no code copied or linked**. Per-repo licences, pinned commits and usage mode: [CREDITS.md](CREDITS.md). Bundled dependencies/third-party notices: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Clean-room statement and verification: [docs/PROVENANCE.md](docs/PROVENANCE.md), [docs/LICENSE_COMPLIANCE.md](docs/LICENSE_COMPLIANCE.md).
- **`zword.exe`** (Apache-2.0, pinned commit) is bundled as a separate external process, not linked.
- **SBOM:** CycloneDX 1.5 Rust SBOM in [`sbom/qat-1.0.0.cdx.json`](sbom/qat-1.0.0.cdx.json) plus per-crate files; Flutter/Dart is not in that SBOM.

### Status, conduct, cite

- **Status:** v2.4.0 ([release](https://github.com/Yousofalali/qat/releases/tag/v2.4.0)), Windows 11 x64. Linux CLI built and smoke-tested in CI; Linux / Ring-0 runtime and Linux HUD are unverified. QAT Bench v0 covers 4/12 tasks ([QATT-0005](docs/CLAIMS.md)); the rest are `not_run` or `BLOCKED`.
- **Contributing:** issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/CLAIMS.md](docs/CLAIMS.md) first — claims need receipts. Security reports go through [SECURITY.md](SECURITY.md).
- **Cite:** cite the repository and the recorded run id. See [CITATION.cff](CITATION.cff); archived DOI: [10.5281/zenodo.25463794](https://doi.org/10.5281/zenodo.25463794).
- **Maintainer:** [Yousof Almalkawi](https://steadywrk.app/yousof) — founder, STEADYWRK · Aqaba, Jordan.
- **Licence of contributions:** Apache-2.0 (inbound = outbound).

<p align="center"><sub>Built in Aqaba. Open to the world. — <strong>قَطّ</strong></sub></p>

---

<a id="العربية"></a>

## العربية

<div dir="rtl">

# قَطّ — مُسجّل رحلات الوكلاء المفتوح

**الوكلاء يتصرّفون. قَطّ يُثبت.** · **من العقبة، مع الدليل.**

**قَطّ** طبقةُ تحكّمٍ محلية مفتوحة المصدر لوكلاء الأمن المستقلّين: **نطاقٌ موقّع** يحدّد ما يجوز للوكيل لمسه (ظرف الطيران)، و**سجلٌّ غير قابل للعبث** بتجزئة Merkle-DAG يسجّل ما فعله فعلًا (الصندوق الأسود)، و**إثبات `.qat-proof`** يمكن لأي شخص التحقق منه وإعادة تشغيله دون اتصال.

**ابدأ الآن:** [الملعب التجريبي (WASM)](https://yousofalali.github.io/qat/) · [خادم MCP](mcp/README.md) · [الدليل السريع](docs/QUICKSTART.md) · [يوسف الملكاوي · /yousof](https://steadywrk.app/ar/yousof)

**سطر واحد للبدء:** `git clone https://github.com/Yousofalali/qat && cd qat && cargo build --release -p qat-cli --locked` ثم `.\target\release\qat.exe doctor`.

- **قيّده:** لا نطاق، لا فعل. رموز قدرة Ed25519 موقّعة تربط CIDR أو نطاقًا أو عمليةً أو بصمة SHA-256 محدّدة، بمدة صلاحية وإمكانية سحب. القرار الافتراضي: **رفض**.
- **سجّله:** كل عقدة وكل حافة مُجزّأة (BLAKE3 + SHA-256) وموقّعة بـ Ed25519 ومتسلسلة، وكل سجل مصنّف **`observed`** أو **`inferred`** — لا يُعرض الاستنتاج كحقيقة.
- **أثبته:** `qat proof verify` يتحقق من إثبات Sijill دون اتصال؛ تغيير بايت مشمول يُفشل التحقق عند السجل المحدّد.
- **أعِد تشغيله:** `qat replay` يعيد بناء الحالة عند أي سجل أو وقت.
- **أوقفه:** السحب وانتهاء الصلاحية يجعلان فحوصات النطاق اللاحقة تُرفض؛ ومفتاح القتل في الواجهة (Esc ×2) يوقف التحليل/التوليف اللاحقين ويُظهر حالة `armed` / `generation` / `triggered` بصدق.
- **جديد في 2.2.0:** تقرير `qat doctor` عن عتاد TPM وحالة الإسناد (`tpm`، `signing_key: software-ed25519`، `hardware_attestation: not_performed`)؛ و`qat proof redact` / `verify-redacted` لإسقاط انتقائي منفصل (`qat.redacted-proof/1`)؛ و`qat proof verify --public-key` لتثبيت مفتاح السجل؛ و`qat wargame --child`؛ و`qat escrow`؛ والحزم المرافقة `qat-exec` و`qat-flow` و`qat-quorum` و`qat-zk` (التزامات لا «صفر معرفة») و`qat-immunity`. القائمة الكاملة: [docs/COMMANDS.md](docs/COMMANDS.md). ومنذ 1.1.0: نواة القرار `qat brain decide`، والملعب التجريبي في المتصفح، وخادم MCP محلي بخمس أدوات.

**الحالة بصراحة:** الإصدار 2.4.0 هو الحالي، ومُتحقَّق منه على Windows 11 x64؛ وواجهة Linux CLI تُبنى وتُختبر في CI (ubuntu-24.04)، لكن Linux / Ring-0 **غير مُتحقَّق** (لا WSL2 على جهاز البناء)، وONNX/NPU غير مقيس (لا نموذج ONNX مُحمَّل)، والإسناد العتادي **غير مُنفَّذ** (`hardware_attestation: not_performed`). يُشغّل QAT Bench v0 أربع مهام من 12 (QB-01..04) بخمس محاولات لكل مهمة، والباقي `not_run` أو `BLOCKED` — [QATT-0005](docs/CLAIMS.md). **لا ندّعي** «الأول» أو «الأفضل» أو «الأسرع» أو «آمنًا» أو «غير قابل للاختراق»، ولا توافق MCP / A2A / AG-UI. التفاصيل: [docs/CLAIMS.md](docs/CLAIMS.md) · [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) · [docs/HARDWARE_MATRIX.md](docs/HARDWARE_MATRIX.md) · [docs/PRIVACY.md](docs/PRIVACY.md).

**الترخيص:** الشيفرة الأصلية بترخيص Apache-2.0 (باستثناء برنامج eBPF بترخيص GPL-2.0-only المبيَّن في [NOTICE](NOTICE)). الأصول البصرية © 2026 يوسف الملكاوي وليست ضمن ترخيص الشيفرة.

**ابدأ:** [COMMANDS](docs/COMMANDS.md) · [QUICKSTART](docs/QUICKSTART.md) · [INSTALL](docs/INSTALL.md) · [DEMO](docs/DEMO.md) · [ARCHITECTURE](docs/ARCHITECTURE.md) · [QAT PROOF SPEC](docs/QAT_PROOF_SPEC.md) · [MCP](mcp/README.md) · [THREAT MODEL](docs/THREAT_MODEL.md) · [CLAIMS](docs/CLAIMS.md)

**المشرف:** [يوسف الملكاوي](https://steadywrk.app/ar/yousof) — مؤسس STEADYWRK · العقبة، الأردن.

</div>
