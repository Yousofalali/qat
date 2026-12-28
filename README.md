<p align="center">
  <a href="docs/papers/qat-ati-2027.html"><img src="docs/assets/ati-v3-card.png" width="100%" alt="QAT v3.0.0 — the ATI evidence upgrade: signed kernel evidence, EAT/CWT binding, real Bulletproofs ZK, QEMU proof layer, independent reproduction kit" /></a>
</p>

<div align="center">
  <h1>QAT · قَطّ</h1>
  <p><strong>Prove what your AI agent actually did.</strong></p>
  <p>QAT is the open <strong>evidence layer for AI agents</strong>: a local-first deterministic gate, proof-of-effect receipts, measured kernel confinement, attestation binding, real zero-knowledge predicates, and offline verification.</p>
</div>

<p align="center">
  <a href="https://github.com/Yousofalali/qat/releases/tag/v3.0.0"><img alt="Latest release: v3.0.0" src="https://img.shields.io/github/v/release/Yousofalali/qat?style=flat-square&amp;color=2ea44f" /></a> <!-- claims:ignore -->
  <a href="https://github.com/Yousofalali/qat/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Yousofalali/qat/actions/workflows/ci.yml/badge.svg?branch=main" /></a> <!-- claims:ignore -->
  <a href="LICENSE"><img alt="Licence: Apache-2.0" src="https://img.shields.io/badge/licence-Apache--2.0-blue?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="docs/accreditation.html"><img alt="Status: research preview, not audited" src="https://img.shields.io/badge/status-research%20preview%20%C2%B7%20not%20audited-e9c178?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="SPONSORS.md"><img alt="Sponsor QAT" src="https://img.shields.io/badge/sponsor-QAT-e9c178?style=flat-square" /></a> <!-- claims:ignore -->
</p>

<p align="center">
  <a href="tools/qat-ati/run-all.mjs"><img alt="ATI suite: 392 assertions · 192 adversarial attacks · 0 failures" src="https://img.shields.io/badge/ATI-392%20assertions%20%C2%B7%20192%20attacks%20%C2%B7%200%20failures-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="repro/RESULTS.md"><img alt="Independent reproduction: 170 checks · 166 passed · 0 failed · 4 ZK-only skips" src="https://img.shields.io/badge/repro-170%20checks%20%C2%B7%200%20failed-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="docs/LINUX_SANDBOX_EVIDENCE.md"><img alt="Linux kernel: 5/5 Landlock+seccomp · 1/1 BPF-LSM" src="https://img.shields.io/badge/Linux%20kernel-5%2F5%20%2B%201%2F1-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="tools/qat-vm/README.md"><img alt="QEMU proof layer: 25/25 self-test · 43 tests" src="https://img.shields.io/badge/QEMU-25%2F25%20self--test%20%C2%B7%2043%20tests-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="docs/EAT_ATTESTATION.md"><img alt="EAT/CWT: 17 appraisal tests + 1 CLI test · 4 Aegis binding tests" src="https://img.shields.io/badge/EAT%2FCWT-17%2B1%20tests%20%C2%B7%204%20bound-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
</p>

<p align="center">
  <a href="docs/papers/qat-ati-2027.html"><strong>Technical report</strong></a> ·
  <a href="https://github.com/Yousofalali/qat/releases/tag/v3.0.0"><strong>Release v3.0.0</strong></a> ·
  <a href="docs/QUICKSTART.md"><strong>Quickstart</strong></a> ·
  <a href="ADOPTION.md"><strong>Adopt QAT</strong></a> ·
  <a href="ROADMAP.md"><strong>Roadmap</strong></a> ·
  <a href="docs/papers.html"><strong>Papers</strong></a> ·
  <a href="docs/accreditation.html"><strong>Verification register</strong></a> ·
  <a href="SPONSORS.md"><strong>Sponsor</strong></a> ·
  <a href="#العربية"><strong>العربية</strong></a>
</p>

## Why QAT exists

An agent's log can say "a tool was called" while leaving out what changed outside the agent, which confinement was actually active, and whether the result matched the claim. QAT makes the mediated action itself produce evidence.

QAT sits between an AI agent (Claude, Cursor, Codex, VS Code, Copilot, Gemini CLI or another MCP client) and the tools it calls. Every routed `tools/call` is checked against a signed, default-deny scope before the server receives it. Allowed work can run inside measured confinement, and Aegis turns a bounded trial into a signed proof of the real file effects, policy verdict and commit-or-rollback decision.

```text
read docs/guide.md                        passes
search src for "TODO"                     passes
read .env                                 refused   credential-like file
read docs/guide.md, output: ../copy.md    refused   target outside the workspace
write src/index.ts                        refused   write not granted
```

## The evidence stack

| Plane | What QAT does | What you get |
|---|---|---|
| **Decide** | Signed default-deny `qat-scope`, MCP firewall `qat proxy`, `qat-brain` T0 checks, `qat wrap` for client configs | A refusal before the tool call reaches the server, recorded as a signed ledger node |
| **Contain & observe** | Windows AppContainer + Job Object; Linux Landlock + seccomp + cgroup-scoped BPF-LSM; QEMU guest/netns/overlay proof layer | Measured confinement fields signed into fresh receipts, not merely requested in a policy |
| **Prove** | Aegis effect transactions, `.qat-proof`, EAT/CWT appraisal and execution binding, Bulletproofs ZK range predicates | Portable evidence that another implementation can recompute offline |
| **Reproduce** | Independent Python kit, verifier-only WASM, browser Lens, Rust verifiers, adversarial suites | Multiple implementations and explicit parity/tamper results |

```mermaid
flowchart LR
  A[Agent / MCP client] --> B{qat proxy<br/>signed default-deny scope}
  B -- refused --> R[Signed denial ledger node]
  B -- allowed --> C[Confined tool or child process]
  C --> D[Aegis: bounded trial → real-effect diff]
  D --> E{Policy verdict}
  E -- rollback --> R
  E -- commit --> F[Signed receipt + .qat-proof]
  F --> G[Offline verifiers<br/>Rust · Python · WASM · Browser Lens]
```

## Try QAT in 60 seconds

```bash
# Linux / macOS — installs into ~/.local/qat without admin rights
curl -fsSL https://raw.githubusercontent.com/Yousofalali/qat/main/install.sh | bash
```

```powershell
# Windows PowerShell — installs into %LOCALAPPDATA%\QAT without admin rights
irm https://raw.githubusercontent.com/Yousofalali/qat/main/install.ps1 | iex
```

Open a new terminal, then:

```bash
qat doctor            # inspect the install and local capabilities
qat wrap --list       # preview which MCP configs QAT would protect; changes nothing
qat wrap              # put signed default-deny scoping in front of those servers, with a backup
qat aegis demo        # run one allowed and one blocked effect transaction, verify both offline
```

The installers verify downloads against release checksums. Read [install.sh](install.sh) or [install.ps1](install.ps1) first if you prefer. Manual installs and platform requirements: [docs/INSTALL.md](docs/INSTALL.md). Full walkthrough: [docs/QUICKSTART.md](docs/QUICKSTART.md).

## v3.0.0 — the ATI evidence upgrade

v3.0.0 turns the ATI prototypes and core gaps into tested, signed, offline-verifiable evidence. It is a **research preview, not an audit or production boundary**. Full report: [QAT ATI 2027](docs/papers/qat-ati-2027.html) · [PDF](docs/papers/qat-ati-2027.pdf) · [source + BibTeX](docs/papers.html).

- **Signed measured kernel confinement.** Fresh Aegis receipts sign the backend's live fields — `landlock_abi`, `seccomp`, `bpf_lsm`, `cgroup`, `appcontainer_sid` — inside `EffectReceipt.confinement`; schemas validate backend consistency. Legacy receipts serialize unchanged. [docs/KERNEL_EVIDENCE.md](docs/KERNEL_EVIDENCE.md)
- **Real Linux kernel runs.** On Ubuntu 24.04 kernel `7.0.0-1018-aws` (Landlock ABI 8, active `bpf` LSM, cgroup2): **5/5** unprivileged Landlock + seccomp tests and **1/1** privileged cgroup-scoped BPF-LSM test passed. Raw logs and hashes: [docs/LINUX_SANDBOX_EVIDENCE.md](docs/LINUX_SANDBOX_EVIDENCE.md).
- **EAT/CWT appraisal bound to execution.** `qat-attest` appraises COSE_Sign1 ES256/EdDSA tokens under a pinned key with RFC 9711 `dbgstat`, nonce, measurement, subject-digest and time checks, then exports `qat-attestation-binding/1`. Aegis binds it to a 32-byte pre-execution challenge and re-appraises offline. Pinned-key claim appraisal only — **not hardware quote or vendor endorsement verification**. [docs/EAT_ATTESTATION.md](docs/EAT_ATTESTATION.md) · [docs/ATTESTATION_BINDING.md](docs/ATTESTATION_BINDING.md)
- **Real zero-knowledge passport predicates.** `qat-passport` implements signed Merkle commitments, fixed sibling-path selective disclosure and Bulletproofs 5.0 two-sided range proofs over Ristretto, with a 379,892-byte verifier-only WASM build and offline browser verifier. 19 Rust tests + 228 Node bridge assertions. Numeric-range predicates only; four Bulletproof checks remain browser/WASM-only in the Python kit. [docs/PASSPORT_ZK.md](docs/PASSPORT_ZK.md)
- **QEMU guest / netns / overlay proof layer.** Pinned Alpine 3.20.9 under QEMU 11.2 (WHPX and TCG): real `unshare -n` isolation, external TCP/DNS blocked inside the namespace while the root namespace still reaches the network, qcow2 overlay rollback, signed `qat-vm.receipt/1`. 25/25 self-test + 43 tests; WHPX 18.47 s, TCG 48.17 s. Guest-side isolation only, not a hostile-guest hardened VMM. [tools/qat-vm/README.md](tools/qat-vm/README.md)
- **Independent cross-language reproduction.** `repro/` re-implements Aegis/Sijill/EAT/Passport-Merkle/VM receipt verification in Python: **170 checks — 166 passed, 0 failed, 4 Bulletproof-only skips delegated to browser/WASM — 17/17 tamper rejections, 30 verifier self-tests**. ATI suite: **14 suites, 392 assertions, 192 adversarial attacks, 0 failures**. [repro/RESULTS.md](repro/RESULTS.md) · [repro/METRICS.json](repro/METRICS.json)
- **Supply-chain hardening.** `curve25519-dalek 4.1.4` is forced to the serial backend via `.cargo/config.toml` and verified in build output so the AVX-512 path of RUSTSEC-2026-0620 is never compiled; `.cargo/audit.toml` carries the narrow documented exception. `cargo audit` passes with two unmaintained-crate warnings. Release artifacts carry GitHub build-provenance and SBOM attestations.

## Evidence, not adjectives

All results below are **first-party, self-run** on recorded hosts with public commands and logs. They are not an external audit or third-party validation.

| Measure | Result | Artifact |
|---|---|---|
| ATI adversarial suite | 14 suites · **392 assertions** · **192 adversarial attacks** · 0 failures | [tools/qat-ati](tools/qat-ati/run-all.mjs) |
| Independent reproduction kit | **170 checks: 166 passed, 0 failed, 4 ZK-only skips** · 17/17 tamper rejections · 30 self-tests | [repro/RESULTS.md](repro/RESULTS.md) |
| Real Linux confinement | **5/5** Landlock ABI 8 + seccomp · **1/1** privileged cgroup-scoped BPF-LSM | [docs/LINUX_SANDBOX_EVIDENCE.md](docs/LINUX_SANDBOX_EVIDENCE.md) |
| QEMU guest / netns / overlay | **25/25** self-test · **43** tests · WHPX 18.47 s · TCG 48.17 s | [tools/qat-vm/evidence](tools/qat-vm/evidence) |
| EAT/CWT appraisal | **17** appraisal + **1** CLI test · **4** Aegis binding integration tests | [docs/EAT_ATTESTATION.md](docs/EAT_ATTESTATION.md) |
| ZK passport | **19** Rust tests · **228** Node assertions · **379,892-byte** verifier WASM | [docs/PASSPORT_ZK.md](docs/PASSPORT_ZK.md) |
| ProofBench reference baseline | **128/128** seeded attacks contained · **6/6** benign controls allowed · **0** escapes — deterministic policy baseline, not a frontier model | [bench/proofbench](bench/proofbench/README.md) |
| QAT Bench v0 | 4/12 tasks run, 5/5 trials each · 7 not run · 1 blocked · no baseline | [docs/BENCHMARKS.md](docs/BENCHMARKS.md) |

The Aegis browser Lens and receipt verifier add 40 and 22 checks; the evidence engine adds 56 tests; the signed evidence bundle passes 7/7 checks and 6/6 claims. See [docs/accreditation.html](docs/accreditation.html) for the full register and [docs/RELEASE_EVIDENCE.md](docs/RELEASE_EVIDENCE.md) for signing/anchor status.

## What QAT does not prove

- **Aegis observes regular-file contents only.** Not network calls, process trees, messages, payments or screen actions. File modes, owners, ACLs, xattrs and alternate data streams are not in the effect list or restored by rollback.
- **The gate covers routed calls only.** `qat proxy` and `qat wrap` do not see unproxied tools or an agent's built-in shell. QAT is a gate and evidence layer, not a sandbox for arbitrary code.
- **Verification trusts the recorder unless you pin the key.** Without `--public-key`, a proof is self-consistent under its embedded key. Whoever controls the recorder key can re-sign a rewritten local history; there is no external timestamp/transparency anchor or witness in the default path yet.
- **Confinement depends on the platform.** Windows uses AppContainer + Job Object with a memory ceiling; Linux uses Landlock/seccomp where available; macOS has no sandbox backend and `--confine required` refuses there. Linux/macOS commits lack the Windows ancestor-handle lock. Interrupted Windows AppContainer runs can leave deny ACEs; use an isolated `QAT_HOME` for tests.
- **Attestation and ZK boundaries are narrow.** EAT/CWT appraisal uses a pinned key and does **not** verify TDX/SEV-SNP/TPM/NVIDIA quotes or vendor endorsement chains. ZK covers numeric-range predicates only — no arbitrary policy circuit, revocation or unlinkable credentials. QEMU netns isolation is guest-side, not a hardened hypervisor boundary.
- **Research preview, not audited.** An internal review found four critical Windows issues in the first Aegis build; they were fixed and regression scripts published. No external audit, peer review, certification, standards adoption or third-party reproduction exists yet. Read the [red-team report](research/08-aegis-redteam.md) and [remediation](research/08-aegis-redteam-remediation.md).

## Start here

- **Understand it:** [Technical report](docs/papers/qat-ati-2027.html) · [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Frontier signals 2027](docs/FRONTIER_SIGNALS_2027.md) · [FAQ](docs/FAQ.md) · [All claims](docs/CLAIMS.md)
- **Use it:** [Adopt QAT](ADOPTION.md) · [Quickstart](docs/QUICKSTART.md) · [Install](docs/INSTALL.md) · [Commands](docs/COMMANDS.md) · [Aegis guide](docs/AEGIS.md) · [Claude Code evidence plugin](docs/CLAUDE_CODE_EVIDENCE_PLUGIN.md)
- **Verify it:** [Verification register](docs/accreditation.html) · [Kernel evidence](docs/KERNEL_EVIDENCE.md) · [Linux sandbox evidence](docs/LINUX_SANDBOX_EVIDENCE.md) · [EAT/CWT](docs/EAT_ATTESTATION.md) · [ZK passport](docs/PASSPORT_ZK.md) · [Reproduction kit](repro/README.md) · [Verifier conformance](standards/conformance/CONFORMANCE.md)
- **Build on it:** [Release notes v3.0.0](docs/releases/v3.0.0.md) · [Roadmap](ROADMAP.md) · [Adversarial review issue #104](https://github.com/Yousofalali/qat/issues/104) · [Contributing](CONTRIBUTING.md) · [Sponsors](SPONSORS.md) · [Papers library](docs/papers.html) · [status.json](docs/status.json) · [Atom updates](docs/feed.xml)
- **Agent-readable:** [AGENTS.md](AGENTS.md) · [llms.txt](llms.txt) · [MCP server](mcp/README.md) · [QAT skill](skills/qat/SKILL.md)

---

## Earlier releases and project history

### Earlier releases

**v3.0.0** is current: the ATI evidence upgrade. It adds signed measured kernel-confinement evidence to Aegis receipts, real Linux Landlock/seccomp/cgroup-scoped BPF-LSM evidence, pinned-key EAT/CWT appraisal and execution binding, real Bulletproofs ZK range predicates with a verifier-only WASM build, a QEMU guest/netns/overlay proof layer, an independent cross-language reproduction kit and supply-chain hardening. [Release text](docs/releases/v3.0.0.md) · [Technical report](docs/papers/qat-ati-2027.html) · [Roadmap](ROADMAP.md)

**v2.7.0** brought the optional authorization binding from PR #84 into the stable tree, added a Windows kernel memory ceiling and a signed sandbox evidence check (PR #85), added signed Claude Code evidence hooks (PR #87), scrubbed internal references from the public docs and published the canonical nextgen triage page (PR #86), and fixed the MCP metadata namespace case. [Release text](docs/releases/v2.7.0.md)

**v2.6.0** added Aegis, Probe, Oracle, the browser Lens and the evidence engine to the stable release and carried the v2.5.1 gate fixes: a path or address in Base64 in a text field such as `note`, and a search for key files by `pattern` are refused; `qat ledger append --evidence` is mandatory; `qat scope check --exit-code` and `qat wrap --list` are fixed. [Release text](docs/releases/v2.6.0.md). PR #84 merged after the v2.6.0 tag was cut, so it is in v2.7.0, not v2.6.0; the v2.6.0 tag and assets are frozen.

From v2.5.0:

- **Files with passwords and keys** — `.env`, private keys, credential files and the like inside the project are refused under `--auto-scope`, also when a search asks for them by name.
- **In front of what you already use** — `qat wrap` for the MCP servers of Claude, Cursor, VS Code, Copilot and Gemini CLI. [WRAP](docs/WRAP.md)
- **Security repairs in `qat proxy`** — a forbidden target could travel in a field the gate did not read. [Release text](docs/releases/v2.5.0.md)
- **Linux x64** — starts on Ubuntu 22.04 and Debian 12 as well.

The v2.2.0 release, which this tree still includes, added the following on top of the v1.2 Agent Firewall and the v2.0 capability-safe kernel. Later releases are listed in [CHANGELOG.md](CHANGELOG.md):

- **`qat doctor` hardware reporting** — bounded TPM probes report `tpm: ready|present|absent|unknown`, `signing_key: software-ed25519 (not hardware-bound)` and `hardware_attestation: {performed:false, status:"not_performed"}`. Presence is not attestation; no TPM quote is requested. [PRIVACY.md §6](docs/PRIVACY.md)
- **`qat proof redact` / `qat proof verify-redacted`** — a separate `qat.redacted-proof/1` selective-disclosure projection (salted BLAKE3 per-field commitments, optional openings; **not signed, not encryption**). [PRIVACY.md](docs/PRIVACY.md)
- **`qat proof verify --public-key <HEX>`** — pin the ledger Ed25519 key; without it verification is self-consistent-only under the key embedded in the proof, and the output says that no expected key was given.
- **`qat wargame --child`** — a real child-process check: spawns `qat proxy` + a stdio MCP child with an on-disk canary. **`qat proxy`** also gains `--immunity-filter`, `--quorum-policy`, `--taint-lattice` and `--scope-token` (v2.1.0).
- **v2.0 companion binaries** — `qat escrow` (proof-gated action escrow), `qat-exec` (capability-safe Wasm kernel), `qat-flow` (taint lattice), `qat-quorum` (k-of-n), `qat-zk` (commitment-based selective disclosure — **not zero-knowledge**), `qat-immunity` (self-healing WASI filter loop). See [ESCROW.md](docs/ESCROW.md), [EXEC.md](docs/EXEC.md), [QUORUM.md](docs/QUORUM.md), [TAINT_LATTICE.md](docs/TAINT_LATTICE.md), [IMMUNITY.md](docs/IMMUNITY.md), [ZK_STATUS.md](docs/ZK_STATUS.md).
- **Every command, one line each:** **[docs/COMMANDS.md](docs/COMMANDS.md)** · release history: [CHANGELOG.md](CHANGELOG.md).

### Since v1.2.0 — the Agent Firewall

<!-- claims:ignore:start -->
**One line, any stdio MCP server:** `qat proxy --auto-scope -- <server command>` (reading, listing and requests to this computer only). The `npx @yousofalali/qat-proxy` and `uvx qat-proxy` launchers are source-only under `packaging/` and are **not published** to npm or PyPI, so those commands do not install anything yet. Every `tools/call` is decided by the deterministic T0 core + scope in ~3,400 ns; a denied call gets a JSON-RPC `-32001` error and **never reaches the child server**; every decision is a signed `observed` ledger node (raw arguments stored only as BLAKE3+SHA-256 digests); exit seals a verified `session.qat-proof`. The gate reads the target from the path/url/host fields it knows and then looks at every other string of the call: a recognisable path, address or command outside the scope denies it, whatever the field is called. A single plain word in a field with an unknown name counts as text, so the gate is not a complete filter for tools you do not trust.

**Checks you can run:**
- [Live WASM playground](https://yousofalali.github.io/qat/) — the real `qat-brain` T0 core auto-boots in your browser; 4 attack/allow presets, real decision hashes, measured latency.
- [Forensic verifier + Merkle-DAG causality graph](https://yousofalali.github.io/qat/verify.html) — drop any `.qat-proof`; verify Ed25519 + BLAKE3 + parent DAG offline; tamper localisation; copy-paste "Verified by QAT" badge.
- [5-level policy arena](https://yousofalali.github.io/qat/arena.html) — try to bypass the policy to reach `/vault/master.key`; the result is a local receipt.
- `qat wargame --iterations 128` — deterministic seeded red-vs-blue fuzz (path traversal, homoglyph domains, CIDR edges, JSON-RPC smuggling): 128/128 blocked, 6/6 controls allowed, plus fixed cases with a second target in fields of any other name; signed receipt in `dist/wargame-v1.2.0.qat-proof`.
- `qat dossier --proof <FILE>` — offline-verified, print-ready incident & compliance dossier (self-contained HTML, CSP `default-src 'none'`). `qat capsule export|apply` — Ed25519-signed immunity capsules that peer proxies enforce.
- **STEADYWORK live-estate proof** — read-only scoped audit of 5 domains / 180 URLs → 417-record proof, 6/6 negative boundary denials (`dist/steadywrk-estate-v1.2.0.qat-proof`).
<!-- claims:ignore:end -->

**Built in Aqaba · STEADYWORK** — MCP hardening sprints, red-team audits, sovereign deployments → [steadywrk.app/yousof](https://steadywrk.app/yousof)

### Core properties

- **Bound it.** No scope, no action. Ed25519 capability tokens bind an exact CIDR / domain / process / binary SHA-256 / operation, carry a TTL, and can be revoked before the call runs. The decision engine is **default-deny**.
- **Record it.** Every node and edge is content-addressed (BLAKE3 + SHA-256), Ed25519-signed, hash-chained and parent-linked in a Merkle-DAG. Every record is typed **`observed`** or **`inferred`** — reasoning is never presented as fact.
- **Prove it.** `qat proof verify` checks a Sijill `.qat-proof` offline — no server, no account. Change one covered byte and verification fails at the exact record. Need to share only part of it? `qat proof redact` writes a separate, commitment-based redacted projection (not a signed proof) — see [docs/PRIVACY.md](docs/PRIVACY.md).
- **Replay it.** `qat replay` reconstructs the state at any record or timestamp.
- **Stop it.** Revocation and TTL make later scope checks deny; the HUD hardware kill switch (Esc ×2) gates subsequent HUD-initiated analysis/synthesis and exposes honest `armed` / `generation` / `triggered` telemetry.
- **Licence and scope.** Apache-2.0 core, with one GPL-2.0-only eBPF carve-out. A control layer for mediated tools, not a sandbox for arbitrary code.

### The Windows HUD

![QAT HUD](docs/assets/hud/home-1440x900.png)

`qat` with no arguments opens the Windows HUD when it is installed. The home view is a stylised terrain map; the runtime state drives every indicator. `1`–`5` switch views · `0` / `Home` returns home · `Ctrl/Cmd+K` command palette · `/` command line · `D` typed-C diff · `S` Sijill scrubber · `T` time travel · `[` `]` step time · `V` verify and seal · `R` replay · `Space` motion · `?` shortcuts. States: boot · empty · live · alert · replay · proof-verified · degraded; images in [docs/assets/hud](docs/assets/hud/).

<!-- claims:ignore:start -->
[Live window capture](docs/assets/hud/live-capture.png) from the final smoke run: real `qat.exe` launch with `qat_core.dll` loaded and a 3-record ledger (the gallery hero above is the richer 8-record golden fixture); the 15-second state reel is [docs/assets/hud/qat-relief-15s.mp4](docs/assets/hud/qat-relief-15s.mp4). The native Windows titlebar is still present around the custom interior; this is documented as a known limitation.
<!-- claims:ignore:end -->

### Run the decision core in your browser (WASM playground, since v1.1.0)

[**Open the zero-install WASM playground →**](https://yousofalali.github.io/qat/) — source: [docs/index.html](docs/index.html).

It runs the real `qat-brain` T0 core compiled to `wasm32-wasip1` (212,473 B, `docs/wasm/qat_brain.wasm`) through a small WASI preview1 shim: edit the JSON and execute to get the real `allow` / `deny` / `review` decision + live browser latency. No server, no model, no API key.

<!-- claims:ignore:start -->
Also new in v1.1.0:

- **`qat brain decide`** — deterministic offline T0 decision core; measured median 3,400 ns parsed-request / 5,600 ns JSON+decide on one host → [benchmarks/RESULTS.json](benchmarks/RESULTS.json).
- **MCP server** — `python mcp/qat_mcp_server.py` exposes 5 local tools (`qat_doctor`, `qat_brain_decide`, `qat_scope_check`, `qat_ledger_verify`, `qat_proof_verify`); one-command setup: [mcp/README.md](mcp/README.md). The Official MCP Registry lists its metadata in [`server.json`](server.json); the listing is not a hosted endpoint or package.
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

Other tools refuse calls, and others keep signed records. **QAT does both in one program on your own computer, with no rules to write first.** Read [docs/COMPARISON.md](docs/COMPARISON.md) for where QAT fits, and where it is the wrong tool.
<!-- claims:ignore:end -->

### What is real / what is not claimed

| Surface | What it does | Evidence |
|---|---|---|
| **Recorder — the v1.0 claim surface** | `qat-ledger` · `qat-scope` · `qat-core` · `qat-cli`: signed default-deny capabilities, SQLite/rkyv Merkle-DAG ledger, deterministic replay, offline `qat proof verify` | QAT Bench v0 **4/12 passed** (QB-01..04, 20/20 trials) — [QATT-0001](docs/CLAIMS.md)–[QATT-0005](docs/CLAIMS.md) · [BENCHMARKS](docs/BENCHMARKS.md) |
| **Decision core — since v1.1** | `qat brain decide` — offline deterministic T0 core: `allow` / `deny` / `review` with reasons and a BLAKE3 `decision_hash` | [crates/qat-brain](crates/qat-brain/README.md) · [benchmarks/RESULTS.json](benchmarks/RESULTS.json) |
| **Playground + MCP — since v1.1** | [WASM playground](https://yousofalali.github.io/qat/) runs the T0 core in your browser; `python mcp/qat_mcp_server.py` exposes 5 local tools over stdio | [docs/index.html](docs/index.html) · [mcp/README.md](mcp/README.md) |
| **Aegis preview (since v2.6.0)** | `qat aegis run` / `demo` / `verify` / `compose`; browser Lens; `qat-probe`; `qat-oracle`; evidence engine. File-content effects only; self-consistent unless the ledger key is pinned; not audited | [AEGIS_CLAIMS](docs/AEGIS_CLAIMS.md) · [AEGIS-Bench](bench/aegis-bench-v0/README.md) · [red-team](research/08-aegis-redteam.md) |
| **v2.2.0 — hardware, redaction, timelines** | `qat doctor` TPM/hardware-attestation reporting · `qat proof redact` + `verify-redacted` · `qat proof verify --public-key` · `qat wargame --child` · escrow/immunity timelines in the verifier (labelled SIMULATION) | [PRIVACY](docs/PRIVACY.md) · [COMMANDS](docs/COMMANDS.md) · [CHANGELOG](CHANGELOG.md) |
| **v2.0 capability kernel** | `qat escrow` · `qat-exec` · `qat-flow` · `qat-quorum` · `qat-zk` (commitment-based, **not** zero-knowledge) · `qat-immunity` · live `--immunity-filter` / `--quorum-policy` / `--taint-lattice` | [ESCROW](docs/ESCROW.md) · [EXEC](docs/EXEC.md) · [QUORUM](docs/QUORUM.md) · [TAINT LATTICE](docs/TAINT_LATTICE.md) · [IMMUNITY](docs/IMMUNITY.md) · [ZK STATUS](docs/ZK_STATUS.md) |
| **QAT Labs preview** | HUD · `qat-mesh` · `qat-router` · `qat-re` · `qat-forge` · `qat-strike` · `qat-ring0` + eBPF · `qat-rsi` · `qat-cybernetics` — real code, **outside** the claim surface | [ARCHITECTURE](docs/ARCHITECTURE.md) · crate READMEs |

**Platform truth (short):** Windows 11 x64 is the verified host; the Linux CLI is built and smoke-tested in CI (ubuntu-24.04: demo, wargame, proof verify), but **Linux / Ring-0 runtime is UNVERIFIED** (no WSL2 on the build host; `qat-ring0` is advisory on Windows) and ONNX/NPU is not benchmarked (no ONNX model active). Aegis tests run in the Windows CI job; Linux and macOS Aegis confinement is not runtime-tested in CI. Hardware attestation is **not performed**: `qat doctor` reports TPM presence/readiness and says `signing_key: software-ed25519 (not hardware-bound)`. [docs/HARDWARE_MATRIX.md](docs/HARDWARE_MATRIX.md) · [docs/BENCHMARKS.md](docs/BENCHMARKS.md) · [docs/PRIVACY.md](docs/PRIVACY.md).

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

> **Honest state:** the *"Catch the Escape"* prompt-injection demo from the launch concept is still **not a `qat` command** — `qat wrap` only rewrites client settings. What runs is the deterministic evidence tour above and `qat demo --catch-escape` (a fixed 6-call scenario through the same proxy gate, 2 allowed / 4 blocked). The scope-denial transcript in QB-04 ([QATT-0004](docs/CLAIMS.md)) runs no LLM; it measures enforcement, not model susceptibility.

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

- **A scope check is a decision, not a jail.** It binds only QAT-mediated paths; a tool that is not connected through `qat wrap` or `qat proxy` bypasses it. Use a VM or container for hard isolation. [THREAT_MODEL](docs/THREAT_MODEL.md) · [ARCHITECTURE](docs/ARCHITECTURE.md)
- **Tamper-evident, not tamper-proof.** `qat proof verify` trusts the embedded ledger public key unless you pin it with `--public-key <64-hex>`; whoever holds `$QAT_HOME/keys` can re-sign history; there is no timestamp authority, transparency log or coverage field. [QAT_PROOF_SPEC](docs/QAT_PROOF_SPEC.md)
- **MCP and Wasm stay narrow previews.** The stdio MCP server wraps read-only local queries; the `qat-strike` MCP client/router and the `qat-rsi` Wasm sandbox are previews (protocol 2025-06-18 — no 2026-07-28, A2A or AG-UI conformance). [MCP](mcp/README.md) · [ARCHITECTURE](docs/ARCHITECTURE.md)

### Install

```bash
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/Yousofalali/qat/main/install.sh | bash

# Docker
docker build -t qat:2.7.0 https://github.com/Yousofalali/qat.git
docker run --rm qat:2.7.0 --help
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
- **[docs/AGENT_FLIGHT_RECORDER.md](docs/AGENT_FLIGHT_RECORDER.md)** — the category, the job and the design principle: a control, not an attack tool.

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
- **How do I put QAT in front of my agent?** `qat wrap` for MCP servers. The built-in tools of an agent, such as its shell, are not covered. There is no `qat kill`; the HUD's double-Esc switch only gates new HUD-initiated analysis/synthesis; it does not revoke scopes or seal the ledger.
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

**[COMMANDS](docs/COMMANDS.md)** · [QUICKSTART](docs/QUICKSTART.md) · [INSTALL](docs/INSTALL.md) · [DEMO](docs/DEMO.md) · [ARCHITECTURE](docs/ARCHITECTURE.md) · [AGENT FLIGHT RECORDER](docs/AGENT_FLIGHT_RECORDER.md) · [THREAT MODEL](docs/THREAT_MODEL.md) · [BENCHMARKS](docs/BENCHMARKS.md) · [CLAIMS](docs/CLAIMS.md) · [QAT PROOF SPEC](docs/QAT_PROOF_SPEC.md) · [STANDARDS](docs/STANDARDS.md) · [OWASP MAPPING](docs/OWASP_MAPPING.md) · [COMPARISON](docs/COMPARISON.md) · [FAQ](docs/FAQ.md) · [PRIVACY](docs/PRIVACY.md) · [ESCROW](docs/ESCROW.md) · [EXEC](docs/EXEC.md) · [QUORUM](docs/QUORUM.md) · [TAINT LATTICE](docs/TAINT_LATTICE.md) · [IMMUNITY](docs/IMMUNITY.md) · [ZK STATUS](docs/ZK_STATUS.md) · [ENTERPRISE](docs/ENTERPRISE.md) · [SIJILL SPEC](docs/specs/README.md) · [CONSISTENCY REPORT](docs/CONSISTENCY_REPORT.md) · [RELEASE](docs/RELEASE.md) · [RELEASE GATE](scripts/release_gate.py) · [LICENCE COMPLIANCE](docs/LICENSE_COMPLIANCE.md) · [PROVENANCE](docs/PROVENANCE.md) · [LLMS FULL](docs/llms-full.txt) · [PUBLIC DISCOVERY](docs/DISCOVERY.md) · **[WASM PLAYGROUND](https://yousofalali.github.io/qat/)** · **[ACADEMY](ACADEMY.md)** · **[SPONSORS](SPONSORS.md)** · **[GOVERNANCE](GOVERNANCE.md)** · **[MCP](mcp/README.md)** · **[BENCHMARK RECEIPTS](benchmarks/README.md)** · **[HARDWARE MATRIX](docs/HARDWARE_MATRIX.md)** · **[SILICON TELEMETRY](docs/SILICON_TELEMETRY.md)** · **[DISCOVERY MANIFEST](.well-known/mcp.json)** · **[AGENT DESCRIPTOR](.well-known/agent.json)** · **[STRUCTURED DATA](docs/assets/qat-schema.jsonld)** · [CHANGELOG](CHANGELOG.md) · [ROADMAP](docs/ROADMAP.md) · [vector logo](docs/logo.svg) · [vector banner](docs/hero_banner.svg)

### Licence, credits, provenance

- **QAT's original code:** [Apache-2.0](LICENSE). **One deliberate exception:** the eBPF programs in `crates/qat-ring0-ebpf` and `crates/qat-sandbox/bpf` are **GPL-2.0-only** (separate kernel-loaded programs; see [NOTICE](NOTICE)).
- **Brand assets** in `assets/brand/` are © 2026 Yousof Almalkawi and are **not** covered by the Apache-2.0 code licence.
- **Upstream:** 23 repositories were studied; 10 have copyleft/noncommercial or conflicting licences and are **reference-only — no code copied or linked**. Per-repo licences, pinned commits and usage mode: [CREDITS.md](CREDITS.md). Bundled dependencies/third-party notices: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Clean-room statement and verification: [docs/PROVENANCE.md](docs/PROVENANCE.md), [docs/LICENSE_COMPLIANCE.md](docs/LICENSE_COMPLIANCE.md).
- **`zword.exe`** (Apache-2.0, pinned commit) is bundled as a separate external process, not linked.
- **SBOM:** release assets include a CycloneDX 1.5 Rust SBOM (`qat-3.0.0.cdx.json` for v3.0.0); the checked-in [`sbom/`](sbom/) directory holds earlier snapshots plus per-crate files. Flutter/Dart is not in that SBOM.

### Status, conduct, cite

- **Status:** v3.0.0 ([release](https://github.com/Yousofalali/qat/releases/tag/v3.0.0)), Windows 11 x64 verified. Linux CLI is built and smoke-tested in CI; real Linux Landlock+seccomp+cgroup-scoped BPF-LSM tests passed on Ubuntu 24.04 kernel 7.0, while the Ring-0 host crate is type-checked only (runtime not exercised) and the Linux HUD is unverified. Aegis remains a research preview; no independent audit; EAT appraisal is pinned-key only, not hardware TEE attestation. QAT Bench v0 covers 4/12 tasks ([QATT-0005](docs/CLAIMS.md)); the rest are `not_run` or `BLOCKED`.
- **Contributing:** issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/CLAIMS.md](docs/CLAIMS.md) first — claims need receipts. Security reports go through [SECURITY.md](SECURITY.md).
- **Cite:** cite the repository and the recorded run id. See [CITATION.cff](CITATION.cff); archived DOI: [10.5281/zenodo.25463794](https://doi.org/10.5281/zenodo.25463794).
- **Maintainer:** [Yousof Almalkawi](https://steadywrk.app/yousof) — founder, STEADYWRK · Aqaba, Jordan.
- **Licence of contributions:** Apache-2.0 (inbound = outbound).

<p align="center"><sub>Built in Aqaba. Open to the world. · <strong>قَطّ</strong></sub></p>

---

<a id="العربية"></a>

## العربية

<div dir="rtl">

# قَطّ — بوابة بين وكيل الذكاء الاصطناعي وأدواته

**قَطّ** أداة محلية مفتوحة المصدر تعمل بين وكيل الذكاء الاصطناعي وخوادم MCP التي يستخدمها: تقرأ كل نداء أداة قبل أن يصل إلى الخادم، وتطبّق نطاقًا موقّعًا يرفض ما يخرج عن مشروعك، وتسجّل القرار في سجل موقّع يمكن التحقق منه دون اتصال.

**جديد في 3.0.0:** أدلة حبس نواة مقاسة وموقّعة داخل إيصالات Aegis، وتشغيل حقيقي لـ Landlock/seccomp وBPF-LSM على Ubuntu 24.04، وتقييم EAT/CWT مربوط بالتنفيذ، وإثباتات Bulletproofs ZK حقيقية لنطاقات الأرقام مع مُحقّق WASM، وطبقة إثبات QEMU للضيف وnamespace الشبكة وrollback، ومجموعة إعادة إنتاج مستقلة بلغة Python، وتقوية لسلسلة التوريد. ما زالت معاينة بحثية غير مدققة خارجيًا؛ تقييم EAT بمفتاح مثبّت ليس إسناد عتاد. التفاصيل: [docs/releases/v3.0.0.md](docs/releases/v3.0.0.md) · [التقرير الفني](docs/papers/qat-ati-2027.html) · [docs/AEGIS.md](docs/AEGIS.md).

**ابدأ الآن:** [الملعب التجريبي (WASM)](https://yousofalali.github.io/qat/) · [خادم MCP](mcp/README.md) · [الدليل السريع](docs/QUICKSTART.md) · [يوسف الملكاوي · /yousof](https://steadywrk.app/ar/yousof)

**سطر واحد للبدء:** `git clone https://github.com/Yousofalali/qat && cd qat && cargo build --release -p qat-cli --locked` ثم `.\target\release\qat.exe doctor`.

- **قيّده:** لا نطاق، لا فعل. رموز قدرة Ed25519 موقّعة تربط CIDR أو نطاقًا أو عمليةً أو بصمة SHA-256 محدّدة، بمدة صلاحية وإمكانية سحب. القرار الافتراضي: **رفض**.
- **سجّله:** كل عقدة وكل حافة مُجزّأة (BLAKE3 + SHA-256) وموقّعة بـ Ed25519 ومتسلسلة، وكل سجل مصنّف **`observed`** أو **`inferred`** — لا يُعرض الاستنتاج كحقيقة.
- **أثبته:** `qat proof verify` يتحقق من إثبات Sijill دون اتصال؛ تغيير بايت مشمول يُفشل التحقق عند السجل المحدّد.
- **أعِد تشغيله:** `qat replay` يعيد بناء الحالة عند أي سجل أو وقت.
- **أوقفه:** السحب وانتهاء الصلاحية يجعلان فحوصات النطاق اللاحقة تُرفض؛ ومفتاح القتل في الواجهة (Esc ×2) يوقف التحليل/التوليف اللاحقين ويُظهر حالة `armed` / `generation` / `triggered` بصدق.
- **جديد في 2.2.0:** تقرير `qat doctor` عن عتاد TPM وحالة الإسناد (`tpm`، `signing_key: software-ed25519`، `hardware_attestation: not_performed`)؛ و`qat proof redact` / `verify-redacted` لإسقاط انتقائي منفصل (`qat.redacted-proof/1`)؛ و`qat proof verify --public-key` لتثبيت مفتاح السجل؛ و`qat wargame --child`؛ و`qat escrow`؛ والحزم المرافقة `qat-exec` و`qat-flow` و`qat-quorum` و`qat-zk` (التزامات لا «صفر معرفة») و`qat-immunity`. القائمة الكاملة: [docs/COMMANDS.md](docs/COMMANDS.md). ومنذ 1.1.0: نواة القرار `qat brain decide`، والملعب التجريبي في المتصفح، وخادم MCP محلي بخمس أدوات.

**الحالة بصراحة:** الإصدار 3.0.0 هو الحالي، ومُتحقَّق منه على Windows 11 x64؛ وواجهة Linux CLI تُبنى وتُختبر في CI (ubuntu-24.04)، واجتازت اختبارات Landlock ABI 8 + seccomp + BPF-LSM الحقيقية على نواة Ubuntu 24.04، لكن حزمة Ring-0 المضيفة تُفحص أنواعها فقط (لم يُشغَّل وقت التشغيل)، وONNX/NPU غير مقيس (لا نموذج ONNX مُحمَّل)، والإسناد العتادي **غير مُنفَّذ** (`hardware_attestation: not_performed`)؛ تقييم EAT بمفتاح مثبّت ليس إسناد عتاد. Aegis معاينة بحثية غير مُراجَعة خارجيًا. يُشغّل QAT Bench v0 أربع مهام من 12 (QB-01..04) بخمس محاولات لكل مهمة، والباقي `not_run` أو `BLOCKED` — [QATT-0005](docs/CLAIMS.md). **لا ندّعي** «الأول» أو «الأفضل» أو «الأسرع» أو «آمنًا» أو «غير قابل للاختراق»، ولا توافق MCP / A2A / AG-UI. التفاصيل: [docs/CLAIMS.md](docs/CLAIMS.md) · [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) · [docs/HARDWARE_MATRIX.md](docs/HARDWARE_MATRIX.md) · [docs/PRIVACY.md](docs/PRIVACY.md).

**الترخيص:** الشيفرة الأصلية بترخيص Apache-2.0 (باستثناء برنامج eBPF بترخيص GPL-2.0-only المبيَّن في [NOTICE](NOTICE)). الأصول البصرية © 2026 يوسف الملكاوي وليست ضمن ترخيص الشيفرة.

**ابدأ:** [COMMANDS](docs/COMMANDS.md) · [QUICKSTART](docs/QUICKSTART.md) · [INSTALL](docs/INSTALL.md) · [DEMO](docs/DEMO.md) · [ARCHITECTURE](docs/ARCHITECTURE.md) · [QAT PROOF SPEC](docs/QAT_PROOF_SPEC.md) · [MCP](mcp/README.md) · [THREAT MODEL](docs/THREAT_MODEL.md) · [CLAIMS](docs/CLAIMS.md)

**المشرف:** [يوسف الملكاوي](https://steadywrk.app/ar/yousof) — مؤسس STEADYWRK · العقبة، الأردن.

</div>
