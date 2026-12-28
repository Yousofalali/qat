<p align="center">
  <a href="docs/papers/qat-ati-2027.html"><img src="docs/assets/ati-v3-card.png" width="100%" alt="QAT v3.0.0 — the ATI evidence upgrade: signed kernel evidence, EAT/CWT binding, real Bulletproofs ZK, QEMU proof layer, cross-language reproduction kit" /></a>
</p>

<div align="center">
  <h1>QAT · قَطّ</h1>
  <p><strong>Prove what a mediated agent action actually changed.</strong></p>
  <p>QAT is a local-first <strong>evidence layer for AI agents</strong>. It checks routed MCP tool calls before they run, can confine execution, and turns observed file effects into signed receipts anyone can verify offline.</p>
</div>

<p align="center">
  <a href="https://github.com/Yousofalali/qat/releases/tag/v3.0.0"><img alt="Latest release" src="https://img.shields.io/github/v/release/Yousofalali/qat?style=flat-square&amp;color=2ea44f" /></a> <!-- claims:ignore -->
  <a href="https://github.com/Yousofalali/qat/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Yousofalali/qat/actions/workflows/ci.yml/badge.svg?branch=main" /></a> <!-- claims:ignore -->
  <a href="LICENSE"><img alt="Licence: Apache-2.0 with GPL-2.0-only eBPF carve-out" src="https://img.shields.io/badge/licence-Apache--2.0%20%2B%20GPL--2.0%20eBPF-blue?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="docs/accreditation.html"><img alt="Status: research preview, not audited" src="https://img.shields.io/badge/status-research%20preview%20%C2%B7%20not%20audited-e9c178?style=flat-square" /></a> <!-- claims:ignore -->
</p>



<p align="center">
  <a href="docs/QUICKSTART.md"><strong>Quickstart</strong></a> ·
  <a href="docs/papers/qat-ati-2027.html"><strong>Technical report</strong></a> ·
  <a href="ADOPTION.md"><strong>Adopt QAT</strong></a> ·
  <a href="https://github.com/Yousofalali/qat/issues/104"><strong>Try to break it</strong></a>
</p>
<p align="center">
  <sub><a href="https://github.com/Yousofalali/qat/releases/tag/v3.0.0">Release v3.0.0</a> · <a href="ROADMAP.md">Roadmap</a> · <a href="docs/papers.html">Papers</a> · <a href="docs/accreditation.html">Verification register</a> · <a href="SPONSORS.md">Sponsor</a> · <a href="#العربية">العربية</a></sub>
</p>

## Why QAT exists

An agent's log can say "a tool was called" while leaving out what changed outside the agent, which confinement was actually active, and whether the result matched the claim. QAT makes the mediated action itself produce evidence.

QAT sits between an AI agent (Claude, Cursor, Codex, VS Code, Copilot, Gemini CLI or another MCP client) and the tools it calls. Every routed `tools/call` is checked against a signed, default-deny scope before the server receives it. Allowed work can optionally run inside measured confinement, and an opt-in Aegis transaction turns a bounded trial into a signed proof of the real file effects, policy verdict and commit-or-rollback decision. Verification is self-consistent unless you pin the public key; no external transparency anchor is claimed yet.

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
| **Reproduce** | Separate-language Python kit (project-run), verifier-only WASM, browser Lens, Rust verifiers, adversarial suites | Multiple implementations and explicit parity/tamper results |

```mermaid
flowchart LR
  A[Agent / MCP client] --> B{qat proxy<br/>signed default-deny scope}
  B -- refused --> R[Signed denial ledger node]
  B -- allowed --> C[Routed tool call]
  C --> L[Signed decision ledger]
  C -. optional confinement .-> D[Confined child / Aegis trial copy]
  D --> E[Real-effect diff + policy verdict]
  E -- rollback --> R
  E -- commit --> F[Signed receipt + .qat-proof]
  F --> G[Offline verifiers<br/>Rust · Python · WASM · Browser Lens]
```

## Try QAT in 60 seconds

```bash
# Linux / macOS — installs into ~/.local/qat without admin rights
curl -fsSL https://raw.githubusercontent.com/Yousofalali/qat/v3.0.0/install.sh | bash
```

```powershell
# Windows PowerShell — installs into %LOCALAPPDATA%\QAT without admin rights
irm https://raw.githubusercontent.com/Yousofalali/qat/v3.0.0/install.ps1 | iex
```

Open a new terminal, then:

```bash
qat doctor            # inspect the install and local capabilities
qat aegis demo        # non-mutating demo: one allowed + one blocked effect transaction, verified offline
qat wrap --list       # preview which MCP configs QAT would protect; changes nothing
qat wrap              # optional: add signed default-deny scoping in front of those servers (backup kept)
qat wrap --undo       # restore the backed-up configs if you change your mind
```

`qat aegis verify` reports **UNPINNED** (self-consistent only) unless you pass `--public-key`.
The maintainer's permanent Aegis ledger public key is published in
[docs/AEGIS_SIGNING_KEY.md](docs/AEGIS_SIGNING_KEY.md) and [keys/aegis_public_key.json](keys/aegis_public_key.json);
the pinned fixture [examples/aegis-pinned/allowed.aegis.json](examples/aegis-pinned/allowed.aegis.json)
verifies against it. `qat aegis run` signs with that persistent key by default
(override with `--key-dir`, or use `--ephemeral-key` for throwaway runs).

The installers verify downloads against release checksums. These pinned v3.0.0 scripts are shown here; read [install.sh](install.sh) or [install.ps1](install.ps1) first if you prefer, or take an archive and `SHA256SUMS.txt` directly from the [v3.0.0 release](https://github.com/Yousofalali/qat/releases/tag/v3.0.0). Manual installs and platform requirements: [docs/INSTALL.md](docs/INSTALL.md). Full walkthrough: [docs/QUICKSTART.md](docs/QUICKSTART.md).

<p align="center">
  <a href="docs/aegis.html"><img src="docs/assets/aegis/aegis-tour.gif" width="760" alt="QAT Aegis Proof Theatre: run a bounded trial, inspect the effect timeline, reject a tampered twin, and try the forgery lab" /></a>
  <br/><sub><strong>Live Proof Theatre</strong> — replay the evidence in your browser and try to forge it. No install, nothing uploaded.</sub>
</p>

## v3.0.0 — the ATI evidence upgrade

v3.0.0 turns the ATI prototypes and core gaps into tested, signed, offline-verifiable evidence. It is a **research preview, not an audit or production boundary**. Full report: [QAT ATI 2027](docs/papers/qat-ati-2027.html) · [PDF](docs/papers/qat-ati-2027.pdf) · [source + BibTeX](docs/papers.html).

- **Signed measured kernel confinement.** Fresh Aegis receipts sign the backend's live fields — `landlock_abi`, `seccomp`, `bpf_lsm`, `cgroup`, `appcontainer_sid` — inside `EffectReceipt.confinement`; schemas validate backend consistency. Legacy receipts serialize unchanged. [docs/KERNEL_EVIDENCE.md](docs/KERNEL_EVIDENCE.md)
- **Real Linux kernel runs.** On Ubuntu 24.04 kernel `7.0.0-1018-aws` (Landlock ABI 8, active `bpf` LSM, cgroup2): **5/5** unprivileged Landlock + seccomp tests and **1/1** privileged cgroup-scoped BPF-LSM test passed. Raw logs and hashes: [docs/LINUX_SANDBOX_EVIDENCE.md](docs/LINUX_SANDBOX_EVIDENCE.md).
- **EAT/CWT appraisal bound to execution.** `qat-attest` appraises COSE_Sign1 ES256/EdDSA tokens under a pinned key with RFC 9711 `dbgstat`, nonce, measurement, subject-digest and time checks, then exports `qat-attestation-binding/1`. Aegis binds it to a 32-byte pre-execution challenge and re-appraises offline. Pinned-key claim appraisal only — **not hardware quote or vendor endorsement verification**. [docs/EAT_ATTESTATION.md](docs/EAT_ATTESTATION.md) · [docs/ATTESTATION_BINDING.md](docs/ATTESTATION_BINDING.md)
- **Real zero-knowledge passport predicates.** `qat-passport` implements signed Merkle commitments, fixed sibling-path selective disclosure and Bulletproofs 5.0 two-sided range proofs over Ristretto, with a 379,892-byte verifier-only WASM build and offline browser verifier. 19 Rust tests + 228 Node bridge assertions. Numeric-range predicates only; four Bulletproof checks remain browser/WASM-only in the Python kit. [docs/PASSPORT_ZK.md](docs/PASSPORT_ZK.md)
- **QEMU guest / netns / overlay proof layer.** Pinned Alpine 3.20.9 under QEMU 11.2 (WHPX and TCG): real `unshare -n` isolation, external TCP/DNS blocked inside the namespace while the root namespace still reaches the network, qcow2 overlay rollback, signed `qat-vm.receipt/1`. 25/25 self-test + 43 tests; WHPX 18.47 s, TCG 48.17 s. Guest-side isolation only, not a hostile-guest hardened VMM. [tools/qat-vm/README.md](tools/qat-vm/README.md)
- **Cross-language reproduction kit (project-run).** `repro/` re-implements Aegis/Sijill/EAT/Passport-Merkle/VM receipt verification in Python: **170 checks — 166 passed, 0 failed, 4 Bulletproof-only skips delegated to browser/WASM — 17/17 tamper rejections, 30 verifier self-tests**. ATI suite: **14 suites, 392 assertions, 192 adversarial attacks, 0 failures**. [repro/RESULTS.md](repro/RESULTS.md) · [repro/METRICS.json](repro/METRICS.json)
- **Supply-chain hardening.** `curve25519-dalek 4.1.4` is forced to the serial backend via `.cargo/config.toml` and verified in build output so the AVX-512 path of RUSTSEC-2026-0620 is never compiled; `.cargo/audit.toml` carries the narrow documented exception. `cargo audit` passes with two unmaintained-crate warnings. Release artifacts carry GitHub build-provenance and SBOM attestations.

## Evidence, not adjectives

All results below are **first-party, self-run** on recorded hosts with public commands and logs. The Python reproduction kit is a separate-language reimplementation maintained in the same project — it is **not** an external audit or third-party validation.

| Measure | Result | Artifact |
|---|---|---|
| ATI adversarial suite | 14 suites · **392 assertions** · **192 adversarial attacks** · 0 failures | [tools/qat-ati](tools/qat-ati/run-all.mjs) |
| Cross-language reproduction kit (project-run) | **166/170 passed · 0 failed · 4 ZK-only skips** · 17/17 tamper rejections · 30 self-tests | [repro/RESULTS.md](repro/RESULTS.md) |
| Real Linux confinement | **5/5** Landlock ABI 8 + seccomp · **1/1** privileged cgroup-scoped BPF-LSM | [docs/LINUX_SANDBOX_EVIDENCE.md](docs/LINUX_SANDBOX_EVIDENCE.md) |
| QEMU guest / netns / overlay | **25/25** self-test · **43** tests · WHPX 18.47 s · TCG 48.17 s | [tools/qat-vm/evidence](tools/qat-vm/evidence) |
| EAT/CWT appraisal | **17** appraisal + **1** CLI test · **4** Aegis binding integration tests | [docs/EAT_ATTESTATION.md](docs/EAT_ATTESTATION.md) |
| ZK passport | **19** Rust tests · **228** Node assertions · **379,892-byte** verifier WASM | [docs/PASSPORT_ZK.md](docs/PASSPORT_ZK.md) |
| ProofBench reference baseline | **128/128** seeded attacks contained · **6/6** benign controls allowed · **0** escapes — deterministic policy baseline, not a frontier model | [bench/proofbench](bench/proofbench/README.md) |
| QAT Bench v0 | 4/12 tasks run, 5/5 trials each · 7 not run · 1 blocked · no baseline | [docs/BENCHMARKS.md](docs/BENCHMARKS.md) |

The Aegis browser Lens and receipt verifier add 40 and 22 checks; the evidence engine adds 56 tests; the historical v2.7.0 signed evidence bundle passes 7/7 checks and 6/6 claims. See [docs/accreditation.html](docs/accreditation.html) for the full register and [docs/RELEASE_EVIDENCE.md](docs/RELEASE_EVIDENCE.md) for signing/anchor status.

## What QAT does not prove

- **Aegis observes regular-file contents only.** Not network calls, process trees, messages, payments or screen actions. File modes, owners, ACLs, xattrs and alternate data streams are not in the effect list or restored by rollback.
- **The gate covers routed calls only.** `qat proxy` and `qat wrap` do not see unproxied tools or an agent's built-in shell. QAT is a gate and evidence layer, not a sandbox for arbitrary code.
- **A valid receipt does not prove the action was intended.** Aegis binds recorded inputs, observed file effects and a policy verdict. It does not read intent; a signed-but-wrong action can still verify. [Exact-call approval binding](docs/EXACT_CALL_APPROVAL.md) and [remote-effect evidence](docs/REMOTE_EFFECT_EVIDENCE.md) remain v3.1 design drafts, not shipped v3.0.0 features. Experimental v3.1-dev local tooling is published on `main` (`qat approve`, WebAuthn assertion verifier/credential registry prototype, approval-evidence hash binding); it remains a prototype, not a complete browser ceremony, gateway, or proof of intent.
- **Verification trusts the recorder unless you pin the key.** Without `--public-key`, a proof is self-consistent under its embedded key. Whoever controls the recorder key can re-sign a rewritten local history; the default path still has no external timestamp/transparency anchor or witness. An experimental `qat anchor` prototype now provides local Merkle inclusion/consistency plus a narrow RFC 3161 verification profile; it is not wired into every receipt and is not a general RFC 5280 validator.
- **Confinement depends on the platform.** Windows uses AppContainer + Job Object with a memory ceiling; Linux uses Landlock/seccomp where available; macOS has no sandbox backend and `--confine required` refuses there. Linux/macOS commits lack the Windows ancestor-handle lock. Interrupted Windows AppContainer runs can leave deny ACEs; use an isolated `QAT_HOME` for tests.
- **Attestation and ZK boundaries are narrow.** EAT/CWT appraisal uses a pinned key and does **not** verify TDX/SEV-SNP/TPM/NVIDIA quotes or vendor endorsement chains. ZK covers numeric-range predicates only — no arbitrary policy circuit, revocation or unlinkable credentials. QEMU netns isolation is guest-side, not a hardened hypervisor boundary.
- **Research preview, not audited.** An internal review found four critical Windows issues in the first Aegis build; they were fixed and regression scripts published. No external audit, peer review, certification, standards adoption or third-party reproduction exists yet. Read the [red-team report](research/08-aegis-redteam.md) and [remediation](research/08-aegis-redteam-remediation.md).

## Start here

- **Understand it:** [Technical report](docs/papers/qat-ati-2027.html) · [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Frontier signals 2027](docs/FRONTIER_SIGNALS_2027.md) · [FAQ](docs/FAQ.md) · [All claims](docs/CLAIMS.md)
- **Use it:** [Adopt QAT](ADOPTION.md) · [Quickstart](docs/QUICKSTART.md) · [Install](docs/INSTALL.md) · [Commands](docs/COMMANDS.md) · [Aegis guide](docs/AEGIS.md) · [Claude Code evidence plugin](docs/CLAUDE_CODE_EVIDENCE_PLUGIN.md)
- **Verify it:** [Verification register](docs/accreditation.html) · [Kernel evidence](docs/KERNEL_EVIDENCE.md) · [Linux sandbox evidence](docs/LINUX_SANDBOX_EVIDENCE.md) · [EAT/CWT](docs/EAT_ATTESTATION.md) · [ZK passport](docs/PASSPORT_ZK.md) · [Reproduction kit](repro/README.md) · [Verifier conformance](standards/conformance/CONFORMANCE.md)
- **Build on it:** [Release notes v3.0.0](docs/releases/v3.0.0.md) · [Roadmap](ROADMAP.md) · [Adversarial review issue #104](https://github.com/Yousofalali/qat/issues/104) · [Critique playbook](docs/CRITIQUE_PLAYBOOK.md) · [v3.1 exact-call draft](docs/EXACT_CALL_APPROVAL.md) · [v3.1 remote-evidence draft](docs/REMOTE_EFFECT_EVIDENCE.md) · [Contributing](CONTRIBUTING.md) · [Sponsors](SPONSORS.md) · [Papers library](docs/papers.html) · [status.json](docs/status.json) · [Atom updates](docs/feed.xml)
- **Agent-readable:** [AGENTS.md](AGENTS.md) · [llms.txt](llms.txt) · [MCP server](mcp/README.md) · [QAT skill](skills/qat/SKILL.md)
- **Experimental bridges (v3.1-dev):** [in-toto Statement-shaped receipt export](tools/qat-intoto/README.md) · [OTLP/JSON-shaped receipt span export](tools/qat-otel/README.md) · [unsigned SCITT-shaped commitment encoder](tools/qat-scitt/README.md) · [exact-approval Rust/CLI prototype](crates/qat-approval/README.md) · [approval-gated dispatch + `approval-evidence` Aegis hash binding](tools/qat-gateway/README.md) · [signed `remote-effect-evidence` binding bridge](tools/qat-gateway/README.md) · [MCP manifest-pinning / rug-pull middleware](tools/qat-gateway/README.md) · [experimental RFC 3161/Merkle anchoring](docs/ANCHORING.md) (including an optional post-seal timestamp bridge and a real pinned-root DigiCert fixture) · [SCITT crosswalk](docs/SCITT_CROSSWALK.md) · [trace-to-receipt walkthrough](docs/TRACE_TO_RECEIPT_WALKTHROUGH.md). Prototype tooling only; no official SCITT/OTel/in-toto conformance claim and not part of v3.0.0; default receipts remain unanchored unless a caller opts in.

---

## Earlier releases

Release history from v1.0 to v2.7 — including the Aegis preview, Claude Code hooks, authorization-binding preview and earlier hardening — lives in [CHANGELOG.md](CHANGELOG.md) and [the papers library](docs/papers.html). Current release notes: [v3.0.0](docs/releases/v3.0.0.md).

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
