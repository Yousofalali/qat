<p align="center">
  <a href="#english"><img src="docs/banner.png" width="860" alt="QAT" /></a>
</p>

<div align="center">
  <img src="assets/brand/qat-mark-512.png" width="96" alt="QAT emblem" />
  <h1>QAT · قَطّ</h1>
  <p><strong>A gate between your AI agent and its tools.</strong></p>
  <p>QAT checks each tool call before it runs, refuses what leaves your project, and keeps a signed record you can verify offline.</p>
</div>

<p align="center">
  <a href="LICENSE"><img alt="Licence: Apache-2.0" src="https://img.shields.io/badge/licence-Apache--2.0-blue?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="https://github.com/Yousofalali/qat/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Yousofalali/qat/actions/workflows/ci.yml/badge.svg?branch=main" /></a> <!-- claims:ignore -->
  <a href="https://github.com/Yousofalali/qat/releases"><img alt="Release" src="https://img.shields.io/github/v/release/Yousofalali/qat?include_prereleases&amp;style=flat-square" /></a> <!-- claims:ignore -->
  <a href="https://doi.org/10.5281/zenodo.25463794"><img alt="DOI: 10.5281/zenodo.25463794" src="https://zenodo.org/badge/DOI/10.5281/zenodo.25463794.svg" /></a> <!-- claims:ignore -->
  <a href="SPONSORS.md"><img alt="Sponsor QAT" src="https://img.shields.io/badge/sponsor-QAT-e9c178?style=flat-square" /></a> <!-- claims:ignore -->
</p>

<p align="center">
  <a href="docs/AEGIS_CLAIMS.md"><img alt="Aegis tests: 48 passing" src="https://img.shields.io/badge/Aegis%20tests-48%20passing-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="docs/AEGIS_CLAIMS.md"><img alt="Browser Lens: 40 checks" src="https://img.shields.io/badge/browser%20Lens-40%20checks-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="docs/RELEASE_EVIDENCE.md"><img alt="Evidence: 7 signed checks, 6 claims" src="https://img.shields.io/badge/evidence-7%20signed%20checks%20%C2%B7%206%20claims-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="docs/aegis-attack-range.html"><img alt="Attack range: 25 tamper attempts rejected (self-run)" src="https://img.shields.io/badge/attack%20range-25%20rejected%20%C2%B7%20self--run-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="docs/accreditation.html"><img alt="Status: research preview, not audited" src="https://img.shields.io/badge/status-research%20preview%20%C2%B7%20not%20audited-e9c178?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="docs/QUICKSTART.md"><img alt="Windows 11 x64 verified" src="https://img.shields.io/badge/Windows%2011%20x64-verified-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
  <img alt="Languages: English and Arabic" src="https://img.shields.io/badge/language-English%20%C2%B7%20%D8%A7%D9%84%D8%B9%D8%B1%D8%A8%D9%8A%D8%A9-6f42c1?style=flat-square" /> <!-- claims:ignore -->
</p>

<p align="center">
  <a href="docs/VERIFY_RECEIPT.md"><img alt="Receipt verifier: 22 tests" src="https://img.shields.io/badge/receipt%20verifier-22%20tests-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="docs/RELEASE_EVIDENCE.md"><img alt="Evidence engine: 56 tests" src="https://img.shields.io/badge/evidence%20engine-56%20tests-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="docs/papers.html"><img alt="Papers: 8 with HTML and PDF" src="https://img.shields.io/badge/papers-8%20%C2%B7%20HTML%20%2B%20PDF-e9c178?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="docs/AUTH_BINDING.md"><img alt="Authorization binding: optional preview" src="https://img.shields.io/badge/auth%20binding-optional%20preview-e9c178?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="https://github.com/Yousofalali/qat/pull/83"><img alt="PR #83 merged to main" src="https://img.shields.io/badge/PR%20%2383-merged%20to%20main-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
</p>

<p align="center">
  <a href="docs/accreditation.html"><strong>Verification &amp; accreditation register</strong></a> — what is verified, by which check, and what is not held ·
  <a href="docs/papers.html"><strong>Papers library</strong></a> — papers, reports and research notes with HTML, PDF, source and BibTeX ·
  <a href="https://doi.org/10.5281/zenodo.25463794">Software DOI</a> ·
  <a href="docs/feed.xml">Updates (Atom)</a> · <a href="docs/status.json">status.json</a>
</p>

<p align="center">
  <a href="#english">English</a> · <a href="#العربية">العربية</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="docs/releases/v3.0.0.md">Release notes</a> · <a href="ROADMAP.md">Roadmap</a>
</p>

## What QAT is

QAT runs on your computer between an AI agent (Claude, Cursor, VS Code, Copilot, Gemini CLI, or another MCP client) and the MCP servers it uses. It reads every `tools/call` before the server receives it, applies a default-deny scope, and records the decision as a signed, hash-chained ledger entry. At the end of a session it can seal a `.qat-proof` that anyone can verify offline, without QAT or a network.

The threat is specific: a prompt-injected web page or tool result can tell an agent to read `~/.ssh/id_rsa`, copy a `.env` file to an outside address, overwrite a source file, or run a command. A connected server can also expose more than the agent was given it for. QAT looks at every string in the call, not only the field named `path` or `url`, and refuses targets outside the scope:

```text
read docs/guide.md                        passes
search src for "TODO"                     passes
read .env                                 refused   `.env` usually holds passwords or keys
read docs/guide.md, output: ../copy.md    refused   field `output` holds a path outside the workspace
write src/index.ts                        refused   operation 'write' is not in scope
```

QAT is strict on purpose. Of 420 ordinary calls recorded from a coding agent, 58 passed and 362 were refused ([how that was measured](docs/releases/v2.5.0.md#what-was-measured-and-by-whom)). It fits servers that look things up and servers you do not fully trust; it does not fit a server whose job is to write. It reads a call before it runs: it does not see what a tool does afterwards, and it does not see tools that are not routed through it. It is a gate, not a sandbox.

## Install and first run

```bash
# Linux, macOS: into ~/.local/qat, with a link in ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/Yousofalali/qat/main/install.sh | bash
```

```powershell
# Windows PowerShell: into %LOCALAPPDATA%\QAT
irm https://raw.githubusercontent.com/Yousofalali/qat/main/install.ps1 | iex
```

Neither needs administrator rights. Both check the download against the release checksum. Whether a file was built from this source you can check yourself: [docs/INSTALL.md](docs/INSTALL.md). If you would rather read the script first, save [install.sh](install.sh) or [install.ps1](install.ps1), read it, and run it. Open a new terminal afterwards, then:

```bash
qat doctor            # checks the install and local capabilities
qat wrap --list       # shows which MCP server settings qat would change; changes nothing
qat wrap              # puts qat proxy --auto-scope in front of those servers, with a backup
qat aegis demo        # runs one allowed and one blocked effect transaction, and verifies both
```

Tested on Windows 11 x64, Ubuntu 22.04 and 24.04, and Debian 12, all x64. Linux arm64 needs Ubuntu 24.04, Debian 13 or newer; macOS needs 13.4 or newer. Those archives are built and started on GitHub's runners. The Windows CLI needs the Microsoft Visual C++ 2015-2022 x64 Redistributable. Uninstall and manual installs are in [docs/INSTALL.md](docs/INSTALL.md).

## What is new in v3.0.0 — the ATI evidence upgrade

v3.0.0 turns the QAT ATI prototypes and core gaps into tested, signed evidence. It remains a research preview, not an audit or production boundary. Full technical report: [QAT ATI 2027](docs/papers/qat-ati-2027.html) ([PDF](docs/papers/qat-ati-2027.pdf), [source](docs/paper/qat-ati-2027.md)).

- **Signed measured kernel confinement evidence.** Fresh Aegis receipts sign the sandbox backend's live fields (`report_schema`, `landlock_abi`, `seccomp`, `bpf_lsm`, `cgroup`, `appcontainer_sid`) inside `EffectReceipt.confinement`; `schemas` validates backend consistency. Legacy receipts serialize unchanged and keep their 14/15 check counts. See [docs/KERNEL_EVIDENCE.md](docs/KERNEL_EVIDENCE.md).
- **Real Linux kernel runtime evidence.** On Ubuntu 24.04 kernel `7.0.0-1018-aws` (Landlock ABI 8, active `bpf` LSM, writable cgroup2): 5/5 unprivileged Landlock + seccomp tests and 1/1 privileged cgroup-scoped BPF-LSM test passed. Raw logs and hashes: [docs/LINUX_SANDBOX_EVIDENCE.md](docs/LINUX_SANDBOX_EVIDENCE.md).
- **EAT/CWT TEE attestation ingestion.** New `qat-attest` crate appraises COSE_Sign1 EAT/CWT tokens (ES256/EdDSA) under a pinned key with RFC 9711 `dbgstat`, nonce, measurement, subject-digest and time checks, and exports self-contained `qat-attestation-binding/1`. Aegis binds it into signed receipts against a pre-execution challenge and re-appraises offline; `qat aegis run --attestation-binding`, `qat aegis verify --require-attestation`. Pinned-key claim appraisal only — no hardware quote or endorsement-chain verification. See [docs/EAT_ATTESTATION.md](docs/EAT_ATTESTATION.md) and [docs/ATTESTATION_BINDING.md](docs/ATTESTATION_BINDING.md).
- **Real zero-knowledge passport predicates.** New `qat-passport` crate implements `qat-passport/2` signed Merkle commitments, fixed sibling-path selective disclosure without the full passport, and genuine Bulletproofs 5.0 two-sided range proofs over Ristretto. Includes a 379,892-byte verifier-only WASM build and offline [browser verifier](docs/passport-zk.html). 19 Rust tests, 228 Node bridge assertions; 4 Bulletproof checks remain intentionally outside the Python verifier. See [docs/PASSPORT_ZK.md](docs/PASSPORT_ZK.md).
- **OS/network virtualization layer.** `tools/qat-vm` boots a pinned Alpine 3.20.9 guest in QEMU 11.2 (WHPX or TCG), proves `unshare -n` network-namespace isolation inside the guest (loopback works; external TCP/DNS fails; root namespace still reaches the internet), proves qcow2 overlay rollback, and emits an Ed25519-signed `qat-vm.receipt/1`. 25/25 self-test and 43 unit/integration tests; WHPX run 18.47 s, TCG run 48.17 s. Guest-side isolation only, not a hostile-guest hardened VMM. See [tools/qat-vm/README.md](tools/qat-vm/README.md).
- **Independent cross-language reproduction.** `repro/` re-implements Aegis/Sijill/EAT/Passport-Merkle/VM receipt verification in Python (`cryptography`, `cbor2`, `blake3`) and checks 170 checks: 166 passed, 0 failed, 4 Bulletproof-only subchecks delegated to browser/WASM, 17/17 tamper rejections; 30 verifier self-tests. ATI suite: 392 assertions + 192 adversarial attacks. See [repro/README.md](repro/README.md), [repro/RESULTS.md](repro/RESULTS.md), [repro/METRICS.json](repro/METRICS.json).
- **Supply-chain hardening.** `curve25519-dalek 4.1.4` (pulled by Bulletproofs 5.0) is forced to the serial backend via `.cargo/config.toml` and verified in build-script output, so the AVX-512 path of RUSTSEC-2026-0620 is never compiled; `.cargo/audit.toml` carries the narrow documented exception. `cargo audit` locally passes with only two unmaintained-crate warnings.

## What was new in v2.7.0

v2.7.0 is a hardening and distribution release. It brings the optional authorization binding and the papers/register work from PR #84 into a stable tag, adds a kernel-enforced Windows memory ceiling and a signed sandbox evidence check, adds signed Claude Code evidence hooks (PR #87), scrubs internal references from the public docs, publishes the canonical nextgen triage page, and fixes the MCP metadata namespace case. Full notes: [docs/releases/v2.7.0.md](docs/releases/v2.7.0.md). Aegis was introduced in v2.6.0 and remains a research preview: [docs/AEGIS.md](docs/AEGIS.md) · [docs/AEGIS_CLAIMS.md](docs/AEGIS_CLAIMS.md).

- **Optional authorization binding (PR #84; not in v2.6.0).** An Aegis receipt may optionally carry a signed `authorization` object (`qat-aegis.authorization-binding/1`): `kind` (`wag-token` or `agent-passport`) + the SHA-256 digest of the artifact + optional unverified `action_id` / `issuer`. Unbound bundles verify with 14 checks; a bound receipt adds one check (15). `--require-auth-binding`, `--expect-auth-kind` and `--expect-auth-digest` enforce a match. This is a **hash commitment only** — no token/passport signature, issuer, audience, expiry, revocation, DPoP or nonce validation, and not the full proposed profile. Details and limits: [docs/AUTH_BINDING.md](docs/AUTH_BINDING.md).
- **Windows kernel memory ceiling (PR #85).** Set `QAT_SANDBOX_MAX_MEMORY_MB` to a positive integer MiB (1..=1048576) before spawning a confined Windows child. The Job Object receives kernel-enforced `PROCESS_MEMORY` and `JOB_MEMORY` limits; an over-limit allocation fails, and a malformed value refuses the spawn instead of running without the limit. The confinement report notes the ceiling. `cargo test -p qat-sandbox --locked` runs 17 tests on Windows, including the control/over-limit allocation test. Windows only; memory only; a self-test path, not an audit. See [docs/SANDBOX.md](docs/SANDBOX.md).
- **Signed sandbox evidence check (PR #85).** The evidence bundle adds `sandbox.tests` (`cargo test -p qat-sandbox --locked`). The clean-tree rebuild passes 7/7 checks and 6/6 claims, including strict authorization-binding verification and the Windows AppContainer confinement and memory-ceiling tests. Its signing key and anchoring status are recorded in [docs/RELEASE_EVIDENCE.md](docs/RELEASE_EVIDENCE.md).
- **Claude Code signed evidence hooks (PR #87).** The root `qat` Claude Code plugin adds `SessionStart`, `PreToolUse`, `PostToolUse`, `PostToolUseFailure` and `SessionEnd` hooks that append hash-only, signed ledger nodes, record the target path and before/after SHA-256 for `Write`/`Edit`/`MultiEdit`/`NotebookEdit`, and export and verify a signed `.qat-proof` at `SessionEnd`. An optional deterministic deny policy covers tools, paths and `Bash` regexes; a malformed policy fails closed. Retried `PreToolUse`/`PostToolUse`/`PostToolUseFailure` deliveries with the same `tool_use_id` are recorded once. The 23 real-binary hook tests and `claude plugin validate --strict` pass; the hooks have **not** yet been exercised in a live Claude Code session. Hooks run outside Claude Code's sandbox, `Bash` effects are not observed, and the deny hook is an extra control, not a sandbox. See [docs/CLAUDE_CODE_EVIDENCE_PLUGIN.md](docs/CLAUDE_CODE_EVIDENCE_PLUGIN.md).
- **Opsec scrub and canonical nextgen triage (PR #86).** Public docs use canonical URLs and omit internal account/repository notes, and the canonical nextgen triage page is published with sitemap and `llms` discovery links. See [docs/nextgen.html](docs/nextgen.html).
- **MCP metadata exact case.** `server.json` and `packaging/aegis/registry.json` keep the name `io.github.Yousofalali/qat`; the v2.7.0 metadata-only entry was published to the Official MCP Registry through GitHub Actions OIDC. It describes QAT's local stdio server, not a hosted service or published package.
- **Papers and verification register (PR #84).** The papers library and the verification & accreditation register are in this release. The software DOI archives v2.4.0, not any paper; no external audit or independent reproduction is claimed.
- **Aegis, Probe, Oracle, Lens and the evidence engine (from v2.6.0).** The proof-of-effect transaction commands, browser Lens, `qat-probe`, `qat-oracle` and the evidence engine remain part of the release. See [docs/releases/v2.6.0.md](docs/releases/v2.6.0.md) for their introduction.

## Scope and limits

- **Aegis v0 observes file contents.** It sees regular files in the trial copy, minus `copy_excludes`. It does not observe network calls, process effects, message sends, payments or screen actions. File modes, owners, ACLs, xattrs and alternate data streams are not part of the effect list or restored by rollback.
- **Confinement depends on the platform.** Windows uses AppContainer with a Job Object; Linux uses Landlock and seccomp where available. The Windows commit path holds directory handles to close the junction and ancestor-swap race; Linux and macOS commit have no equivalent lock. macOS has no QAT sandbox backend, so `--confine required` refuses there. A bundle from an unconfined run is recorded but does not verify as a valid Aegis transaction.
- **Verification trusts the recorder.** Without `--public-key`, verification is self-consistent under the key embedded in the bundle, not an identity check. Aegis uses a fresh in-memory ledger per transaction; there is no persistent Aegis ledger, witness or external anchor yet. Commit is optimistic and best-effort across files, not crash-atomic.
- **The gate covers routed calls only.** `qat proxy` and `qat wrap` cover MCP `tools/call` requests routed through them, not the agent's built-in shell or unproxied tools. `qat-probe` is not a scanner or a CVE authority. `qat-oracle` is a local single-operator prototype with no quorum, SLA or trusted time. `qat aegis compose` is a deterministic report, not a signed proof.
- **Windows profiles can accumulate ACL entries.** AppContainer runs add a deny ACE for a temporary SID to hidden paths, including `%USERPROFILE%\.qat` when it exists. Normal exit revokes it; interrupted runs can leave entries. On the release host this reached 800+ entries on `%USERPROFILE%\.qat`, and one sandbox launch then failed with `GetNamedSecurityInfoW failed: 122`. A fresh profile is unaffected. For long-lived profiles, use an isolated `QAT_HOME` for test runs or clean the accumulated AppContainer ACEs from the QAT home. A cleanup fix is a follow-up.
- **Research preview, not audited.** No independent audit has been done. An internal review found four critical Windows issues in the first Aegis build; they are fixed and the original exploit scripts now fail, but the residual limits above remain. Read [the red-team report](research/08-aegis-redteam.md) and [remediation status](research/08-aegis-redteam-remediation.md) before consequential use.

## Measured results and what is not proven

The numbers below were produced by the project's own AI agents and maintainer, on one Windows 11 x64 host unless stated, with the tests and scripts in this repository. Nobody outside the project has reproduced or audited them.

- **v3.0.0 ATI evidence:** signed measured kernel confinement in Aegis receipts; real Ubuntu 24.04 kernel 7.0 runs with **5/5** unprivileged Landlock ABI 8 + seccomp and **1/1** privileged cgroup-scoped BPF-LSM; `qat-attest` 17 appraisal + 1 CLI tests and 4 Aegis binding integration tests; `qat-passport` 19 Rust tests + 228 Node assertions; QEMU layer 25/25 self-test + 43 tests; independent Python kit **170 checks: 166 passed, 0 failed, 4 skipped**, **17/17** tamper rejections, 30 verifier self-tests; ATI suite **14 suites, 392 assertions, 192 adversarial attacks, 0 failures**. Pinned-key EAT appraisal is not hardware quote verification. See [the v3 technical report](docs/papers/qat-ati-2027.html), [kernel evidence](docs/KERNEL_EVIDENCE.md), [Linux sandbox evidence](docs/LINUX_SANDBOX_EVIDENCE.md) and [reproduction results](repro/RESULTS.md).
- **Aegis:** 48 tests (22 unit, 15 integration, 11 composition); `qat aegis verify` passes 14 checks on the allowed and blocked demo bundles and 15 on the bound sample; strict verification checks the expected `wag-token` digest; the 25-case evidence-tamper range rejected 25 of 25 cases and accepted the valid control; AEGIS-Bench v0 passed 11 of 11 local scenarios at `4e57506`; two red-team regression scripts no longer reproduce. This is self-measurement, not a competitive benchmark. See [AEGIS-Bench v0](bench/aegis-bench-v0/README.md) and [the claim ledger](docs/AEGIS_CLAIMS.md).
- **Claude Code live proof:** in a constrained local run with `qat 2.5.1`, a prompt-injected MCP tool result led Claude Code 2.1.358 to attempt a fake canary read. `qat proxy --auto-scope` denied it before the MCP server received the call; the canary and workspace stayed unchanged and the signed proof verified offline. The fallback script that exercises the writes Claude did not attempt is labelled separately. This covers wrapped MCP tools only, not Claude Code's built-in shell or unproxied tools. See [the write-up](docs/CLAUDE_CODE_LIVE_PROOF.md).
- **Probe, Oracle, Lens, evidence engine:** Probe 36 tests; Oracle 47 checks; browser Lens 40 tests; receipt verifier 22 tests; evidence engine 56 tests; signed evidence bundle 7/7 checks and 6/6 claims including strict authorization-binding verification and the Windows sandbox memory-ceiling test (local self-measurement; signing key and anchoring status in [docs/RELEASE_EVIDENCE.md](docs/RELEASE_EVIDENCE.md)).
- **Gate (v2.5.x):** 174 calls with a hidden or second target refused; 229 calls from an hour of attack on 2.4.0 refused; 420 ordinary calls: 58 pass, 362 refused. Those lists were written and run by the project's own agents on a clean Linux machine, and v2.5.1 saw no new external attack. See [v2.5.1 notes](docs/releases/v2.5.1.md#what-was-measured-and-by-whom).
- **QAT Bench v0:** 4 of 12 tasks passed (QB-01..QB-04, 5/5 trials each), 7 not run, 1 blocked, no baseline. See [BENCHMARKS](docs/BENCHMARKS.md).
- **Not proven:** independent reproduction, external audit, production readiness, competitive ranking, completeness of the threat model, or coverage of unproxied actions. Aegis is a research preview.

## Docs

- **Start here:** [Adopt QAT](ADOPTION.md) · [Quick start](docs/QUICKSTART.md) · [Install](docs/INSTALL.md) · [Commands](docs/COMMANDS.md) · [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [FAQ](docs/FAQ.md) · [All claims](docs/CLAIMS.md)
- **Aegis:** [Guide](docs/AEGIS.md) · [Architecture](docs/AEGIS_ARCHITECTURE.md) · [Claim ledger](docs/AEGIS_CLAIMS.md) · [Browser Lens](docs/aegis.html) · [Red-team report](research/08-aegis-redteam.md) · [Composition](docs/COMPOSITION.md) · [Integrations](docs/INTEGRATIONS.md)
- **Probe and Oracle:** [Probe](docs/PROBE.md) · [Oracle](docs/ORACLE.md) · [Aegis HUD](docs/AEGIS_HUD.md) · [HTTP proxy preview](docs/HTTP_PROXY.md)
- **Plugin provenance:** [Signed plugin/skill/MCP manifests](docs/PLUGIN_PROVENANCE.md)
- **Evidence and releases:** [Release notes v3.0.0](docs/releases/v3.0.0.md) · [Roadmap](ROADMAP.md) · [Competitive landscape](docs/COMPETITIVE_LANDSCAPE.md) · [Frontier signals 2027](docs/FRONTIER_SIGNALS_2027.md) · [Reddit field intel 2026](docs/REDDIT_FIELD_INTEL_2026.md) · [Changelog](CHANGELOG.md) · [Release evidence](docs/RELEASE_EVIDENCE.md) · [AEGIS-Bench v0](bench/aegis-bench-v0/README.md) · [Attack range](docs/aegis-attack-range.html) · [Release engineering](docs/RELEASE.md) · [Verifier conformance](standards/conformance/CONFORMANCE.md) · [Proof format](docs/QAT_PROOF_SPEC.md)
- **Papers and verification:** [Papers library](docs/papers.html) · [Verification &amp; accreditation register](docs/accreditation.html) · [Authorization binding (optional preview)](docs/AUTH_BINDING.md) · [status.json](docs/status.json) · [Atom updates](docs/feed.xml)
- **Agent entry points:** [AGENTS.md](AGENTS.md) · [llms.txt](llms.txt) · [MCP server](mcp/README.md) · [Skill](skills/qat/SKILL.md) · [Claude Code evidence plugin](docs/CLAUDE_CODE_EVIDENCE_PLUGIN.md)

---

## English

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
