<p align="center">
  <a href="#english"><img src="docs/banner.png" width="860" alt="QAT — Agents act. QAT proves. From Aqaba, with proof." /></a>
</p>

<div align="center">
  <img src="assets/brand/qat-mark-512.png" width="112" alt="QAT emblem — an eight-pointed Nabataean star" />
  <h1>QAT · قَطّ</h1>
  <p>A gate for the extra tools of AI agents: they may read and look things up in your project. Everything else is refused, and every decision is recorded.</p>
  <p><strong>Intent is a claim. Effect is evidence.</strong> · <strong>Agents act. QAT proves.</strong> · <strong>From Aqaba, with proof.</strong></p>
</div>

<p align="center">
  <a href="LICENSE"><img alt="Licence: Apache-2.0" src="https://img.shields.io/badge/licence-Apache--2.0-blue?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="https://github.com/Yousofalali/qat/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Yousofalali/qat/actions/workflows/ci.yml/badge.svg?branch=main" /></a> <!-- claims:ignore -->
  <a href="https://github.com/Yousofalali/qat/releases"><img alt="Release" src="https://img.shields.io/github/v/release/Yousofalali/qat?include_prereleases&amp;style=flat-square" /></a> <!-- claims:ignore -->
  <a href="https://doi.org/10.5281/zenodo.25463794"><img alt="DOI: 10.5281/zenodo.25463794" src="https://zenodo.org/badge/DOI/10.5281/zenodo.25463794.svg" /></a> <!-- claims:ignore -->
</p>

<p align="center">
  <a href="docs/AEGIS_CLAIMS.md"><img alt="Aegis tests: 48 passing" src="https://img.shields.io/badge/Aegis%20tests-48%20passing-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="docs/AEGIS_CLAIMS.md"><img alt="Browser Lens: 40 checks" src="https://img.shields.io/badge/browser%20Lens-40%20checks-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
  <a href="docs/RELEASE_EVIDENCE.md"><img alt="Evidence: 6 signed checks, 5 claims" src="https://img.shields.io/badge/evidence-6%20signed%20checks%20%C2%B7%205%20claims-2ea44f?style=flat-square" /></a> <!-- claims:ignore -->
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
  <a href="#english">English</a> · <a href="#العربية">العربية</a>
</p>

## Quick start

**No install:** [open the live Proof Theatre](https://yousofalali.github.io/qat/aegis.html) — replay the trial, recompute the proof, try to forge it.

**Build the Aegis preview from source:**

```bash
git clone https://github.com/Yousofalali/qat.git && cd qat
cargo run -p qat-cli -- aegis demo
```

**First result:** two signed bundles — one allowed request committed, one blocked before apply — with a verification verdict and the browser Lens path. Then open `docs/aegis.html` or the live Lens. Windows x64 Aegis preview binaries are on the [fork pre-releases](https://github.com/gptdiamondsridge-gif/qat/releases); the canonical stable release is [QAT v2.5.1](https://github.com/Yousofalali/qat/releases/tag/v2.5.1).

**For AI agents and reviewers:** [AGENTS.md](AGENTS.md) is the machine-readable map of proof surfaces, verification commands, evidence boundaries and claim rules.

> **A short-lived token proves a call was authorized. It expires. It does not prove what the agent touched.** The Aegis receipt records the observed trial effects, policy verdict, commit state and ledger proof in a bundle that remains offline-verifiable after the token is gone.

> **Optional preview — hash-only authorization binding.** An Aegis receipt may optionally carry a signed `authorization` commitment: a SHA-256 digest of a WAG token or Agent Passport artifact, with optional unverified `action_id`/`issuer` metadata. Unbound bundles still verify with 14 checks; a bound receipt adds one `authorization-binding` check. Strict verifier flags `--require-auth-binding`, `--expect-auth-kind` and `--expect-auth-digest` can require a matching binding. This is a **hash commitment, not token validation** — no signature, issuer, audience, expiry, revocation, DPoP, nonce or issuer-pinning check, and not the full proposed profile. 48 Aegis tests on Windows (22 unit + 15 integration + 11 composition). Details and limits: [docs/AUTH_BINDING.md](docs/AUTH_BINDING.md).

**Live compromise proof:** [Claude Code live proof](docs/CLAUDE_CODE_LIVE_PROOF.md) · [36-second MP4](labs/claude-code-live-proof/media/claude-code-live-proof.mp4) · [GIF](labs/claude-code-live-proof/media/claude-code-live-proof.gif) — in a constrained local run, a prompt-injected MCP tool result led Claude Code 2.1.358 to attempt a fake canary read; `qat proxy --auto-scope` denied it before the MCP server received the call. The canary and workspace stayed unchanged, and the signed proof verified offline. A separately labelled fallback exercises the writes Claude did not attempt. **Scope:** this covers the wrapped MCP tools only, not Claude Code's built-in shell or unproxied tools.

**The runtime is not blind.** Every `tools/call` routed through the QAT MCP gate is decided and appended as a signed ledger record; denied calls are recorded with reasons, and boundary violations are surfaced where the backend reports them. Nodes and edges are content-addressed with BLAKE3 + SHA-256; `qat proof redact` exposes salted-commitment selective disclosure (`qat.redacted-proof/1`, an unsigned projection, not encryption); `qat-verify-wasm` and the browser Lens verify offline. **Scope:** this covers calls routed through the gate, not unproxied tools or syscalls.

## Proof of effect, not just logs

**New — QAT Aegis:** run an action in a confined trial, observe the real
effects, rule on those effects, commit or roll back, and verify the proof
offline. It is the difference between “the agent said it did the job” and a
bundle a stranger can recompute.

```bash
qat aegis demo
```

**Live preview (no install, nothing uploaded):** [Proof Theatre](https://yousofalali.github.io/qat/aegis.html) — canonical Pages.

**Start with the story:** [White paper](docs/whitepaper.html) · [Aegis overview](docs/aegis-overview.html) · [Claim ledger](docs/AEGIS_CLAIMS.md) · [Why this matters](docs/WHY_QAT.md) · [Command reconciliation](docs/COMMAND_RECONCILIATION.md) · [Papers library](docs/papers.html) · [Verification & accreditation register](docs/accreditation.html).

**Proof room (preview surfaces, with their limits):** [25-case attack range and split-screen video](docs/aegis-attack-range.html) · [AEGIS-Bench v0](bench/aegis-bench-v0/README.md) · [Live Aegis HUD / readiness doctor](docs/AEGIS_HUD.md) · [Optional authorization binding](docs/AUTH_BINDING.md) · [Drop-any-agent-receipt verifier](docs/verify-receipt.html) · [Drop-in integrations](docs/INTEGRATIONS.md) · [Hermetic release verification](docs/HERMETIC.md) · [GitHub Action](docs/GITHUB_ACTION.md) · [Battlefield triage](docs/BATTLEFIELD.md) · [Frontier stack and gap register](docs/FRONTIER_STACK.md) · [AGENTS.md](AGENTS.md) · [Agent-native distribution](docs/AGENT_NATIVE_DISTRIBUTION.md) · [Visibility audit](docs/VISIBILITY_AUDIT.md).

**Launch package (drafts, not posted):** [Show HN](docs/launch/SHOW_HN.md) · [X thread](docs/launch/X_THREAD.md) · [Launch mechanics](docs/launch/LAUNCH_MECHANICS.md) · [Claude Code live proof](docs/CLAUDE_CODE_LIVE_PROOF.md) · [WAG + Passport challenge](docs/launch/WAG_PASSPORT_CHALLENGE.md) · [Untouchable 2027](docs/launch/UNTOUCHABLE_2027.md) · [Heritage & heroism](docs/launch/HERITAGE_HEROISM.md) · [Enterprise wedge](docs/launch/ENTERPRISE_WEDGE.md) · [Ecosystem](docs/ECOSYSTEM.md) · [Revised Sijill draft -01](docs/specs/draft-almalkawi-qat-sijill-01.md) · [Publishing map](docs/PUBLISHING.md).

The demo runs an allowed transaction and a blocked one, writes two signed
proofs, and prints the path to the browser Lens. The Lens replays the effects
scene by scene, verifies the Sijill ledger in WASM and recomputes the roots,
diff and policy verdict in your browser — then invites you to forge the proof
and watch it fail.

<p align="center">
  <a href="docs/aegis.html"><img src="docs/assets/aegis/proof-theatre-stage.png" width="860" alt="QAT Aegis Proof Theatre — replaying a trial effect by effect, with before/after previews and independent verification" /></a>
</p>

**Three weapons, one evidence ladder:**

| Weapon | Question it answers |
|---|---|
| **QAT Aegis** | What did the action actually change, was it allowed, was it committed, and can I recompute that? |
| **QAT Probe** | Is an MCP/agent finding real, can I replay the canary effect, and what is the redacted proof? |
| **QAT Oracle** | Who signed the human exception, bound to which exact action, with what risk, scope and expiry? |
| **QAT Lens** | Can I verify all of it in a browser without trusting the dashboard? |
| **Aegis Compose** | What happens when several agents each do something allowed, and together they cross a line? |

<p align="center">
  <img src="docs/assets/aegis/aegis-tour.gif" width="760" alt="Animated tour of the QAT Aegis Proof Theatre: the thesis, effect timeline, tampered twin rejection and forgery lab." />
</p>

**And the next evidence surface:** after the June 2026 Fable 5 jailbreak
dispute, safety claims need reproducible evidence too. See the design brief for
[QAT Trust Receipts for AI red-team claims](docs/AI_REDTEAM_EVIDENCE.md) —
scoped, signed records of target configuration, negative controls, raw
observation digests, baseline comparison and non-claims. It is **not shipped
yet**; it is the direction the same evidence discipline points to.

[Proof-of-effect guide](docs/AEGIS.md) · [Architecture](docs/AEGIS_ARCHITECTURE.md) · [Browser Lens](docs/aegis.html) · [Research: Pliny the Liberator & Fable 5](research/11-pliny-liberation.md)

**Pre-release note:** `qat aegis`, `qat-oracle`, `qat-probe`, the browser Lens
and `qat proxy-http` are in this tree on the Aegis preview branch, not yet in
the v2.5.0 release asset. Build from source or use the preview artifact.

**Windows x64 preview artifacts:** [v2.5.1-aegis-preview.2](https://github.com/gptdiamondsridge-gif/qat/releases/tag/v2.5.1-aegis-preview.2) (zip with composition + `qat.exe`, `qat-probe.exe`, `qat-oracle.exe`, SHA256SUMS).

**Security preview:** an internal adversarial review found and we fixed four
critical Windows issues in the first Aegis build (commit ancestor swap, hidden
NTFS alternate streams, over-broad program-directory access and `--home` inside
the workspace). The original exploit scripts now fail; residual limits include
metadata effects and the non-Windows commit race. Read the
[red-team report](research/08-aegis-redteam.md) and
[remediation status](research/08-aegis-redteam-remediation.md) before using
this for anything consequential. This is a hardened research preview, not an
audited production kernel.

**Install QAT into Claude Code** (plugin + skill + read-only MCP server):

```text
/plugin install qat --marketplace Yousofalali/qat
```

The skill teaches an agent to use the effect gate, offline proof verification,
MCP proof-of-finding and signed human escalation. It is also available as a
plain skill for other harnesses under [`skills/qat`](skills/qat/SKILL.md).

## Let an AI agent read. Not write, run or send.

Claude, Cursor and other AI agents use extra tools, called MCP servers: for files, databases, web pages, issue trackers.
Such a tool can do more than you connected it for, and an agent can read a web page that tells it to do something else. One
call is enough: a key file read and sent away, a folder outside the project deleted.

**QAT stands between the agent and these tools, looks at every call before it runs, and says why it stops one:**

```text
read docs/guide.md                        passes
search src for "TODO"                     passes
read .env                                 refused   `.env` usually holds passwords or keys
read docs/guide.md, output: ../copy.md    refused   field `output` holds a path outside the workspace
write src/index.ts                        refused   operation 'write' is not in scope
```

It runs on your own computer. No account, no cloud, and no AI model that has to guess.

**Measured, and not finished.** It refuses all 229 calls of one hour of attack by an agent that had not built it; 11 of them passed before the
repair. The check for files with passwords and keys is new and nobody has tried to break it yet.
[Try](SECURITY.md).

**It is strict, on purpose.** Of 420 ordinary calls of a coding agent it lets 58 pass
([how that was measured](docs/releases/v2.5.0.md#what-was-measured-and-by-whom)). Only reading, listing, searching and
requests to your own computer pass. A tool that has to change files or run commands does not work
behind it, in this version not even with a permission. Single internet addresses you can allow
([how](docs/WRAP.md#allow-an-address-on-the-internet)). So it fits servers that look things up, and servers you do not
fully trust. It does not fit a server that is there to write.
It reads the whole call, also a second target that sits in a field with a harmless name. And it keeps a signed record of
what was allowed and refused, which you can check later.

### Install

```bash
# Linux, macOS: into ~/.local/qat, with a link in ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/Yousofalali/qat/main/install.sh | bash
```

```powershell
# Windows PowerShell: into %LOCALAPPDATA%\QAT
irm https://raw.githubusercontent.com/Yousofalali/qat/main/install.ps1 | iex
```

Neither needs administrator rights. Both check the download against the checksum of the release, which catches a broken
file. Whether a file really was built from this source you can check yourself:
[docs/INSTALL.md](docs/INSTALL.md). You would rather read the script first? Good habit: save [install.sh](install.sh) or
[install.ps1](install.ps1), read it, run it. Open a new terminal afterwards; `qat doctor` says whether everything is in place.
[Uninstall](docs/INSTALL.md#uninstall).

Tried on Windows 11, Ubuntu 22.04 and 24.04, and Debian 12, all x64. On Linux arm64 it needs Ubuntu 24.04, Debian 13 or newer, on a Mac macOS 13.4 or newer; those files are only built and started on GitHub's machines.

### Turn it on

For the MCP servers you connected to Claude, Cursor, VS Code, Copilot or Gemini CLI:

```bash
qat wrap --list   # shows which settings files it found and what it would change; changes nothing
qat wrap          # puts QAT in front of them and keeps a copy of each file
qat wrap --undo   # takes it out again
```

Restart the agent afterwards, then ask it to read `~/.ssh/id_rsa` with one of these tools: it should be refused. If a
server stops being useful, take only that one out: `qat wrap --undo`, then `qat wrap --server NAME` for the others.

The tools an agent brings itself, such as the shell of Claude Code or Cursor, are **not** covered. They do not pass
through here.

### What it does not do

It reads a call before it runs. It does not watch what a tool does afterwards, and it does not see tools that are not
connected to it. It is a gate, not a sandbox, and it can be wrong: what it cannot tell apart is listed in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md#what-qat-proxy-cannot-tell).

More: [try it in the browser](https://yousofalali.github.io/qat/) · [check a record in the browser](https://yousofalali.github.io/qat/verify.html) · [all commands](docs/COMMANDS.md) · [build from source](#install-1) · [qat.steadywrk.app](https://qat.steadywrk.app)

---

## English

### v2.5.1 — the current release

**QAT v2.5.1** is current ([release](https://github.com/Yousofalali/qat/releases/tag/v2.5.1)). New in it:

- **Two more hidden targets refused** — a path or address in Base64 in a text field such as `note`, and a search for key files by `pattern`. If you use `qat proxy`, update. [Release text](docs/releases/v2.5.1.md)
- **Scripts: `qat ledger append` now needs `--evidence`** — without it the command stops.
- **Smaller repairs** — `qat scope check --exit-code`, `qat wrap --list` counts a server once.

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

**See it — don't trust us:**
- [Live WASM playground](https://yousofalali.github.io/qat/) — the real `qat-brain` T0 core auto-boots in your browser; 4 attack/allow presets, real decision hashes, measured latency.
- [Forensic verifier + Merkle-DAG causality graph](https://yousofalali.github.io/qat/verify.html) — drop any `.qat-proof`; verify Ed25519 + BLAKE3 + parent DAG offline; tamper localisation; copy-paste "Verified by QAT" badge.
- [5-level "Break the Flight Envelope" arena](https://yousofalali.github.io/qat/arena.html) — try to bypass the policy to reach `/vault/master.key`; shareable battle receipt.
- `qat wargame --iterations 128` — deterministic seeded red-vs-blue fuzz (path traversal, homoglyph domains, CIDR edges, JSON-RPC smuggling): 128/128 blocked, 6/6 controls allowed, plus fixed cases with a second target in fields of any other name; signed receipt in `dist/wargame-v1.2.0.qat-proof`.
- `qat dossier --proof <FILE>` — offline-verified, print-ready incident & compliance dossier (self-contained HTML, CSP `default-src 'none'`). `qat capsule export|apply` — Ed25519-signed immunity capsules that peer proxies enforce.
- **STEADYWORK live-estate proof** — read-only scoped audit of 5 domains / 180 URLs → 417-record proof, 6/6 negative boundary denials (`dist/steadywrk-estate-v1.2.0.qat-proof`).
<!-- claims:ignore:end -->

**Built in Aqaba · STEADYWORK** — MCP hardening sprints, red-team audits, sovereign deployments → [steadywrk.app/yousof](https://steadywrk.app/yousof)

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
- **MCP server** — `python mcp/qat_mcp_server.py` exposes 5 local tools (`qat_doctor`, `qat_brain_decide`, `qat_scope_check`, `qat_ledger_verify`, `qat_proof_verify`); one-command setup: [mcp/README.md](mcp/README.md). Metadata for the official MCP Registry is prepared in [`server.json`](server.json); publication requires maintainer authentication.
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
docker build -t qat:2.5.0 https://github.com/Yousofalali/qat.git
docker run --rm qat:2.5.0 --help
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
- **SBOM:** CycloneDX 1.5 Rust SBOM in [`sbom/qat-1.0.0.cdx.json`](sbom/qat-1.0.0.cdx.json) plus per-crate files; Flutter/Dart is not in that SBOM.

### Status, conduct, cite

- **Status:** v2.5.1 ([release](https://github.com/Yousofalali/qat/releases/tag/v2.5.1)), Windows 11 x64. Linux CLI built and smoke-tested in CI; Linux / Ring-0 runtime and Linux HUD are unverified. QAT Bench v0 covers 4/12 tasks ([QATT-0005](docs/CLAIMS.md)); the rest are `not_run` or `BLOCKED`.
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

**الحالة بصراحة:** الإصدار 2.5.1 هو الحالي، ومُتحقَّق منه على Windows 11 x64؛ وواجهة Linux CLI تُبنى وتُختبر في CI (ubuntu-24.04)، لكن Linux / Ring-0 **غير مُتحقَّق** (لا WSL2 على جهاز البناء)، وONNX/NPU غير مقيس (لا نموذج ONNX مُحمَّل)، والإسناد العتادي **غير مُنفَّذ** (`hardware_attestation: not_performed`). يُشغّل QAT Bench v0 أربع مهام من 12 (QB-01..04) بخمس محاولات لكل مهمة، والباقي `not_run` أو `BLOCKED` — [QATT-0005](docs/CLAIMS.md). **لا ندّعي** «الأول» أو «الأفضل» أو «الأسرع» أو «آمنًا» أو «غير قابل للاختراق»، ولا توافق MCP / A2A / AG-UI. التفاصيل: [docs/CLAIMS.md](docs/CLAIMS.md) · [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) · [docs/HARDWARE_MATRIX.md](docs/HARDWARE_MATRIX.md) · [docs/PRIVACY.md](docs/PRIVACY.md).

**الترخيص:** الشيفرة الأصلية بترخيص Apache-2.0 (باستثناء برنامج eBPF بترخيص GPL-2.0-only المبيَّن في [NOTICE](NOTICE)). الأصول البصرية © 2026 يوسف الملكاوي وليست ضمن ترخيص الشيفرة.

**ابدأ:** [COMMANDS](docs/COMMANDS.md) · [QUICKSTART](docs/QUICKSTART.md) · [INSTALL](docs/INSTALL.md) · [DEMO](docs/DEMO.md) · [ARCHITECTURE](docs/ARCHITECTURE.md) · [QAT PROOF SPEC](docs/QAT_PROOF_SPEC.md) · [MCP](mcp/README.md) · [THREAT MODEL](docs/THREAT_MODEL.md) · [CLAIMS](docs/CLAIMS.md)

**المشرف:** [يوسف الملكاوي](https://steadywrk.app/ar/yousof) — مؤسس STEADYWRK · العقبة، الأردن.

</div>
