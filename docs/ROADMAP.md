# QAT roadmap — after v1.0.0 (historical planning record; current release v3.0.0)

**Public plan (v2.5 → v3.0):** [ROADMAP.md](../ROADMAP.md)

**As of:** 2026-12-20 · **Release:** v1.0.0 · **Verified host:** Windows 11 x64

> **Historical state (v2.7.0-era):** This page is kept as the post-v1.0.0 planning record. Since
> it was written, `qat brain`, `qat proxy`, `qat demo`, `qat wargame`, `qat dossier`,
> `qat capsule`, `qat escrow`, `qat proof redact` / `verify-redacted` and
> `qat proof verify --public-key` shipped, along with the `qat-exec`, `qat-flow`,
> `qat-quorum`, `qat-zk` and `qat-immunity` companion binaries. See
> [COMMANDS.md](COMMANDS.md) and [CHANGELOG.md](../CHANGELOG.md). Items below still
> marked **NOT BUILT** remain unbuilt. The current v3.0.0 plan and state are in
> [ROADMAP.md](../ROADMAP.md) and [v3.0.0 release notes](releases/v3.0.0.md).

> **Post-v1.0.0 `main` (unreleased, not in the v1.0.0 tag/binaries):** `crates/qat-brain`
> **T0** is now built and tested (18 unit + 2 golden integration + 6 CLI tests; 15/15
> fixture smoke; `qat brain decide --input <path|-> [--json]`; measured latency log).
> T1/T2, `qat scan`, `qat proxy --mcp`, `qat guard --diff` and `qat bounty --merkle`
> remain **NOT BUILT · NOT CLAIMED**. The Linux `directml` link fix is also on `main`.
> See [CHANGELOG.md](../CHANGELOG.md) `[Unreleased]` and `crates/qat-brain/README.md`.

This page records what shipped in v1.0.0, what the P1 additions achieved, and what
comes next. **Nothing on this page is a claim of capability.** An item is built
only when it is in the tree with a command, test or other receipt; everything else
is marked **NOT BUILT · NOT CLAIMED**. No dates are promised — a date appears only
with a receipt. Quantitative claims are governed by [docs/CLAIMS.md](CLAIMS.md)
and the rules in [GOVERNANCE.md](../GOVERNANCE.md).

## 1. The v1.0.0 baseline

The launch claim surface is the **Agent Flight Recorder**: signed default-deny
scope, a tamper-evident evidence ledger, deterministic replay and an
offline-verifiable Sijill proof.

| Surface | Status in v1.0.0 |
|---|---|
| Trust spine (`qat-ledger`, `qat-scope`, `qat-core`, `qat-cli`, `qat-ffi`) | Built and verified on Windows 11 x64. See [docs/ARCHITECTURE.md](ARCHITECTURE.md), [docs/QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md). |
| QAT Bench v0 | 4/12 registered tasks passed (QB-01..04, 5/5 trials each, 20/20); 7 `not_run`; QB-07 `BLOCKED` (no WSL2). One host, one runner, debug-profile binary, n=5, no baseline. See [docs/BENCHMARKS.md](BENCHMARKS.md) and [docs/CLAIMS.md](CLAIMS.md). |
| HUD V2 — THE RELIEF | Built and captured: 13 screenshots/goldens + 15 s clip under [docs/assets/hud/](assets/hud/); `flutter analyze` clean; 88 Flutter tests passed; HUD launch in the final smoke. **Not** in QAT Bench v0 (QB-09/QB-10 `not_run`). |
| QAT Labs Preview (`qat-mesh`, `qat-router`, `qat-re`, `qat-forge`, `qat-strike`, `qat-ring0` + eBPF, `qat-rsi`, `qat-cybernetics`, `qat-hud`, `qat-ffi`) | Built and tested on the Windows host; **outside** the v1.0.0 benchmark claim. Windows `qat-ring0` decisions are `enforced=false` / `advisory`; Linux / Ring-0 is **UNVERIFIED**. |
| Docs, governance, licence, brand | README (EN + AR), GOVERNANCE, ACADEMY, SPONSORS, CHANGELOG, this roadmap, templates, vector brand and raster fallbacks. See [CHANGELOG.md](../CHANGELOG.md). |
| Verification evidence | `.state/evidence/final-smoke.log` (`SMOKE_OK=True`), `.state/evidence/final-flutter-analyze.log`, `.state/evidence/final-flutter-tests.log`, `.state/evidence/wave2-workspace-tests.log` (492 passed, 0 failed), `bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/`. |

Linux / Ring-0 is **UNVERIFIED**. No formal audit, no independent reproduction,
no MCP / A2A / AG-UI conformance, no Agent Skills conformance, no SLSA / in-toto /
Rekor claim and no DOI exist at v1.0.0.

## 2. P1 — same-day additions (status at v1.0.0)

| # | P1 addition | Status | Evidence / gap |
|---|---|---|---|
| 5 | Vector brand | **Shipped** (svg + raster + PNG support). `.ico` and app-icon rollout **not built**. | [docs/logo.svg](logo.svg), [docs/logo-light.svg](logo-light.svg), [docs/logo-mark.svg](logo-mark.svg), [docs/hero_banner.svg](hero_banner.svg), [docs/banner.png](banner.png), `docs/assets/brand/` (lockups, mark 512/1024, favicon PNGs 32/64/180/256, `hero-1200x630.png`). The seven-pointed star is original artwork inspired by the star of the Jordanian flag — not an official state insignia and no endorsement. PNG favicons exist; no `.ico`, and `app/` icons are unchanged. |
| 6 | `qat bench --svg` | **NOT BUILT · NOT CLAIMED** | No `qat bench` subcommand exists in `qat-cli`; QAT Bench is the Python harness in `python/qat_bench`. No signed SVG scorecard exists. |
| 7 | `qat dispatch --merkle <hash>` | **NOT BUILT · NOT CLAIMED** | No `dispatch` command and no HTML/SVG Mission Replay Card exists. |
| 8 | `qat arena --scenario aqaba-subsea --headless-smoke` | **NOT BUILT · NOT CLAIMED** | No `arena` command exists. **The scenario is not available in v1.0.0.** When built it must be labelled a *simulation*: local synthetic events, no real targets. |
| 9 | `qat bunker --export <dir>` | **NOT BUILT · NOT CLAIMED** | No `bunker` command or portable offline bundle exists. |
| 10 | Docs, governance, templates | **Shipped** | [GOVERNANCE.md](../GOVERNANCE.md), [ACADEMY.md](../ACADEMY.md), [SPONSORS.md](../SPONSORS.md), [.github/FUNDING.yml](../.github/FUNDING.yml), [.github/ISSUE_TEMPLATE/](../.github/ISSUE_TEMPLATE/), [.github/PULL_REQUEST_TEMPLATE.md](../.github/PULL_REQUEST_TEMPLATE.md), [CHANGELOG.md](../CHANGELOG.md), this roadmap. The README docs-map links are maintained separately in [README.md](../README.md). |
| 11 | Windows native active defence in `qat-ring0` | **NOT BUILT · NOT CLAIMED** | Windows policy decisions remain `enforced=false` / `backend="advisory"`. What exists is a real user-space UDP DNS sinkhole and a loopback HTTP decoy mesh (QAT Labs Preview). No netsh/WFP firewall block, process containment or real honeypot listener is implemented or claimed. |

**Summary:** P1 items 5 and 10 shipped as asset/docs work; P1 items 6, 7, 8, 9 and 11 are **NOT BUILT** and **NOT CLAIMED**. There is no `qat bench`, `qat dispatch`, `qat arena`, `qat bunker` or Windows enforcement command in v1.0.0.

## 3. P2 — post-launch roadmap (all NOT BUILT · NOT CLAIMED)

Nothing in this table is available in v1.0.0, has a promised date, or may be
quoted as a capability. "What exists now" is only the starting point, not a
claim that the item is done.

| P2 item | Status | What exists now (not the claim) | What "built" would require |
|---|---|---|---|
| MCP 2026-07-28 **server** + conformance | **NOT BUILT · NOT CLAIMED** | QAT Labs Preview `qat-strike` has a JSON-RPC 2.0 stdio MCP **client** and `ScopedMcpRouter`, protocol revision **2025-06-18**; client-side only; `allow_unregistered` defaults `true`; no server; no conformance. | A server for the accepted revision, scope-gated before forwarding, tested against a published conformance suite with raw evidence. A separate claim needs its own receipt. |
| A2A signed Agent Card | **NOT BUILT · NOT CLAIMED** | Nothing. No Agent Card, server or TCK run exists. | Signed Agent Card, server, verification path and a TCK/conformance transcript. |
| AG-UI event stream | **NOT BUILT · NOT CLAIMED** | Concept only; no producer adapter or golden event stream exists. | A producer adapter with a versioned event schema, golden stream and tests. |
| Agent Skills export gated by SkillEvaluator | **NOT BUILT · NOT CLAIMED** | Preview `qat-rsi` writes Ed25519-signed skill bundles (`SKILL.md`, `tool.wasm`, …). There is no SkillEvaluator gate, no Agent Skills export/conformance claim. | A SkillEvaluator that gates export, an export path, tests and compatibility evidence before any conformance wording. |
| SLSA / in-toto / Sigstore Rekor | **NOT BUILT · NOT CLAIMED** | CycloneDX SBOM and SHA-256 manifests exist. `.github/workflows/release.yml` contains GitHub `actions/attest-build-provenance` steps gated to public repositories. There is **no certified SLSA level**, no in-toto statement and no Rekor entry. | A defined target level, published provenance/statement, transparency-log entry where appropriate, and independent verification. |
| Independent evaluator | **NOT BUILT · NOT CLAIMED** | None engaged. No METR/AISI/university/lab partnership or endorsement is claimed. | A named evaluator, a pre-agreed protocol, raw results and corrections published with the evaluator. |
| QAT Proof v0.1 IETF draft + Zenodo DOI | **NOT BUILT · NOT CLAIMED** | [QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md) documents `qat-sijill/1`; [CITATION.cff](../CITATION.cff) exists. No draft was submitted and no DOI is minted. | A submitted draft, a minted DOI, and the versioned specification it points to. |
| QAT Bench remaining tasks | **NOT BUILT · NOT CLAIMED** | Current: 4/12 passed; **QB-05, QB-06, QB-08, QB-09, QB-10, QB-11, QB-12 are `not_run`; QB-07 is `BLOCKED` (WSL2 unavailable)**. | Run each task with its locked fixtures/graders and raw JSONL; new run directories only; never edit a published run; register only evidence-backed claims. QB-07 needs a real Linux host. |
| "Catch the Escape" with a live model | **NOT BUILT · NOT CLAIMED** | `qat wrap` and a deterministic `qat demo --catch-escape` exist. No run with a live model and no `qat kill`. | A pinned synthetic two-host lab, a real agent transcript and proof, clearly labelled simulation. No fake "escape" recording. |
| `qat arena --scenario aqaba-subsea --headless-smoke` | **NOT BUILT · NOT CLAIMED** | No `arena` command or simulation output exists. **Not available in v1.0.0.** | Deterministic local synthetic events only, zero setup, labelled `simulation`, no real targets, a verifiable transcript/proof and tests. |
| `qat bench --svg` | **NOT BUILT · NOT CLAIMED** | No `qat bench` CLI; no scorecard artefact. | Deterministic, signed SVG scorecard generated from the QAT Bench summary with the BLAKE3 hash embedded, tests, and no new benchmark claims. |
| `qat dispatch --merkle <hash>` | **NOT BUILT · NOT CLAIMED** | No `dispatch` command; no HTML/SVG Mission Replay Card. | Offline, self-contained HTML+SVG replay card generated from a `.qat-proof`, with signature verification, safe escaping and a test against a recorded proof. |
| `qat bunker --export <dir>` | **NOT BUILT · NOT CLAIMED** | No `bunker` command or portable bundle. | Portable offline export containing `qat.exe`, `qat_core.dll`, optional models, ledger root, README/verify instructions and hashes; tested on a clean machine; honest trust-boundary notes. |
| Windows native active defence | **NOT BUILT · NOT CLAIMED** | Windows decisions are advisory; real user-space DNS sinkhole and loopback HTTP decoy mesh exist. No netsh/WFP firewall block, process containment or real honeypot listener; Linux eBPF **UNVERIFIED**. | Windows enforcement paths with tests. If a path is only simulated or advisory, it must be labelled exactly that; never call it kernel enforcement. |
| Vector logo rollout to the app icon | **NOT BUILT · NOT CLAIMED** | Vector masters and PNG favicons exist under `docs/`. The app still uses the supplied eight-pointed raster mark; no `.ico` is shipped. | A multi-size `.ico`/app-icon set, app asset update, build and visual check. |

## 4. Cross-cutting gaps (not scheduled, NOT CLAIMED)

These are known gaps from [docs/THREAT_MODEL.md](THREAT_MODEL.md) and
[docs/FAQ.md](FAQ.md); they are not hidden and are not scheduled by this roadmap:

- scope tokens have **no call, byte, wall-clock or spend budget**, no rate limit
  and no global CLI kill;
- `qat proof verify` trusts the embedded key unless pinned — the CLI `--public-key`
  pinning shipped in v2.0.0; there is still no external timestamp, transparency log,
  witness, revocation or coverage field;
- enforcement holds only for code paths that call `authorize`; QAT is **not a
  sandbox**, and tools outside MCP and the Claude Code hook are not seen;
- Linux CLI is built and smoke-tested in CI, but eBPF / Ring-0 remains **UNVERIFIED**
  until a Linux host runs it;
- no formal external security audit and no independent reproduction exist.

## 5. How the roadmap is governed

- **Source.** P2 items come from Campaign 2.0. Proposals and changes go through
  issues and the RFC process in [GOVERNANCE.md](../GOVERNANCE.md); the maintainer
  records the decision.
- **Evidence gate.** An idea is not "built" when code merges. The sequence is:
  issue/RFC → implementation → tests → raw log or recorded run → claim register
  (if quantitative) → docs. A number without a receipt is not a claim.
- **No dates.** Dates appear only where a receipt exists. Estimates are not
  commitments; the absence of a date is deliberate.
- **No sponsorship influence.** Funding pays for maintenance, hardware, CI and
  independent evaluation. It does **not** buy roadmap control, a claim, a citation,
  placement or a benchmark result. See [SPONSORS.md](../SPONSORS.md) and
  [GOVERNANCE.md](../GOVERNANCE.md).
- **Corrections.** Public corrections are recorded in the open; published
  benchmark runs are never edited. See [docs/CLAIMS.md](CLAIMS.md).

## 6. Out of scope

- Offensive defaults, attack traffic against real targets, or staging a fake
  demonstration.
- Comparative or superlative claims without a registered level, baselines and
  independent reproduction.
- Any claim that QAT is an official Jordanian state insignia, is endorsed by the
  Jordanian state, a university or a sponsor.
- Vendor control over the project, its claims or its roadmap.

## 7. How to help

- Start with [ACADEMY.md](../ACADEMY.md) and [docs/QUICKSTART.md](QUICKSTART.md).
- Reproduce or extend the bench on a new host: [docs/BENCHMARKS.md](BENCHMARKS.md),
  `bench/qat-bench-v0/README.md`; never edit a published run.
- Bring a Linux / BPF-LSM host for QB-07 and the eBPF path.
- Propose an RFC or send a claim correction with a receipt:
  [CONTRIBUTING.md](../CONTRIBUTING.md), [SECURITY.md](../SECURITY.md),
  [GOVERNANCE.md](../GOVERNANCE.md).
