# Consistency & stale-claim audit — v2.2.0

**Date:** 2026-12-20 · **Auditor:** ws-consistency (documentation-only pass)
**Release audited:** v2.2.0 (`Cargo.toml` 2.2.0; Git tag `v2.2.0`; GitHub release
`v2.2.0` published with `qat-v2.2.0-*` assets).
**Scope:** `README.md`, `docs/**/*.md`, `docs/specs/*.md`, `CHANGELOG.md`,
`SKILL.md`, `docs/ENTERPRISE.md`. **Not touched:** code, `docs/*.html`,
`claims/CLAIMS.json`, `Cargo.*`, `llms.txt`, `docs/llms-full.txt`.
No git operation was performed by this pass.

## 1. Verdict

- **Version drift:** large in README and the v1.0-era docs. Fixed the current-state
  statements; historical changelog/roadmap/build-manifest text was kept and labelled.
- **Stale "not shipped" claims:** `--public-key`, `qat proof redact`, `qat demo`,
  `qat wargame --child`, `qat escrow`, the five v2.0 companion binaries and the
  live proxy layers were missing or contradicted in README/FAQ/ARCHITECTURE/
  AGENT_FLIGHT_RECORDER/QUICKSTART/DEMO/THREAT_MODEL/ROADMAP. Fixed; the draft
  spec now carries explicit v2.2.0 notes (historical "no redaction in v1.2.0" kept).
- **Broken relative links:** **0** found (617 relative links across 191 markdown/txt
  files, incl. anchors). No path needed repairing; all new links resolve.
- **Claim hygiene:** no affirmative banned/superlative claim found. All hits were
  disclaimers (`not tamper-proof`, `not "#1"`, `not zero-knowledge`, `not a
  guarantee`) or ordinary words (`first class`, `only if`). No wording change was
  required; one wording clarification added in README ("commitment-based selective
  disclosure — **not zero-knowledge**").
- **Contradictions:** Linux CLI "not verified" vs CI `linux-verify` (fixed wording);
  `qat proof redact` attributed to v2.1.0 in five docs vs CHANGELOG's v2.2.0
  (fixed to v2.2.0). "Not a sandbox" was consistent everywhere; no contradiction.
- **New:** [COMMANDS.md](COMMANDS.md) — every `qat` subcommand, one-liner, key flags
  (verified against `qat --help` from the v2.2.0 source build), plus the companion
  binaries. Linked from README's new v2.2.0 section and docs map, FAQ, SKILL.md.

**Claims check still passes** (run from `python/` with the repo venv):

```
> python -m qat_bench claims check --paths README.md
claims check: OK (6 claim(s), max level L1)
scanned: README.md
EXIT=0
```

## 2. Version drift — what was stale and what changed

| Where | Was | Now |
|---|---|---|
| `README.md` JSON-LD + status | `2.1.0` / **v1.1.0** status + `v1.1.0` release link, "v1.1.0" current-state wording | `2.2.0`; v2.2.0 release link; new **"v2.2.0 — the current release"** section; old firewall section retitled **"Since v1.2.0"**; "new in v1.1" → "since v1.1" |
| `README.md` Arabic | "جديد في 1.1.0"; "الإصدار 1.1.0 ... الحالة" | v2.2.0 current-state paragraph + new v2.2.0 feature bullet + COMMANDS link |
| `README.md` docs map | no v2.x docs | COMMANDS, PRIVACY, ESCROW, EXEC, QUORUM, TAINT_LATTICE, IMMUNITY, ZK_STATUS, ENTERPRISE, specs, CONSISTENCY_REPORT added |
| `docs/FAQ.md`, `THREAT_MODEL.md`, `COMPARISON.md`, `OWASP_MAPPING.md`, `ARCHITECTURE.md`, `AGENT_FLIGHT_RECORDER.md`, `QUICKSTART.md`, `DEMO.md` | header `QAT v1.0.0` | header `QAT v2.2.0` with "written at v1.0.0 launch / v2.x noted" note |
| `docs/ZK_STATUS.md` | "ZK Status — QAT v2.0.0" | v2.2.0, "unchanged since v2.0.0" |
| `docs/PRIVACY.md` | "Applies to: QAT v2.1.0" | v2.2.0 |
| `docs/INSTALL.md`, `RELEASE.md` | "Release 1.0.0"; v1.0.0 asset names treated as current | `2.2.0` header + v2.2.0 note listing the real v2.2.0 assets, with v1.0.0 bodies clearly labelled historical (hashes kept as the v1.0.0 record) |
| `docs/QUICKSTART.md` | installer `qat-v1.0.0-...` in "Get qat" | `qat-v2.2.0-windows-x64-setup.exe` |
| `docs/ROADMAP.md` | "current release v1.0.0" framing | historical banner + v2.2.0 current state; `--public-key` gap corrected |
| `SKILL.md` | `Yousofalali/qat@v1.2.0` | `@v2.2.0` + COMMANDS link |
| `CHANGELOG.md` | — | 2.1.0 + 2.2.0 entries restored by the lead; treated as canonical, not edited |

Historical text (`CHANGELOG` 1.0–1.2 entries, `BUILD_MANIFEST.md`, v1.0.0 test logs,
v1.2.0 proof filenames, v2.1.0 screenshot filenames) was deliberately left alone.

## 3. Stale or missing capability claims — fixed

| Stale / missing claim | Files fixed | What they now say |
|---|---|---|
| "CLI has no `--public-key` flag" | README (JSON-LD + 2 FAQ/limit spots), AGENT_FLIGHT_RECORDER, ARCHITECTURE (×2), FAQ, QAT_PROOF_SPEC, QUICKSTART (×2), DEMO, THREAT_MODEL (T-07, T-08), COMPARISON, ESCROW, ROADMAP, SKILL | `qat proof verify <proof> --public-key <64-hex>` exists since v2.0.0; unpinned = self-consistent-only |
| "No redaction in v1.2.0" only | spec draft §8 + top version note | historical line kept, **explicit v2.2.0 note** added: `qat proof redact` / `verify-redacted`, separate `qat.redacted-proof/1` projection, not signed, not encryption; wire format unchanged |
| `qat proof redact` attributed to v2.1.0 | AGENT_FLIGHT_RECORDER, FAQ, THREAT_MODEL, OWASP_MAPPING, PRIVACY | v2.2.0 (matches CHANGELOG 2.2.0) |
| "Catch the Escape is not runnable / no `qat demo`" | README, DEMO, FAQ | `qat demo --catch-escape` exists since v1.2.0 (deterministic 6 calls); no `qat wrap` still; no LLM video |
| "Which commands exist?" v1.0 list | FAQ, ARCHITECTURE §3.2, README table | full list in [COMMANDS.md](COMMANDS.md); README table gains v2.2.0 row + v2.0 kernel row |
| TPM / hardware attestation absent | README (v2.2.0 section + platform truth), FAQ (new Q), HARDWARE_MATRIX note, PRIVACY already detailed | doctor reports `tpm: ready\|present\|absent\|unknown`, `signing_key: software-ed25519 (not hardware-bound)`, `hardware_attestation: not_performed`; **presence is not attestation** |
| wargame "in-process only" (no such stale sentence was found; gap only) | README v2.2.0 bullet, COMMANDS, SKILL | `qat wargame --child` spawns real proxy + stdio MCP child + canary (`hostile_reached_child=0`, `canary_read=false` per CHANGELOG) |
| v2.0/v2.2 features absent from README index | README rows + COMMANDS, FAQ, SKILL | `qat escrow`, `qat-exec`, `qat-flow`, `qat-quorum`, `qat-zk` (not ZK), `qat-immunity`, `--immunity-filter`, `--quorum-policy`, `--taint-lattice`, `--scope-token` |
| "Linux CLI configured but not verified" | README (×2), QUICKSTART, ROADMAP | Linux CLI is built + smoke-tested in CI (`ubuntu-24.04`: demo, wargame, proof verify); **Linux/Ring-0 runtime + Linux HUD remain UNVERIFIED**, QB-07 BLOCKED |
| New-command index missing | **new `docs/COMMANDS.md`** | all top-level `qat` subcommands + sub-subcommands, flags, docs links, companion binaries, smoke sequence, explicit non-existent commands (`wrap`, `kill`, `bench`, `arena`) |

## 4. Links

`linkcheck` (markdown inline links, images, reference definitions, HTML href/src,
fragment anchors) was run before and after edits:

- Before: 484 relative links / 41 markdown files → **0 broken**; broader pass
  528 links / 186 md+txt files → **0 broken**, 0 anchor mismatches.
- After: **620 relative links / 192 files → 0 broken**, 0 anchor mismatches
  (after adding COMMANDS.md + CONSISTENCY_REPORT.md and the README links to them).
- External links were not crawled. The v2.2.0 release tag (HTTP 200) and its asset
  names were verified through the GitHub API and are cited in INSTALL/RELEASE notes.
- `docs/*.html` links were not audited (out of scope).

## 5. Claim hygiene

Searched README + all `docs/**/*.md` (including specs) case-insensitively for:
`first`, `only`, `best`, `#1`, `secure`, `tamper-proof`, `zero-knowledge`,
`unhackable`, `state-of-the-art`, `fastest`, `industry-leading`, `revolutionary`,
`guarantee`, `world's first`, `leading`, `pioneer`.

- Every `#1` / `best` / `fastest` / `unhackable` / `state-of-the-art` / `secure`
  hit is a **negation or a claim-policy quote** (e.g. README "Not claimed: no ...
  #1 ...", CLAIMS.md "We do not claim ...", OWASP "not OWASP certified or secure").
- Every `zero-knowledge` hit is a **negation** (`ZK_STATUS.md` §2 is an explicit
  "What is NOT zero-knowledge"; PRIVACY §5; CHANGELOG "**not** zero-knowledge").
  qat-zk is consistently called "commitment-based selective disclosure".
- `tamper-proof` only appears as "Tamper-evident, **not** tamper-proof".
- Ordinary uses (`first-class`, `first record`, `only when`, `only if`) are not
  claims. **No affirmative banned claim or superlative was found; no rewrite needed.**
- New text added in this pass follows the same rules (no "#1", "secure",
  "tamper-proof", or ZK claim; explicit "not hardware-bound", "not signed",
  "not zero-knowledge").

## 6. Contradictions checked

| Check | Result |
|---|---|
| "Linux verified" vs "UNVERIFIED" | **Real drift.** CHANGELOG 2.1.0 + CI `linux-verify` (ubuntu-24.04 build/demo/wargame/proof verify) vs docs "Linux CLI configured, not verified". Fixed: "Linux CLI built + smoke-tested in CI"; Ring-0/eBPF **UNVERIFIED** and Linux HUD unverified remain everywhere; QB-07 still BLOCKED. `README` badge "Linux / Ring-0 UNVERIFIED" kept. |
| "Not a sandbox" | Consistent everywhere; no doc claims syscall/kernel sandboxing. Kept. |
| Redaction version (v2.1.0 vs v2.2.0) | Fixed to v2.2.0 in 5 docs to match CHANGELOG 2.2.0. |
| `qat wrap` / `qat kill` | Still not shipped (no such CLI command; `qat --help` at v2.2.0); docs now say "as of v2.2.0" and point to `qat proxy` as the mediated MCP gate. |
| TPM | No doc said "TPM not supported" literally. The gap was silence; now documented consistently (doctor reports presence/readiness only; no attestation). |
| wargame | No doc said "in-process only" literally. `--child` is now documented in README/COMMANDS/SKILL; older wargame proof text remains about the v1.2 proof. |
| Version sources | `Cargo.toml` 2.2.0, CHANGELOG 2.2.0, `README` JSON-LD 2.2.0, git tag + GitHub release v2.2.0 → all agree after the lead's sync. |

## 7. What remains (not fixed / out of scope)

1. **`llms.txt` and `docs/llms-full.txt`** still carry **v1.0.0** status, old command
   list and old limits (`.txt`, outside the markdown-only scope). Recommend a
   v2.2.0 refresh (and pointing at COMMANDS.md); they are copied/consumed by LLM
   crawlers, so this is the highest-value remaining drift.
2. **INSTALL / RELEASE step bodies** still use v1.0.0 filenames + recorded hashes;
   a v2.2.0 note was added at the top of each (assets + release link verified), but
   the v2.2.0 SHA-256/size table was not re-recorded here — that is release
   engineering, not a docs edit. `docs/BUILD_MANIFEST.md` is likewise the v1.0.0
   manifest (historical).
3. **No v2.2.0 doctor JSON / hardware matrix row.** HARDWARE_MATRIX + SILICON_TELEMETRY
   remain the recorded v1.0.0 host run; a note points to PRIVACY §6 for the v2.2.0
   TPM fields. Re-running `qat doctor --json` and adding a v2.2.0 row would give the
   TPM claim a dated receipt.
4. **`docs/ARCHITECTURE.md` §3.1 test counts and §3.2 command block** are the v1.0.0
   baseline (command block now noted as baseline + current pointer; component counts
   not refreshed). `docs/AGENT_FLIGHT_RECORDER.md` §7 gap table is the v1.0.0
   assessment with v2.x notes; `docs/ROADMAP.md` "NOT BUILT" rows were not re-audited
   item by item against v2.2.0.
5. **`docs/specs/draft-...-00.md`** still declares "Describes: QAT v1.2.0" (wire
   format itself is unchanged in v2.2.0) and its source line references are v1.2.0
   line numbers; the v2.2.0 note covers the CLI additions.
6. **TOC/docs assets**: `docs/assets/hud/...`, `docs/assets/v2.1.0-*` screenshots are
   v2.1.0/v1.x captures and were not re-captured. `docs/*.html` were out of scope and
   may contain old version strings — flagged to the lead, not edited.
7. **Claim register / benchmark**: `claims/CLAIMS.json` untouched; QAT Bench v0 is
   still 4/12 (`QATT-0005`); no new claims were added. The claims checker is
   configured for README (running it over v1.0-era docs flags markdown heading
   "# 1." as a superlative and legacy numbers — not a regression).
8. **External links** were not crawled; only the v2.2.0 release URL/assets were
   checked over the network.

## 8. Files changed by this pass

- `README.md` (v2.2.0 section, version/current-state fixes, capability fixes, docs map, Arabic)
- `docs/COMMANDS.md` (**new**)
- `docs/CONSISTENCY_REPORT.md` (**new**, this file)
- `SKILL.md`
- `docs/AGENT_FLIGHT_RECORDER.md`, `ARCHITECTURE.md`, `COMPARISON.md`, `DEMO.md`,
  `ESCROW.md`, `FAQ.md`, `HARDWARE_MATRIX.md`, `INSTALL.md`, `OWASP_MAPPING.md`,
  `PRIVACY.md`, `QAT_PROOF_SPEC.md`, `QUICKSTART.md`, `RELEASE.md`, `ROADMAP.md`,
  `THREAT_MODEL.md`, `ZK_STATUS.md`
- `docs/ENTERPRISE.md` (v1.2.0 → v2.2.0 CLI wording + COMMANDS link)
- `docs/specs/draft-al-malkawi-qat-sijill-00.md`
- `CHANGELOG.md` — not edited (2.1.0/2.2.0 entries restored by lead and used as canonical)
