# AEGIS-Bench v0 — self-measurement harness

**Status:** preview · in tree · 2026-12-27  
**Scope:** local, reproducible self-measurement of the QAT Aegis preview. It is **not** a competitive benchmark, a third-party audit, or the full AEGIS-Bench described in [`docs/WHITEPAPER.md`](../../docs/WHITEPAPER.md) §8.

The harness answers one narrow question: *on this host, at this commit, do the preview's own test suites, offline verifier, tamper checks, composition path and published red-team regression scripts behave as claimed?* It records commands, exit codes, observed counts and wall-clock durations so anyone can rerun them and compare.

## Latest local run

- **Label:** `local-2026-12-27`
- **Generated (UTC):** `2026-12-27T03:04:52Z`
- **Host:** Windows 11 (`Windows-11-10.0.26300-SP0`), Python 3.12.14, Node 26.15.1
- **Commit measured:** `4e575063572359618827136277387ecca59ab4cf` (branch `feat/aegis-omega`, merged with upstream v2.5.1)
- **Result:** **11 passed, 0 failed, 0 skipped**

| Scenario | Status | Observed |
|---|---|---|
| `aegis.tests` | PASS | 46 passed (`qat-aegis`: unit, integration, composition) |
| `lens.tests` | PASS | 40 passed (Node/WASM/Rust differential + headless Chromium) |
| `oracle.tests` | PASS | 47 passed |
| `probe.tests` | PASS | 36 passed |
| `evidence.tests` | PASS | 56 passed (proof-carrying evidence engine) |
| `aegis.verify.allowed` | PASS | valid=True, 14 checks |
| `aegis.verify.blocked` | PASS | valid=True, 14 checks; blocked transaction recorded |
| `aegis.tampered` | PASS | rejected with `receipt-id`, `effect-root`, `effect-nodes`, `transaction-node` |
| `aegis.compose` | PASS | 2 committed transactions, 4 effects, 156 B, duplicate paths reported |
| `redteam.quick` | PASS | original exploit script did not reproduce (`exploit_reproduced=False`) |
| `redteam.junction` | PASS | original junction exploit script did not reproduce |

Raw results: [`results/aegis-bench-v0-local-2026-12-27.json`](results/aegis-bench-v0-local-2026-12-27.json) · [`results/AEGIS-BENCH-local-2026-12-27.md`](results/AEGIS-BENCH-local-2026-12-27.md).

A user name in the paths of the raw result was replaced after the run: [note, with both digests](results/aegis-bench-v0-local-2026-12-27.NOTE.md).

## Run it

Prerequisites: Windows x64, a built debug binary at `target/debug/qat.exe`, Python 3.12+, Node 26, and (for the browser phase) Playwright Core. The red-team scenarios need PowerShell 7.

```powershell
# from the repository root
cargo build -p qat-cli --bin qat
$env:PLAYWRIGHT_MODULE = '<path-to-node_modules>/playwright-core'  # optional; skips browser phase if absent
python bench/aegis-bench-v0/run.py --include-redteam --label local-2026-12-27
```

Optional flags:

- `--skip-probe` — skip the slow `qat-probe` integration suite.
- `--label NAME` — suffix for the result files.
- `--include-redteam` — rerun `research/redteam-scripts/repro-quick.ps1` and `repro-junction.ps1`. These scripts intentionally exit non-zero when the original exploit is blocked; the harness records `exploit_reproduced=False` as a pass.

Exit code is `0` only when every included scenario passes. The JSON is written to `results/aegis-bench-v0-<label>.json`; the Markdown table is written to `results/AEGIS-BENCH-<label>.md`.

## What this establishes — and what it does not

**Established by this run:**

- The Aegis suite, Lens checks, Oracle, Probe, and evidence-engine tests passed on the recorded host and commit.
- The tracked allowed and blocked bundles verify offline; the tracked tampered sample is rejected with named failed checks.
- Two committed bundles compose into an allow decision with the expected aggregate counts.
- Two previously published exploit reproductions no longer reproduce against this build.

**Not established:**

- **No competitor comparison.** This harness does not run or score other products. "Category dominance" cannot be inferred from a self-run.
- **No independent reproduction or audit.** Everything ran on one host by the project author.
- **No exhaustive security claim.** Two red-team scripts are regression checks for previously found issues, not a complete exploit corpus. The published residual risks remain: recorder trust, metadata/mode not treated as effects, non-Windows commit ancestor race, tool-parent directory, no persistent ledger/witness or external anchor.
- **No production readiness.** The preview is not production-ready, not certified, and not a standard.
- **The browser phase is optional.** If Playwright is not present, the Lens suite may skip Chromium checks; the Markdown result records the actual counts. Read the raw output rather than assuming which phases ran.

The next rung is a real evaluation program: independent verifier parity, a pack-hunt corpus with false blocks and true detections, comparative runs on identical workloads, human-finality timings, and external reproduction. Those are research targets in [`docs/WHITEPAPER.md`](../../docs/WHITEPAPER.md) §8, not done claims.

## Files

- [`run.py`](run.py) — deterministic runner; stdlib only.
- [`results/aegis-bench-v0-local-2026-12-27.json`](results/aegis-bench-v0-local-2026-12-27.json) — machine-readable results (schema `qat.aegis-bench.v0/1`).
- [`results/AEGIS-BENCH-local-2026-12-27.md`](results/AEGIS-BENCH-local-2026-12-27.md) — rendered table.

## Safety and scope

The red-team scripts target only local fixtures created and torn down by the scripts; do not run them against third-party systems. The harness runs no network service and does not upload results. For the separate 25-case evidence-tamper range and split-screen video, see [`labs/aegis-attack-range/`](../../labs/aegis-attack-range/README.md).
