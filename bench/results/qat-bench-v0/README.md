# QAT Bench v0 — recorded results

**Recorded run:** [`reproduce-windows-latest-f67292cdab88`](reproduce-windows-latest-f67292cdab88/RESULTS.md)

- [RESULTS.md](reproduce-windows-latest-f67292cdab88/RESULTS.md) — generated outcome, per-criterion denominators, TTA min/median/max, environment, commands and caveats
- [summary.json](reproduce-windows-latest-f67292cdab88/summary.json) — machine-readable summary (rebuilt from raw by `verify`)
- [raw/](reproduce-windows-latest-f67292cdab88/raw) — per-trial JSONL event logs (all 20 trials)
- [artifacts/](reproduce-windows-latest-f67292cdab88/artifacts) — raw CLI outputs, proofs, tamper plans, observations
- [SHA256SUMS](reproduce-windows-latest-f67292cdab88/SHA256SUMS) — SHA-256 manifest of every file in the run directory

Result: QB-01..QB-04 PASS, 5/5 trials each; 4/12 registered tasks passed;
QB-07 BLOCKED; seven preview cards NOT_RUN. No baseline was
run. See [docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md),
[docs/CLAIMS.md](../../../docs/CLAIMS.md) and
[claims/CLAIMS.json](../../../claims/CLAIMS.json).

The earlier published run [`20261220T143619Z__54e4851c__qatt__n5`](20261220T143619Z__54e4851c__qatt__n5/RESULTS.md) is retained and was not edited.

Verify from the repository's `python/` directory:

```powershell
uv run python -m qat_bench verify ..\bench\results\qat-bench-v0\reproduce-windows-latest-f67292cdab88
```
