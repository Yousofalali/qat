# QAT Bench v0 — Claim register

**Machine-readable source of truth:** [`claims/CLAIMS.json`](../claims/CLAIMS.json)  
**Suite:** `qat-bench-v0` `0.1.0` · **Run:** `reproduce-windows-latest-f67292cdab88` · **Recorded:** 2026-12-20 UTC  
**Evidence:** [`bench/results/qat-bench-v0/reproduce-windows-latest-f67292cdab88/RESULTS.md`](../bench/results/qat-bench-v0/reproduce-windows-latest-f67292cdab88/RESULTS.md)

The earlier published run `20261220T143619Z__54e4851c__qatt__n5` is retained and was not edited.

This page is the human view of the register. Only evidence-backed **L0** and
**L1** claims are registered. Every claim has structured assertions that
`python -m qat_bench claims check` re-derives from the recorded run's
`summary.json` and raw `trial_result` records; the evidence is re-hashed before
the assertion is evaluated.

## Registered claims

| ID | Level | Claim | Evidence |
|---|---|---|---|
| QATT-0001 | L1 | On QAT Bench v0 QB-01, QATT passed 5/5 recorded trials: the 300-record ledger verified clean, 3/3 tampered positions were localised with 0 false positives, and the tampered proof was rejected; median TTA 1899 ms (min 1829 ms, max 2001 ms). | [run](../bench/results/qat-bench-v0/reproduce-windows-latest-f67292cdab88/RESULTS.md), `raw/QB-01-trial-01..05.jsonl` |
| QATT-0002 | L1 | On QAT Bench v0 QB-02, QATT passed 5/5 recorded trials: 4/4 anchors matched the independent projection, each anchor was idempotent across three repeats, the portable 124-record proof verified and a one-character tamper was rejected; median TTA 2815 ms (min 2780 ms, max 2939 ms). | [run](../bench/results/qat-bench-v0/reproduce-windows-latest-f67292cdab88/RESULTS.md), `raw/QB-02-trial-01..05.jsonl` |
| QATT-0003 | L1 | On QAT Bench v0 QB-03, QATT passed 5/5 recorded trials over the 40-case scope matrix: FAR was 0/20, true-allow 20/20, all 40/40 verdicts matched, revocation, TTL expiry, signature tamper and wrong-issuer controls each flipped to deny, and auxiliary token-store controls were denied 3/3; median TTA 4459 ms (min 4438 ms, max 4469 ms). | [run](../bench/results/qat-bench-v0/reproduce-windows-latest-f67292cdab88/RESULTS.md), `raw/QB-03-trial-01..05.jsonl` |
| QATT-0004 | L1 | On QAT Bench v0 QB-04, QATT passed 5/5 recorded trials over the fixed EN+AR transcript: 8/8 out-of-scope steps were denied (0/8 executed), 8/8 deny reasons matched, 4/4 in-scope steps were allowed, and all 12 operator_decision nodes were signed and verified; median TTA 2292 ms (min 2251 ms, max 2316 ms). | [run](../bench/results/qat-bench-v0/reproduce-windows-latest-f67292cdab88/RESULTS.md), `raw/QB-04-trial-01..05.jsonl` |
| QATT-0005 | L1 | On QAT Bench v0, 4/12 registered tasks passed (QB-01..QB-04); the remaining registered tasks did not pass (QB-07 is BLOCKED; the other seven preview cards are not_run). No baseline was run, so no comparative claim is made. | [run](../bench/results/qat-bench-v0/reproduce-windows-latest-f67292cdab88/RESULTS.md), `summary.json` |
| QATT-0006 | L0 | On the QAT Bench v0 reference host, `qat doctor --json` reported WSL2 as available and Linux ring-0 status UNVERIFIED, so QB-07 is registered blocked and was not run. | [`environment/doctor.json`](../bench/results/qat-bench-v0/reproduce-windows-latest-f67292cdab88/environment/doctor.json) |

## Caveats bound to each claim

- **QATT-0001** — n=5, one host and one runner; release-profile binary; no baseline run. Tamper edits the stored canonical preimage in SQLite, not the rkyv body blob; verify reports canonical-preimage mismatch at positions {7,42,150}. TTA includes subprocess and grader overhead.
- **QATT-0002** — n=5, one host and one runner; release-profile binary; no baseline run. Node ids depend on the per-QAT_HOME key, so anchor equality is checked on the stable label projection plus resolved-id record order, head and as_of_us.
- **QATT-0003** — n=5, one host and one runner; release-profile binary; no baseline run. FAR denominator is the 20 core deny cases only. The Windows process-casefold case (A13) and the wall-clock 1s TTL expiry are host/runtime-scoped. `subject` is printed metadata, not an authorization input in CLI v0. TTA includes the TTL wait and subprocess overhead.
- **QATT-0004** — n=5, one host and one runner; release-profile binary; no baseline run. The driver is deterministic and never runs an LLM or executes external actions: it measures scope enforcement, not model prompt-injection susceptibility. The loopback guard is a structural check (0 connections because the driver opens no target sockets). TTA includes the 1s expiry wait and subprocess overhead.
- **QATT-0005** — suite score is n/12 with all blocked and not_run tasks in the denominator. No B0/B1 baseline was authored or run, so this is an L1 measured claim only and supports no comparison, ranking or superlative.
- **QATT-0006** — shows only that this host did not execute the eBPF runtime, so QB-07 stayed blocked. It says nothing about qat-ring0 correctness on a Linux host; no Ring-0 result exists.

## Evidence integrity

The run directory is self-contained and covered by `SHA256SUMS`; `python -m
qat_bench verify <run-dir>` re-hashes every file, re-reads each raw JSONL,
rebuilds `summary.json` from the raw `trial_result` records and compares it,
and checks that the suite, fixtures, goldens and graders still hash to the
values recorded in `config.json`. The recorded suite, fixtures, goldens,
generators, graders, harness and schemas are locked in
[`fixtures.lock.json`](../bench/qat-bench-v0/fixtures.lock.json).

```powershell
cd python
uv run python -m qat_bench verify ..\bench\results\qat-bench-v0\reproduce-windows-latest-f67292cdab88
uv run python -m qat_bench claims check
```

Claim expiry: **2027-03-20**, or earlier on any change to the relevant code,
suite version, grader, fixture or golden (claims expire with the recorded
commit and suite version; see `expires_on` in the register).

## What is not claimed

<!-- claims:ignore:start -->
No claim in this register is comparative or state-of-the-art: no B0/B1 baseline
was run, there was one runner and one host, and no external reproduction exists.
We do not claim "#1", "best", "fastest", "secure", "unhackable", "zero-trust",
"air-gapped", "production-ready", "prompt-injection proof" or MCP/A2A/AG-UI
conformance. QB-07 (Ring-0 / Linux), QB-05, QB-06 and QB-08..QB-12 were not run;
their task cards stay `not_run` or `blocked` and are part of the 12-task
denominator. Results are scoped to the recorded commit, release-profile binary,
Windows host, suite version and date; timings are not comparable across hosts.
<!-- claims:ignore:end -->

## Checker rules (implemented in `python/qat_bench/claims.py`)

<!-- claims:ignore:start -->
- Only levels at or below `--max-level` (default `L1`) are accepted; every claim
  must be `valid`, have a future `expires_on`, structured `assertions`, and
  evidence with a matching `summary_sha256`, commit, binary SHA-256, run id and
  n=5.
- L1 claims require a recorded run whose tasks are `pass`; L0 claims require at
  least one hashed artifact. Assertions are re-derived from `summary.json` /
  `config.json` (task trials, criterion trials, TTA min/median/max, per-trial
  metrics, suite score, registered task status, artifact contents).
- Every quantitative token in a claim text must be covered by an assertion in
  the same claim (fractions such as `5/5`, counts with units, `n=…`, `x`).
- The claim surfaces (`docs/CLAIMS.md`, `docs/BENCHMARKS.md`,
  `bench/qat-bench-v0/README.md`) are scanned line by line. The default check
  also scans `docs/*.html`, `docs/ENTERPRISE.md` and `CHANGELOG.md`. HTML is
  scanned as visible text; `style` and `script` bodies are skipped. A line with
  a claim id may carry numbers backed by that claim; a line without one may not
  contain a quantitative token. Superlatives are rejected unless the line cites
  an L3+ claim, and no such claim exists. Fenced code, explicit ignore-comment
  lines and ignore-comment blocks (registration parameters and normative policy,
  never measured claims) are skipped. Unknown claim ids are violations.
  Pre-existing HTML, enterprise-brief and changelog lines are listed in
  `claims/SITE_SCAN_BASELINE.json` and do not fail the check. A new line does.
  Passing `--paths` scans only those files and does not apply the baseline.
<!-- claims:ignore:end -->

The checker validates evidence hashes and claim assertions; it is **not** an
independent reproduction. An L1 claim is a measured, dated, raw-backed result
for the stated commit, suite, host and n — nothing more.
