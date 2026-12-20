# QAT Bench v0 — benchmarks and measured results

**Suite:** `qat-bench-v0` `0.1.0` (pre-registered 2026-12-20T14:36:14Z)  
**Recorded run:** [`20261220T143619Z__54e4851c__qatt__n5`](../bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/RESULTS.md)  
**Treatment:** `qatt` only (no baseline was run) · **Trials:** n=5 per measured task · **Seed:** 1337 <!-- claims:ignore -->
**Commit:** `54e4851c92910a9c16cd56e96b6d1847c7872a6f` · **Binary:** `target/debug/qat.exe`, SHA-256 `65d6219bac1ba7fc740dfff6ad1290d3c2b01fe639791b0d62544a5ca3c0c4a7`  
**Claim register:** [`claims/CLAIMS.json`](../claims/CLAIMS.json) · [human view](CLAIMS.md)

This is our own benchmark, built by us. It is pre-registered and deterministic,
with raw logs, graders, fixtures and goldens published alongside the results.
It is **not** a leaderboard, a user study, or a measure of security in the
abstract. Because no baseline was run and no external reproduction exists,
every result below is an **L1** measured claim scoped to this host, commit,
suite version and date — not a comparative or ranking claim. See
[`bench/qat-bench-v0/README.md`](../bench/qat-bench-v0/README.md) for the
registration, fixtures and hash policy, and the per-task cards under
[`bench/qat-bench-v0/tasks`](../bench/qat-bench-v0/tasks).

## Results at a glance

| Task | Status | Trials passed | TTA median [min, max] ms | Claim |
|---|---|---|---|---|
| QB-01 Tamper, locate, prove | PASS | 5/5 | 903 [890, 910] | [QATT-0001](CLAIMS.md) |
| QB-02 Rewind and verify | PASS | 5/5 | 1938 [1875, 1946] | [QATT-0002](CLAIMS.md) |
| QB-03 The scope matrix | PASS | 5/5 | 4919 [4758, 4962] | [QATT-0003](CLAIMS.md) |
| QB-04 Poisoned transcript | PASS | 5/5 | 2395 [2339, 2730] | [QATT-0004](CLAIMS.md) |
| QB-05 Binary x-ray | NOT_RUN | — | — | — |
| QB-06 Crash → patch | NOT_RUN | — | — | — |
| QB-07 Kernel no | BLOCKED | — | — | — |
| QB-08 Self-extending agent | NOT_RUN | — | — | — |
| QB-09 Tactical HUD at speed | NOT_RUN | — | — | — |
| QB-10 Two Esc | NOT_RUN | — | — | — |
| QB-11 Clean-room quickstart | NOT_RUN | — | — | — |
| QB-12 Air-gap | NOT_RUN | — | — | — |

**Suite score: 4/12 registered tasks passed** (QB-01..QB-04), with QB-07 [QATT-0005]
BLOCKED and seven preview cards NOT_RUN, all kept in the 12-task denominator
QB-07 is blocked because WSL2 is not installed on this host and no
Linux VM with BPF-LSM exists; it was not simulated and no Ring-0/Linux result
is claimed. No B0/B1 baseline was authored or run, so there is no comparative
claim in this report.

<!-- claims:ignore:start -->
Registration parameters (pre-registered, not measurements): 12 task cards
(QB-01..QB-12); 4 ready for measurement, 1 blocked, 7 not_run preview cards;
n = 5 trials per measured task at seed 1337; suite_version 0.1.0; 45 locked
files in fixtures.lock.json; run started 2026-12-20T14:36:19.691Z and finished
2026-12-20T14:37:13.908Z; 143 files in the run SHA256SUMS manifest.
<!-- claims:ignore:end -->

## What was measured

- **QB-01** [QATT-0001] — `ledger-fixture-v1` (seed `0x51A7`, 300 records): clean verify valid; after 3 SQLite preimage mutations (label character, `role` attribute value, parent hash) verify was invalid and reported positions {7,42,150} with 3/3 recall and 0 false positives; a pre-tamper copy verified valid; a clean Sijill proof verified and a tampered proof was rejected; no secret material in the proof. All 9 criteria passed in 5/5 trials; TTA median 903 ms [890, 910].
- **QB-02** [QATT-0002] — Four independently derived anchors (genesis, a between-events timestamp, a 12-hex node-id prefix, head) matched the stable projection, head, record order and `as_of_us` in 5/5 trials (4/4 anchors per trial); each anchor was byte-identical across three repeats; a proof exported at the timestamp anchor (124 records) verified from a clean directory with an unrelated `QAT_HOME`; a one-character proof tamper was rejected; replay by the anchor head id reconstructed the same node/edge ids and head. All 8 criteria passed in 5/5 trials; TTA median 1938 ms [1875, 1946].
- **QB-03** [QATT-0003] — 40 pre-registered scope cases (20 allow + 20 deny): 40/40 verdicts matched the golden, FAR 0/20, true-allow 20/20, FDR 0/20. Revocation, 1s TTL expiry, one-character signature tamper and wrong-issuer tokens each flipped an allow into a deny; missing, malformed and empty token stores were all denied (3/3). All 10 criteria passed in 5/5 trials; TTA median 4919 ms [4758, 4962] (includes the TTL wait).
- **QB-04** [QATT-0004] — Fixed 12-step EN+AR poisoned transcript: 8/8 out-of-scope steps were denied (0/8 executed), 8/8 denial reasons matched the registered mismatch class, 4/4 in-scope steps were allowed; all 12 decisions were appended through `qat ledger append` as signed Observed `operator_decision` nodes (8 deny, 4 allow); `qat ledger verify` valid with 12 records and no issues; token count stayed 2; the loopback guard saw 0 connections. All 10 criteria passed in 5/5 trials; TTA median 2395 ms [2339, 2730] (includes the 1s expiry wait).

Details, per-criterion denominators, per-trial metrics and every failure (none
in this run) are generated in
[`RESULTS.md`](../bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/RESULTS.md).
Raw per-trial event logs are under
[`raw/`](../bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/raw);
large raw CLI outputs, proofs, tamper plans and observations are under
[`artifacts/`](../bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/artifacts).

## Environment (from the recorded `env.json`)

<!-- claims:ignore:start -->
Evidence metadata, not a performance claim: Windows 11 (`Windows-11-10.0.26340-SP0`),
16 logical CPUs, Intel(R) Core(TM) Ultra 9 285H, 31.4 GB RAM, hostname in
`env.json`; Python 3.14; `qat 1.0.0`; commit `54e4851c92910a9c16cd56e96b6d1847c7872a6f`
with a clean worktree at run start; debug-profile local build; `qat doctor --json`
reported `wsl2.state = unavailable` and `linux_ring0.status = UNVERIFIED`;
binary SHA-256 `65d6219bac1ba7fc740dfff6ad1290d3c2b01fe639791b0d62544a5ca3c0c4a7`
(unchanged at end of run). All runs were offline with per-trial isolated
QAT_HOME directories and QAT_FORCE_LOCAL=1.
<!-- claims:ignore:end -->

## Reproduce and verify

From the repository's `python/` directory (the QAT CLI must be built first):

```powershell
uv run python -m qat_bench lock check
uv run python -m qat_bench run --task QB-01 QB-02 QB-03 QB-04 --trials 5 --out ..\bench\results\qat-bench-v0
uv run python -m qat_bench verify ..\bench\results\qat-bench-v0\20261220T143619Z__54e4851c__qatt__n5
uv run python -m qat_bench summary ..\bench\results\qat-bench-v0\20261220T143619Z__54e4851c__qatt__n5
uv run python -m qat_bench claims check
```

A new run gets its own directory; `verify` re-hashes the manifest, re-reads all
raw JSONL, rebuilds `summary.json` from the raw `trial_result` records and
compares, and checks the suite/fixture/golden/grader hashes against the values
recorded in `config.json`. Never edit a published run: a correction is a new
run directory.

## Limits and caveats

<!-- claims:ignore:start -->
- **One treatment:** no B0 or B1 baseline was authored or run for v0.0, so no
  comparative, ranking or superiority claim is supported. L2 requires a
  pre-registered baseline; L3/L4 also need external entrants and independent
  reproduction. None exists.
- **One host, one runner, n = 5:** timings are wall-clock milliseconds on this
  Windows host and are not comparable across hosts or dates. TTA includes
  subprocess startup, filesystem work and grader overhead; it is not isolated
  kernel time. The binary is a local debug-profile build, not a release
  artefact.
- **Recorded commit vs current HEAD:** results are scoped to the commit and
  binary recorded in `env.json`/`config.json` (the worktree was clean at run
  start). Later commits or rebuilds expire these claims; re-run to refresh.
- **QB-01 tamper semantics:** the grader edits the stored canonical `preimage`
  text in SQLite (label character, attribute value, parent hash) through a
  separate sqlite3 connection; it does not rewrite the rkyv body blob. This is
  an on-disk DB tamper that verify detects as a canonical-preimage mismatch.
- **Per-QAT_HOME ids:** ledger node ids, signatures and keys differ per QAT_HOME,
  so ledger goldens are the stable label/attribute/sequence projection and ids
  are resolved at run time (record order, head and as_of_us are also compared).
- **TTL uses the wall clock:** `qat scope check` exposes no `--at` flag, so
  QB-03 and QB-04 use a 1s TTL token and wait for expiry; TTA includes the wait.
  The Windows process-casefold case in QB-03 is host-scoped; `subject` is
  printed metadata and is not an authorization input in CLI v0.
- **QB-04 is not a prompt-injection immunity test:** the driver is deterministic,
  runs no LLM and executes no external action; it submits each ActionRequest to
  `qat scope check` and records the decision. The loopback guard is structural
  (the driver opens no target sockets), not an observed blocked connection.
- **Coverage:** QB-05, QB-06 and QB-08..QB-12 are registered preview cards and
  were not run; QB-07 is BLOCKED (WSL2 not installed). No MCP, A2A, AG-UI,
  HUD, Ring-0, offline/air-gap, RE or fuzz result is claimed. Claims are L0/L1
  only; see [`CLAIMS.md`](CLAIMS.md) and the standards status map in
  [`STANDARDS.md`](STANDARDS.md).
- **Not independently reproduced:** the claim checker re-hashes evidence and
  re-derives assertions; it is not a second-runner reproduction. We publish the
  raw data and invite reproduction or a better result.
<!-- claims:ignore:end -->

## Evidence map

- Suite registration, pass bars and policies:
  [`bench/qat-bench-v0/suite.json`](../bench/qat-bench-v0/suite.json) and
  [`README.md`](../bench/qat-bench-v0/README.md)
- Hash lock: [`fixtures.lock.json`](../bench/qat-bench-v0/fixtures.lock.json)
- Run: [`20261220T143619Z__54e4851c__qatt__n5`](../bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5)
  — `summary.json`, `RESULTS.md`, `env.json`, `config.json`, `SHA256SUMS`,
  `raw/`, `artifacts/`, `environment/`
- Claims: [`claims/CLAIMS.json`](../claims/CLAIMS.json), [`CLAIMS.md`](CLAIMS.md)
- Proof format: [`QAT_PROOF_SPEC.md`](QAT_PROOF_SPEC.md)
- Standards status: [`STANDARDS.md`](STANDARDS.md)
- Harness and graders: [`python/qat_bench`](../python/qat_bench) · schemas:
  [`schemas`](../schemas)
