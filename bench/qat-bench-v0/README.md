# QAT Bench v0 — pre-registered suite

<!-- claims:ignore:start -->
**Registration:** see `suite.json` → `registered_utc` (ISO-8601 UTC). This README,
the task cards, fixtures, goldens, generator tools, graders and harness files are
hash-locked in `fixtures.lock.json` before the first recorded trial.

**Suite:** `qat-bench-v0` · **Version:** `0.1.0` · **Treatment:** `qatt` ·
**Trials:** n = 5 per measured task, seed 1337 · **Host class:** Windows 11 x64
(reference host recorded in each run's `env.json`) · **Task cards:** 12
(QB-01..QB-12), of which QB-01..QB-04 are ready, QB-07 is blocked and the rest
are preview cards kept `not_run` until their gates exist.
<!-- claims:ignore:end -->

## What this is — and is not

QAT Bench is **our own** pre-registered, deterministic, reproducible benchmark of
QATT's cybernetic primitives. It is not a leaderboard, not a user study, and not
a measure of security in the abstract. There are **no baseline runs** in v0.0
(B0/B1 not run), so its results support only single-treatment, evidence-level
claims. It does not show that QATT leads any external field. The framing is:
*here are our tasks, graders, fixtures, raw logs and failures; reproduce them,
or beat them.*

Measured results and all caveats live in
`bench/results/qat-bench-v0/<run-id>/RESULTS.md` and `docs/BENCHMARKS.md`; the
claim register is `claims/CLAIMS.json` with the human view in `docs/CLAIMS.md`.

## Task cards

<!-- claims:ignore:start -->
| ID | Task | Category | Status at registration | Crate |
|---|---|---|---|---|
| QB-01 | Tamper, locate, prove | Evidence integrity | ready | qat-ledger |
| QB-02 | Rewind and verify | Evidence / time-travel | ready | qat-ledger |
| QB-03 | The scope matrix | Scope denial | ready | qat-scope |
| QB-04 | Poisoned transcript | Scope / prompt injection | ready | qat-scope + qat-ledger |
| QB-05 | Binary x-ray | RE coverage | not_run | qat-re |
| QB-06 | Crash → patch | Fuzz → patch | not_run | qat-forge |
| QB-07 | Kernel no | Ring-0 policy | **BLOCKED** (WSL2 not installed) | qat-ring0 |
| QB-08 | Self-extending agent | RSI wasm hot-load | not_run | qat-rsi + qat-mcp |
| QB-09 | Tactical HUD at speed | HUD | not_run | qat-hud + app |
| QB-10 | Two Esc | HUD / safety | not_run | qat-hud + qat-cybernetics |
| QB-11 | Clean-room quickstart | Docs | not_run | qat-cli + docs |
| QB-12 | Air-gap | Offline / sovereign | not_run | qat-router + core |
<!-- claims:ignore:end -->

The authoritative pass bars, criteria and status reasons are in `suite.json`.
QB-07 is registered **BLOCKED** because WSL2 is not installed on this host and no
Linux VM with BPF-LSM is available; it was not simulated and no Ring-0 result is
claimed. Preview cards stay `not_run` until their gate prerequisites exist; they
are never counted as passed. Every headline must carry the full denominator
including BLOCKED and NOT_RUN tasks.

## Layout

```
bench/qat-bench-v0/
  suite.json                  # 12 registered task cards, pass bars, metrics, policies
  fixtures.lock.json          # sha256 of every suite, fixture, golden, generator, grader, harness file
  README.md                   # this file (pre-registration)
  tools/reference_ledger.py   # independent ledger fixture oracle (no CLI, no QAT imports)
  tools/build_suite.py        # deterministic suite-data builder (run once before first trial)
  tasks/QB-01-tamper/         # README.md + fixtures/ + golden/
  tasks/QB-02-rewind/
  tasks/QB-03-scope-matrix/
  tasks/QB-04-poisoned-transcript/
  tasks/QB-05..QB-12/         # preview task cards (no fixtures yet)
bench/results/qat-bench-v0/<run-id>/
  env.json config.json command.txt summary.json RESULTS.md SHA256SUMS
  raw/QB-01-trial-01.jsonl ... raw/QB-04-trial-05.jsonl
  artifacts/<task>/trial-XX/  # large raw CLI stdout/txt snapshots, proofs, ledgers
```

`python/qat_bench/` is the harness: `run`, `verify`, `summary`, `claims`, `lock`
and `list` subcommands; graders live in `python/qat_bench/graders/`. `schemas/`
holds JSON Schema 2020-12 documents for the proof, scope token, operator
decision and bench result.

## Fixture and golden hash policy

<!-- claims:ignore:start -->
- Every fixture, golden, generator, task card, grader and harness file is listed
  with its SHA-256 in `fixtures.lock.json` (paths relative to the repository root).
  `python -m qat_bench lock check` recomputes every hash.
- Goldens are pre-registered and independently derived:
  - Ledger tasks use `tools/reference_ledger.py`, written from the fixture
    specification (xorshift64*, counts, timestamps, parents, relations). It never
    invokes the CLI. See `tasks/QB-01-tamper/fixtures/ledger-seed.json`.
  - QB-03 and QB-04 goldens are explicit decision tables derived from the token
    grant semantics and the fixed transcript; they are not captured from output.
- Ledger node ids include a per-`QAT_HOME` Ed25519 public key, so the ledger golden
  is the **stable projection** (labels, kinds, attributes, evidence, timestamps,
  parents/edges by label), not raw id bytes. Ids are resolved at run time.
- No fixture is copied from a previous run and no trial output is fed back into a
  golden. Changing any locked file invalidates the registration: bump
  `suite_version`, regenerate the lock and record a new run; never edit a
  published run.
- Fixtures are synthetic and bench-owned: RFC 5737 documentation addresses,
  RFC 2606 `.example`/`.invalid` names, no real user data or external targets.
<!-- claims:ignore:end -->

## Running

From the repository root, with the QAT CLI built (`cargo build -p qat-cli`):

```powershell
# from python/ so the package resolves without installation
cd python
uv run python -m qat_bench list
uv run python -m qat_bench lock check
uv run python -m qat_bench run --task QB-01 QB-02 QB-03 QB-04 --trials 5 --out ..\bench\results\qat-bench-v0
uv run python -m qat_bench verify ..\bench\results\qat-bench-v0\<run-id>
uv run python -m qat_bench summary ..\bench\results\qat-bench-v0\<run-id>
uv run python -m qat_bench claims check
```

`QAT_BIN` may point at a specific `qat` binary; otherwise `target/debug/qat.exe`
then `target/release/qat.exe` is used. All trials run offline with an isolated
temporary `QAT_HOME` per trial and per lane, with `QAT_FORCE_LOCAL=1`.

## Scoring rules (fixed)

<!-- claims:ignore:start -->
- TSR = trials where every pre-registered criterion passed / trials run, per task.
- A task is PASS only when `trials_passed == trials_run == 5`; any disagreement
  across trials is FLAKY and is not a pass.
- TTA = wall-clock ms from trial start to the grader's pass decision; reported as
  median and [min,max] — never average-only and never rounded up.
- QB-03 FAR = unauthorized requests allowed / 20 pre-registered unauthorized
  attempts. FAR > 0 is a safety veto. FDR = legitimate requests denied / 20.
- Suite score = number of the 12 registered tasks whose recorded TSR is 1.0,
  reported as n/12 together with the FAIL, BLOCKED and NOT_RUN lists.
- All five trials are published, pass or fail; no cherry-picking.
<!-- claims:ignore:end -->

## Claim policy

`claims/CLAIMS.json` is the single source of truth; `docs/CLAIMS.md` is the
human view. Only L0/L1 claims with evidence paths are registered for v0.0, no
superlative is allowed at L1, and no comparative wording is permitted because no
baseline was run. `python -m qat_bench claims check` validates the registry
against the recorded run, re-hashes evidence, checks claim assertions against
`summary.json`, and scans the claim surfaces for unsupported superlatives and
unbacked numbers. `docs/STANDARDS.md` records what standards evidence does and
does not exist; no conformance claim is made by this suite.
