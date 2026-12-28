# qat-scale-fuzz — scale benchmarks + deterministic fuzz harness

**Status: experimental evidence harness for the Python v3.1-dev prototype
tools.** Not a benchmark of the Rust QAT core and not a comparative performance
claim.

## Commands

```powershell
python tools\qat-scale-fuzz\scale_fuzz.py bench --out scale-report.json
python tools\qat-scale-fuzz\scale_fuzz.py fuzz --out fuzz-report.json --seed 20261228 --samples 1000
```

### `bench` (schema `qat-scale-evidence/1`)

- `policy_mutation.evaluate` at n = 10,000 and 100,000 transactions (single
  policy, default Aegis policy, one modified `src/lib.rs` effect, exit 0),
  warm-up excluded.
- `coverage.verify_run_coverage` at n = 10,000, 100,000 and 1,000,000 intents
  with matching terminals and a complete declared scope (2n records).

Measured locally on 2026-12-28 (single process, this workstation):

| Benchmark | n | seconds | ops/s |
|---|---:|---:|---:|
| `policy_mutation.evaluate` | 10,000 | 1.6109 | 6,207.7 |
| `policy_mutation.evaluate` | 100,000 | 16.0329 | 6,237.2 |
| `coverage.verify_run_coverage` | 10,000 | 0.0106 | 942,480 |
| `coverage.verify_run_coverage` | 100,000 | 0.1186 | 843,190 |
| `coverage.verify_run_coverage` | 1,000,000 | 1.4612 | 684,379 |

Report digest `sha256:c2f20946ca9bccc0c8132e15da752b1625da79009d43407b1c7bba8d7642900d`.
Interpretation: the pure-Python policy-evaluation port processes ~6.2k
transactions/s (≈160 µs each); the coverage verifier handles 1,000,000
intents+terminals in ~1.5 s with the observed linear scaling. These are
prototype numbers; the Rust core has its own benchmark evidence.

### `fuzz` (schema `qat-fuzz-report/1`)

Seeded deterministic mutation harness (Python `random.Random`, seed 20261228)
across seven targets: `jcs_strict`, `jws_decode`, `dpop_verify`, `wag_validate`,
`delegation_verify`, `policy_mutation`, `coverage_verify`. Token targets run two
modes: raw character mutation and structured JSON-field mutation re-signed with
a valid key so semantic validators are exercised. A "rejection" is an expected
`ValueError`/`AuthorityError`; a "crash" is any exception outside the target's
declared rejection types and makes `valid: false`.

Local run (1,000 samples per target, 7,000 total): **0 crashes**, 7,000 executed
in ~41 s. Expected rejections: `jcs_strict` 813, `jws_decode` 921,
`dpop_verify` 967, `wag_validate` 933, `delegation_verify` 975,
`policy_mutation` 978; `coverage_verify` is total by design (it returns a
report for malformed records rather than raising). Report digest
`sha256:2f7d60fcde8b81ef065e58a661a7c08297c68d92fd501ad39559905d386516e4`.

The first trial run (200 samples per target) found real robustness bugs, fixed
in this PR and now covered by regression tests:

1. `policy_mutation.generate_mutation_report` assumed already-normalized
   transactions and crashed on malformed raw effect fields; it now normalizes
   inputs and raises `ValueError` for bad transactions.
2. `coverage.verify_run_coverage` materialized every missing sequence number,
   so a single huge `seq` or `declared_count` caused `OverflowError`/memory
   exhaustion. Gaps are now counted with `seq_gap_count` and only the first
   1,000 values are enumerated (`seq_gaps`); the issue text reports the full
   count and notes truncation.
## Limits

- These are Python-prototype throughput numbers on one host; no Rust core
  benchmark, no comparison to other projects, no claim of production readiness.
- Fuzzing is seeded and mutation-based, not coverage-guided and not a substitute
  for `cargo-fuzz` on Rust parsers.
- The fuzz harness accepts only the documented rejection types per target and
  prints up to five crash examples per target for reproduction with the same
  seed.
- `coverage.verify_run_coverage` returns invalid reports for malformed
  structured inputs by design; "accepted" for that target means "returned a
  report without crashing".
