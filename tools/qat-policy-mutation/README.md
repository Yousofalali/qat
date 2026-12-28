# qat-policy-mutation — policy-adequacy mutation reporter for Aegis

**Status: experimental Python measurement tool.** It answers one question a
reviewer asked of QAT: *for the policy that produced a recorded receipt, which
policy changes would the observed evidence have caught, and which would have
survived unnoticed?*

It does **not** prove a policy is correct or complete. A surviving mutant means
the observed transaction(s) cannot distinguish the original policy from that
mutant — the boundary was not exercised.

## What it does

1. **Faithful decision port.** Re-implements `qat-aegis`'s glob matcher
   (`crates/qat-aegis/src/glob.rs`) and
   `evaluate_effects_with_case` (`crates/qat-aegis/src/receipt.rs`) in Python,
   plus `canonical_json` / `qat-aegis/policy/v1` policy hashing.
   Cross-checked against the repository's two demo bundles:
   - `examples/aegis-demo/allowed.aegis.json` → recomputed policy hash
     `81c848d6…13abbf` equals recorded `receipt.policy_hash`; decision
     `allow []` equals recorded decision; both effect verdicts match.
   - `examples/aegis-demo/blocked.aegis.json` → same policy hash; decision
     `block ["write_not_allowed"]` equals recorded decision.
2. **Typed bounded mutation.** Generates mutants over:
   - numeric limits: `max_files_changed`, `max_bytes_changed`,
     `max_workspace_files`, `max_workspace_bytes`, `preview_bytes`
     (±1, 0, double, observed boundary / observed−1 / observed+1, max safe
     integer / contract maximum);
   - booleans: `allow_delete`, `allow_process_create`, `capture_previews`,
     `commit_only_on_success` (flip);
   - glob lists: `allow_write` (drop each, clear, widen to `**`,
     replace-each-with-`**`), `deny_write` (drop each, clear, append `**`),
     `copy_excludes` (drop each, clear, append `**`);
   - metadata: `id` (replace suffix).
   Mutants failing the Rust-equivalent policy validation (e.g.
   `max_files_changed = 0`, `preview_bytes > 65536`) are reported as
   `valid: false`, `kill_kind: "validation_rejected"`.
3. **Kill/survival per mutant.** The oracle is the pair
   `(decision.outcome, decision.reasons)` over one or more transactions
   (a `qat-aegis.transaction/1` object, a receipt, or a full bundle). A mutant
   is killed if the oracle changes on **any** transaction; otherwise it
   survives.
4. **Honest scope split.** Only `allow_write`, `deny_write`, `allow_delete`,
   `max_files_changed`, `max_bytes_changed`, `commit_only_on_success` feed
   `evaluate_effects`. Mutants of the other fields cannot be killed by the
   decision oracle by construction; they are reported separately as
   `equivalence: "outside_decision_oracle"` with what actually observes them
   (process-confinement gate, receipt preview capture, workspace snapshot
   pre-flight, or label-only). They are not counted against the decision
   mutation score.

## Usage

```powershell
python tools\qat-policy-mutation\policy_mutation.py `
  --transaction examples\aegis-demo\allowed.aegis.json `
  --transaction examples\aegis-demo\blocked.aegis.json `
  --case-sensitive --out report.json --summary
```

`--policy` may point to a standalone policy JSON; if omitted the policy embedded
in the first receipt/bundle is used. `--case-sensitive` uses POSIX glob
semantics; the default is Windows-style case-insensitive globs (matching
`cfg!(windows)` on the authoring host, exactly as `evaluate_effects` does).

Output schema `qat-aegis.policy-mutation-report/1` contains: `policy.digest`,
`transactions[]` digests/outcomes, `original`, `summary` (counts by field,
`decision_mutation_score` = killed / valid decision-relevant mutants),
`surviving_decision_mutants[]`, `mutants[]` with `mutant_id`, `field`,
`operation`, `from`, `to`, `valid`, `validation_errors`, `decision_relevant`,
`original_outcome`, `mutant_outcome`, `mutant_reasons`, `killed`,
`kill_kind`, `surviving`, `equivalence`, `mutant_policy_hash`, `report_digest`.

## Measured on the repository demo bundles (2026-12-28, `--case-sensitive`)

| Evidence | Mutants | Valid | Invalid | Decision-relevant valid | Killed | Survived | Score |
|---|---:|---:|---:|---:|---:|---:|---:|
| allowed only | 72 | 69 | 3 | 37 | 7 | 30 | 0.1892 |
| allowed + blocked | 72 | 69 | 3 | 37 | 9 | 28 | 0.2432 |

The two demo transactions kill only about a quarter of the decision-relevant
mutants: e.g. 13 of 14 `deny_write` mutants survive (the demos never exercise
a denied path; only appending `**` changes the decision), `allow_delete` flip survives, and most numeric
boundary relaxations survive because the demo changed 78 bytes in 2 files
against limits of 2 MiB / 64 files. That is the intended finding — the demo
receipts prove the happy-path plumbing, not policy adequacy — and it is now
measurable and reportable instead of asserted. Full report digest for the
two-fixture run: `sha256:3c03f06dafd698a7f3ca1a011c2bd1bad2c46ab989a8415de4b9b95ecc3c2195`.

## Tests

```powershell
python -m unittest discover -s tools\qat-policy-mutation\tests -v   # 28 tests
```

Includes glob parity vectors, fixture hash/decision parity, rule boundaries
(strict `>` on byte/file limits, deny precedence, delete, timeout/nonzero,
reason ordering), validation errors, mutant counts, single- vs multi-transaction
kill (the `allow_delete` flip survives on the allowed bundle alone and is
killed once the blocked-delete transaction is added), non-decision field
classification, and the CLI on both bundles.

## Limits

- Single oracle: recorded decision + reason list. It does not re-run the
  sandbox, inspect previews, or check receipt authenticity/signatures.
- Mutation operators are a bounded hand-written set, not exhaustive.
- `case_insensitive` default matches the Windows authoring host; pass
  `--case-sensitive` (or rely on recorded confinement backend) when comparing
  bundles produced on Linux.
- Not wired into `qat aegis verify`/`qat aegis run`; standalone tool only.
