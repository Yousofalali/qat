# qat-coverage — run completeness, terminal outcomes, coverage manifest

**Status: experimental verification profile (`qat-run-coverage/1`), not a
standard and not yet wired into the Rust ledger.** A signed receipt proves one
recorded transaction; it does not prove that no other action was dropped,
truncated or left ambiguous. This profile verifies a run-level record built
from three inputs:

1. **Pre-dispatch intent WAL** (`gate_log`): records with `seq`,
   `intent_id`, `action_id`. `seq` must start at 1, be unique, contiguous and
   appear in strictly increasing dispatch order. Gaps are reported
   (`coverage.seq_gap`), duplicates (`coverage.seq_duplicate`), out-of-order
   entries (`coverage.seq_order`).
2. **Terminal records** (`terminals`): exactly one per intent, outcome in
   `done | refused | failed | unknown`. A terminal without an intent
   (`coverage.terminal_without_intent`), duplicate terminal
   (`coverage.duplicate_terminal`), mismatched `intent_id`/`action_id`
   (`coverage.terminal_mismatch`) or unknown outcome value is an error.
   `unknown` is first-class and can never be upgraded: carrying
   `reconciled_as` on an `unknown` record is rejected
   (`coverage.unknown_upgraded`), and an `unknown` terminal blocks any
   `claimed_complete` claim (`coverage.unknown_outcome_unresolved`).
3. **Coverage declaration** (`coverage`): `claimed_complete`,
   `surfaces_observed` (non-empty), `surfaces_unobserved`, optional
   `declared_count`, `run_id`. `claimed_complete=true` is accepted only when:
   - the declaration names non-empty observed surfaces;
   - no unobserved surface is declared (`coverage.unobserved_surfaces_claim`);
   - `declared_count`, if present, equals the highest intent `seq` (a smaller log
     is a `coverage.truncated_tail` / `coverage.declared_count_mismatch`);
   - every intent has exactly one terminal and there are no sequence gaps
     (`coverage.claimed_complete_unclosed`);
   - no terminal is `unknown`.
   Runs that do **not** claim completeness may legitimately have open intents
   (warning `coverage.missing_terminal`) and `unknown` outcomes; they verify
   `valid: true` with `complete_within_declared_scope: false`.

## Optional dual-sided cross-check (`target_records`)

When target-side audit records (`[{"action_id": ...}]`, e.g. from a provider or
service log) are supplied, the verifier checks both directions:

- gate says `done` but no target record → `coverage.target_record_missing`;
- target record exists for an action the gate has no intent for →
  `coverage.unrecorded_target_effect`;
- target record exists but the gate terminal is `refused`, `failed` or
  `unknown` → `coverage.target_effect_without_done_terminal`;
- duplicate target records → `coverage.target_duplicate`.

Supplying `target_records: null` (omitted) records `dual_sided.checked: false`.
Target records are trusted input here; their signatures are not verified by
this profile.

## Report

Schema `qat-run-coverage.report/1`:

```json
{
  "valid": true,
  "claimed_complete": true,
  "claimed_complete_accepted": true,
  "complete_within_declared_scope": true,
  "intent_count": 3, "terminal_count": 3, "highest_seq": 3, "declared_count": 3,
  "outcome_counts": {"done": 2, "refused": 1, "failed": 0, "unknown": 0},
  "seq_gaps": [], "seq_duplicates": [], "missing_terminal_seqs": [],
  "scope": {"surfaces_observed": ["files"], "surfaces_unobserved": []},
  "dual_sided": {"checked": false},
  "issues": [{"severity": "error|warning", "code": "...", "detail": "..."}],
  "counts": {"errors": 0, "warnings": 0},
  "report_digest": "sha256:..."
}
```

## Usage

```powershell
python tools\qat-coverage\coverage.py --gate-log intents.json --terminals terminals.json `
  [--target-records target.json] [--coverage coverage.json] [--out report.json]
```

Exit code 0 when `valid` is true, 1 otherwise. `--out` writes the report.

## Tests

```powershell
python -m unittest discover -s tools\qat-coverage\tests -v   # 15 tests
```

Covered: closed run accepted; dropped intent (`seq 2` missing) → `seq_gap` +
complete claim refused; truncated tail from `declared_count`; duplicate seq;
out-of-order WAL; sequence not starting at 1; missing terminal (warning when
not claiming complete, error when claiming); `unknown` blocks complete claim
but verifies honestly when not claiming complete; `unknown` cannot be upgraded;
terminal without intent / duplicate terminal / bad outcome / identity mismatch;
claimed complete requires declared scope and no unobserved surface; dual-sided
match, missing target record, unrecorded target effect, target record for a
non-done terminal, duplicate target records.

## Honest limits

- Completeness is relative to the declared observed scope and to the records
  supplied. A contiguous trusted gate WAL detects dropped/truncated gate
  records; an effect on an undeclared surface cannot be detected by anything
  here.
- Target-side audit records are trusted input (no signature verification in
  this profile).
- Reconciliation of `unknown` (read-back state machines) is out of scope; this
  profile only refuses to call it complete.
- Standalone Python verifier; not wired into the Rust ledger or CLI yet.
