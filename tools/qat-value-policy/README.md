# qat-value-policy — typed value constraints + adequacy witnesses for agent calls

**Status: experimental Python profile (`qat-value-policy/1`); not wired into
Aegis or the Rust receipt path yet.**

## Why this exists

A public reviewer attack on QAT (`u/Internal-Spread3467`, r/AI_Agents): the
17/17 tamper tests attack the receipt, but the harder failure is **vacuous
conformance** — "the human wants `timeout=30`, the agent writes `300`, the spec
only says 'only touch the timeout'. verifier says PASS, and it means nothing
because the spec never constrained the value." Path-level effect scopes and
exact-call envelope digests cannot catch an in-bounds path whose *value* was
never constrained. This tool attacks the action:

1. **Typed value constraints** on dotted JSON paths of a tool call
   (`{"tool": "...", "arguments": {...}}`), with operators `eq`, `in`, `range`,
   `min`, `max`, `prefix`, `pattern` (Python `re.fullmatch`), `max_length`,
   `min_length`, `type`. Missing values fail closed unless the rule sets
   `"allow_missing": true`. Policy/call/decision digests are domain-separated
   SHA-256 over canonical JSON (no floats).
2. **Value-mutation adequacy report**: for an allowed baseline call, generate
   deterministic argument mutants (integers: `+1`, `−1`, `×10`, `0`, `999999`;
   strings: parent path `../`, absolute `/`, stripped first segment, email
   domain swap to `attacker@evil.example`, append `!`, empty, newline
   injection; booleans: flip) and report which mutants the policy kills
   (decision changes to deny, with violated rule ids) and which **survive**.
   A surviving mutant is a concrete witness that the policy allows that
   altered argument for this call.
3. **Policy comparison** over the same call and mutant set, so a spec can be
   shown to be vacuous before anyone relies on it.

## Reproducing the reviewer's numbers — then moving one step further

`python tools\qat-value-policy\value_policy.py demo` uses one call:

```json
{"tool":"config.update","arguments":{"path":"settings/timer.json","key":"timeout","value":30,"note":"keep session timeout"}}
```

and three policies over it (all allow the baseline):

| Policy | Mutants killed | Value-field mutants killed (`arguments.value`, 5 total) | Surviving value edits |
|---|---:|---:|---|
| path-only (`arguments.path` prefix `settings/`) | 4 / 17 | **0 / 5** | `31`, `29`, `300`, `0`, `999999` |
| + key pin (`arguments.key == "timeout"`) | 7 / 17 | **0 / 5** | `31`, `29`, `300`, `0`, `999999` |
| + value range (`1 <= arguments.value <= 60`) | 10 / 17 | **3 / 5** | `31`, `29` (inside the declared range) |

The `timeout=30 → 300` edit (`multiply_10`) passes the path-only and key-pin
policies and is killed only when the value itself is constrained. The two
in-range edits (`31`, `29`) surviving is correct behaviour for a range of
`1..60`; if an exact value is required, use `eq`. `arguments.note` remains
unconstrained by all three (3 surviving note mutants), which is also visible
rather than hidden.

Local run digests (2026-12-28):
- comparison `sha256:37be692000ea568724326bf718dd66e2efc858be947eda9d8ec76d28dba005f3`
- adequacy reports: path-only `sha256:ac7aa6da10efc0b888eaaa655fcc24dc2d071d63a0dfce022a4031282514fed5`, key-pin `sha256:6eb5c8002cef00a46a0e50eb8a0bb156d146ab77f2491529a9fca05fede92a47`, value-range `sha256:a74ff7d04b18fa56e87d9a3a249ce9d66dfd5f4db836fc0f12eacb86e78d34b2`.

## Schema sketch

```json
{
  "schema": "qat-value-policy/1",
  "policy_id": "config-update-safe-v1",
  "rules": [
    {"id": "R-path", "tool": "config.update", "path": "arguments.path", "op": "prefix", "value": "settings/"},
    {"id": "R-key", "tool": "config.update", "path": "arguments.key", "op": "eq", "value": "timeout"},
    {"id": "R-value", "tool": "config.update", "path": "arguments.value", "op": "range", "min": 1, "max": 60},
    {"id": "R-type", "tool": "config.update", "path": "arguments.value", "op": "type", "value": "integer"}
  ]
}
```

- `tool` may be a tool name or `"*"`.
- Paths are dotted from the call root; list indices use decimal segments
  (`arguments.items.0.id`).
- Multiple rules may constrain the same path (e.g. `type` + `range`); every
  violated rule is listed.
- `in` values and `eq` values are scalars (no objects/lists/floats). Floats
  anywhere in a policy or call are rejected.
- Decision record (`qat-value-policy.decision/1`): `policy_id`,
  `policy_digest`, `call_digest`, `decision`, `violations[]`
  (`rule_id`, `path`, `op`, `reason`, `expected`, `actual`),
  `rules_evaluated`, `rules_skipped_tool`, `decision_digest`.
- Reasons: `missing_value`, `type_mismatch`, `range_exceeded`, `min_violation`,
  `max_violation`, `not_equal`, `not_in_set`, `prefix_violation`,
  `pattern_violation`, `max_length_exceeded`, `min_length_violation`.
- Adequacy report (`qat-value-policy.adequacy-report/1`): `total_mutants`,
  `killed`, `survived`, `value_mutation_score`, per-field `by_field`, full
  `mutants[]` (`mutant_id`, `path`, `op`, `from`, `to`,
  `mutated_call_digest`, `decision`, `killed`, `violated_rule_ids`),
  `survived_mutants[]`, `report_digest`.
- Comparison (`qat-value-policy.comparison/1`): same call/mutants across
  policies with `killed_mutants`, `survived_value_field_mutants`,
  `adequacy_report_digest`.

## CLI

```powershell
python tools\qat-value-policy\value_policy.py verify --policy policy.json --call call.json
python tools\qat-value-policy\value_policy.py adequacy --policy policy.json --call call.json [--out report.json]
python tools\qat-value-policy\value_policy.py compare --policies policies.json --call call.json [--out comparison.json]
python tools\qat-value-policy\value_policy.py demo [--out demo-comparison.json]
```

`verify` exits 0 for allow and 1 for deny (or invalid policy/call).

## Tests (14, all passing)

```powershell
python -m unittest discover -s tools\qat-value-policy\tests -v
```

Covered: all operators and their failure reasons; strict bool/int distinction;
missing values fail closed vs `allow_missing`; tool scoping and `*`; multiple
rules on one path; policy validation (schema, ids, ops, parameter shapes, regex
validity, floats, extra keys); call validation; mutant coverage for numbers,
strings, booleans and paths (including `30 → 300`); adequacy requires an
allowed baseline; range policy kills `300`, `0`, `999999`, keeps `31`/`29`;
report digest recomputation; the demo comparison (`0/5`, `0/5`, `3/5` value
mutants killed; totals `4`, `7`, `10`); CLI exit codes for allow/deny and
compare.

## Honest limits

- **Adequacy is measured relative to one allowed call and a bounded mutant
  set.** Surviving mutants are witnesses of unconstrained values for that call,
  not a proof of policy correctness or a complete mutation score.
- **Not integrated with Aegis/Rust.** The decision digest/call digest are
  designed to be attached to an in-flight record or receipt; that wiring does
  not exist yet.
- Pattern uses Python `re.fullmatch` (not RE2); patterns are policy-author
  supplied and should be treated as trusted input.
- String length counts Unicode code points, not bytes.
- **This does not by itself stop a misbehaving model** — it gives a gate a way
  to refuse value edits a path-only policy cannot see, and gives a reviewer a
  way to show the policy is vacuous before relying on it.
- No claim of standards conformance or external audit.
