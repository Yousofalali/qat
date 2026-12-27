# QAT Aegis composition — pack-hunt policy over multiple transactions

**Status:** in tree, tested preview (11 tests) · 2026-12-27 · **not a signed proof yet**  
**Command:** `qat aegis compose --policy <compose-policy.json> --out <report.json> <bundle>...`

A single Aegis receipt answers: *what did this one action change, and was it allowed?* Composition answers the next question:

> **What happens when several agents, sessions or transactions each do something acceptable, and together they cross a line?**

That is the "pack hunt" shape: split a goal into small steps across agents or tools so no step looks harmful. A per-transaction gate cannot see it. `qat aegis compose` verifies a set of bundles, aggregates the effects of **committed** transactions, and applies one policy to the union.

## What it does

1. Loads one or more `.aegis.json` bundles in the order given.
2. Verifies each bundle with `verify_bundle` in self-consistent mode (the report includes each verification report and the full input bundle).
3. Counts only transactions that are **both verified and `committed`**. Blocked, rolled-back, dry-run, failed, and invalid inputs are listed but contribute no effects.
4. Aggregates effects: creations, modifications, deletions, byte counts, actors, workspace labels, unique paths and duplicate paths.
5. Applies a `ComposePolicy`, which contains:
   - a normal Aegis **effect policy** to the aggregate (path allow/deny, delete permission, cumulative `max_files_changed` and `max_bytes_changed`);
   - optional actor allowlist, max committed transactions, invalid-input refusal, duplicate-path refusal and case-folding override.
6. Emits a deterministic report (`qat-aegis.composition/1`) with an `allow`/`block` verdict and exact reason strings. Exit 0 on allow, 2 on block.

## Example

Two committed transactions from two agents (or the same agent) touching `docs/new.md` and `src/lib.rs`:

```powershell
qat aegis compose --out composed.json `
  examples/aegis-demo/allowed.aegis.json `
  examples/aegis-demo/allowed.aegis.json
```

```text
QAT AEGIS · COMPOSITION REPORT
policy     qat-aegis/composition-default (b1eb5d3824e65900)
inputs     2 · counted 2 · ignored 0
actors     qat-demo
effects    4 total · 2 unique paths · 2 created, 2 modified, 0 deleted · 156 B
duplicates docs/new.md, src/lib.rs
  [ok] committed  examples/aegis-demo/allowed.aegis.json · 588d0083… · 2 effect(s) · 78 B
  [ok] committed  examples/aegis-demo/allowed.aegis.json · 588d0083… · 2 effect(s) · 78 B
outcome    ALLOW
```

Add a policy that blocks duplicates or cumulative overruns:

```json
{
  "schema": "qat-aegis.compose-policy/1",
  "id": "pack-hunt-example",
  "effect_policy": {
    "schema": "qat-aegis.policy/1",
    "id": "aggregate-writes",
    "allow_write": ["docs/**", "src/**"],
    "allow_delete": false,
    "max_files_changed": 3,
    "max_bytes_changed": 4096,
    "allow_process_create": false
  },
  "allowed_actors": ["agent-a", "agent-b"],
  "max_transactions": 2,
  "require_valid_inputs": true,
  "reject_duplicate_paths": true
}
```

The same two committed bundles now produce `BLOCK` with `duplicate_effect_path` and/or `max_files_changed_exceeded` depending on the limits.

A blocked or rolled-back bundle is valid input but is **not counted**:

```powershell
qat aegis compose examples/aegis-demo/blocked.aegis.json examples/aegis-demo/allowed.aegis.json
# inputs 2 · counted 1 · ignored 1
# outcome ALLOW (only the committed bundle contributes)
```

## Reason vocabulary

- Standard effect-policy reasons from `evaluate_effects_with_case`: `denied_path`, `write_not_allowed`, `delete_not_allowed`, `max_files_changed_exceeded`, `max_bytes_changed_exceeded` (plus execution reasons, which do not fire for the synthetic aggregate).
- Composition reasons: `input_bundle_invalid`, `too_many_transactions`, `actor_not_allowed:<actor>`, `duplicate_effect_path`, `aggregate_bytes_overflow`.

Reasons are deterministic: effect-policy reasons first, then sorted unique composition reasons.

## What this is not

- **Not a signed ledger proof.** The report embeds the input bundles and verification reports, so it is self-contained and recomputable from the JSON, but it is **not** anchored in a Sijill proof yet. Do not present it as an immutable receipt. Signing/anchoring is the next step.
- **Not an enforcement mechanism.** It analyzes receipts after the fact. To prevent pack hunts, a gateway or harness must call the same aggregate policy **before** dispatching the composed action, or require an Oracle decision when the composed effect exceeds the per-step policy.
- **Not a solver for semantic composition.** It does not understand that two different files implement one exploit, or that three messages together constitute a transfer. It aggregates paths and counts; higher-level effect adapters and composition semantics are roadmap work.
- **Only committed transactions count.** Dry-run, blocked, rolled-back, failed and invalid inputs are listed with `counted: false` and a reason. If you need to analyze planned effects, use a separate mode when one exists.
- **Self-consistent input verification.** Each embedded bundle is verified without an out-of-band key pin, so a compromised signer is not detected by identity. Pin keys out of band when that matters.
- **No lineage field yet.** Actors and workspace labels are free-form receipt fields; there is no signed session/parent-transaction graph in v0. Cross-session links are planned.
- **Case folding:** if `case_insensitive` is absent, matching is case-insensitive only when every counted input used a `windows*` backend; otherwise it is case-sensitive. Set it explicitly if you need deterministic cross-platform policy.
- **Availability scope:** only committed transactions from valid bundles under the supplied policy. A bundle with a valid proof but a compromised recorder can still lie about effects (the same trusted-recorder limit as Aegis).

## Policy and report schemas

- `qat-aegis.compose-policy/1` — fields shown above; unknown fields are refused; `effect_policy` is validated with the normal Aegis policy validator.
- `qat-aegis.composition/1` — fields: `schema`, `created_at_us`, `policy`, `policy_hash`, `inputs[]` (label, bundle hash, receipt id, key, validity/verification, outcome, commit status, actor, workspace, counted/reason, effect count, bytes, verification report, embedded bundle), `aggregate` (transactions, actors, workspaces, effects, bytes, created/modified/deleted, unique paths, duplicate paths), `decision` (`outcome`, `reasons`).
- Policy hash domain: `qat-aegis/compose-policy/v1`; bundle reference hash domain: `qat-aegis/bundle-ref/v1`.

## Tests

`crates/qat-aegis/tests/compose.rs` — 11 tests covering:

- two committed transactions aggregate to 4 effects / 156 B / duplicate paths and allow under defaults;
- duplicate paths become blocking with `reject_duplicate_paths`;
- `max_transactions` counts committed inputs;
- actor allowlist blocks disallowed committed actors;
- cumulative bytes and per-path policy apply to the union;
- blocked bundle is valid but not counted;
- invalid bundle is never counted and blocks by default (`require_valid_inputs`);
- invalid input with `require_valid_inputs: false` remains uncounted;
- empty composition is refused; unknown policy fields are refused; policy hash is stable and changes with policy.

Run:

```bash
cargo test -p qat-aegis --test compose
```

## Next (in order)

1. **Sign and anchor the composition report**: content id, a Sijill ledger node, optional anchor/witness; add `qat aegis verify-composition` recomputing from the embedded bundles.
2. **Live pre-action composition**: gateway/harness asks the composition policy before dispatch; aggregated budgets and duplicate detection block or route to Oracle.
3. **Lineage**: signed parent/session/agent identity in receipts; causal DAG across transactions and workspaces.
4. **Pack-hunt scenarios** in AEGIS-Bench and Probe: canary effects split across agents/tools; test that the composed policy and Oracle escalation fire.
5. **Effect adapters** beyond files: network, process, messages, payments, computer use — same aggregate policy over typed effects.
6. **Independent implementation** of the composition policy in the Lens/JS verifier, with cross-language vectors.

This is a real capability, and it is deliberately one layer: it makes the aggregate question askable and reproducible today; it does not pretend to be the whole solution.
