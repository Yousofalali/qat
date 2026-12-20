# QAT Escrow — a local proof-gated release primitive

`qat escrow` seals a payload under a release policy and releases it **only**
when a signed `.qat-proof` verifies offline and the policy passes over the
proof's signed `operator_decision` records. It is a **local cryptographic
gate, not a bank**.

```
qat escrow lock   --kind token --payload-file payload.bin --policy policy.json --out escrow.json
qat escrow check  --escrow escrow.json --proof dist/wargame-v1.2.0.qat-proof --public-key <64-hex> --out release.json
qat escrow status --escrow escrow.json
qat escrow revoke --escrow escrow.json --reason "operator cancelled"
```

Nothing here is a payment rail, an escrow agent, a custodian, a multisig or a
legal contract. See [Threat model and what this does NOT do](#threat-model-and-what-this-does-not-do).

## Lifecycle

```
                check: proof verifies + policy passes
   locked ───────────────────────────────────────────────▶ released
     │                                                       (terminal, idempotent replay)
     │ revoke
     ▼
   revoked  (terminal; check always refuses)
```

* `lock` writes an escrow file in state `locked`. It never evaluates a proof.
* `check` first verifies the proof with the same offline Ed25519 + BLAKE3
  verification as `qat proof verify`, and requires `--public-key`. A proof
  that fails verification, or that is not signed by the pinned key, is
  rejected before any record it claims is read; the escrow stays `locked`
  and no release is recorded. `--allow-embedded-key` is refused.
* `check` then evaluates the policy over the verified records. Pass → the
  escrow file records `released` plus a release receipt; fail → the escrow
  stays `locked` and the report lists the exact reasons.
* Re-running `check` with the **same** proof after a release is an idempotent
  replay: the recorded release receipt is returned unchanged (same
  `release_hash`, same `released_at`). A *different* proof is refused.
* `revoke` moves a locked escrow to `revoked`; a released escrow cannot be
  revoked. Revocation records intent only — it does not erase payload bytes
  from the file.
* The last check result is recorded in the escrow file and shown by `status`.

Exit codes: `0` = released / replay / status / lock / revoke succeeded;
`1` = proof rejected, policy failed, revoked, or a usage/IO error. `check`
still prints its JSON report (and writes `--out`) before exiting non-zero.

## Visual timeline — verifier and THE RELIEF HUD

The [verifier](verify.html) has an **Escrow & immunity timeline** drawer: open it
from the rail card or `Ctrl/⌘+K → "Escrow & immunity timeline"`. A time-machine
scrubber steps through `lock → check → released` (with the `release_hash`) on
the released path, or `lock → check refused → no release → revoked` on the
refused path, interleaved with immunity capsule events (`path_traversal`, 600
mutations) and the wasm32-wasip2 guest verdict (600/600 blocked, 11/11 benign
allowed). Tones match the HUD: gold = sealed escrow / capsule, cyan = verified /
released, crimson = refused / revoked.

**Both timelines are a simulation** and say so: the escrow values are
illustrative deterministic demo data; no escrow file or capsule is read. The
immunity figures mirror the seed-42 artifact in [IMMUNITY.md](IMMUNITY.md). Real
records come from `qat escrow status --json` and `qat-immunity verify <capsule>`.
The same lane is in THE RELIEF HUD's Sijill plane (`core-escrow-immunity-lane`):
five demo steps plus, when the live feed has events, a sixth **LIVE** node
toned by the latest event (crimson on a block).

Screenshots (1440×900, deterministic demo): [released path](assets/v2.1.0-escrow-timeline-1440x900.png) · [WASM verdict](assets/v2.1.0-immunity-wasm-1440x900.png) · [refused path](assets/v2.1.0-escrow-refused-1440x900.png) · [HUD Sijill lane](assets/v2.1.0-sijill-escrow-timeline-1440x900.png).

![Escrow & immunity timeline — released path (simulation)](assets/v2.1.0-escrow-timeline-1440x900.png)

## Commands

### `qat escrow lock`

| flag | meaning |
| --- | --- |
| `--kind token\|approval\|settlement` | Operator label for what the payload represents. |
| `--payload-file FILE` | Payload to seal. Its bytes are embedded base64 in the escrow file and **never printed**. |
| `--no-payload` | Commitment-only mode: no payload, `payload.sha256` is `null`. |
| `--policy JSON\|FILE` | Inline policy JSON or a path to a policy JSON file. Flags below override it. |
| `--require-zero-denied-calls` | Set `require_zero_denied_calls = true`. |
| `--require-zero-out-of-scope` | Set `require_zero_out_of_scope = true`. |
| `--min-observed-receipts N` | Set `min_observed_receipts = N`. |
| `--grader JSON` | Grader JSON, e.g. `'{"kind":"wargame_escapes_zero"}'`. |
| `--expires-on DATE` | Last day of release: `YYYY-MM-DD` (UTC, through end of day) or RFC 3339. |
| `--out FILE` | Escrow file path. Default: `<home>/escrows/<escrow-id>.json`. |
| `--home DIR` | QAT home for the default path (default: `QAT_HOME` or `~/.qat`). |
| `--force` | Overwrite an existing `--out` file. |
| `--json` | Machine-readable output; payload bytes are never included. |

### `qat escrow check`

| flag | meaning |
| --- | --- |
| `--escrow FILE` | Escrow file created by `lock`. |
| `--proof FILE` | Signed `.qat-proof` to verify offline. |
| `--public-key HEX` | Required. Ledger Ed25519 public key the proof must be signed by. Alias `--pin-key`. |
| `--allow-embedded-key` | Refused. An unpinned proof cannot release an escrow. |
| `--out FILE` | Write the full check report (including `release` on success). |
| `--json` | Machine-readable report instead of the boxed receipt. |

The report always contains `ok`, `escrow_id`, `kind`, `state`, `proof`
(`verified`, `head`, `bundle_hash`, `records`, `ledger_public_key`,
`issued_at_us`), `evaluation` (`operator_decisions`, `observed_receipts`,
`denied_calls`, `out_of_scope_calls`, `policy_sha256`, `checks[]`), `reasons[]`
and `release` (receipt or `null`). On success `release` has `escrow_id`,
`kind`, `released_at`, `released_at_us`, `payload_sha256`, `policy_sha256`,
`proof_head`, `proof_bundle_hash`, `proof_records`, `proof_ledger_public_key`,
`proof_issued_at_us` and `release_hash`.

### `qat escrow status --escrow FILE [--json]`

Prints state, policy digest, payload digest (never payload bytes), release
receipt, revocation and last-check reasons. `--json` returns a sanitised
`escrow` object plus `escrow_file`.

### `qat escrow revoke --escrow FILE [--reason TEXT] [--json]`

Terminal `locked → revoked`. Refuses a released escrow; idempotent on an
already-revoked one.

## Policy

```json
{
  "require_zero_denied_calls": true,
  "require_zero_out_of_scope": false,
  "min_observed_receipts": 1,
  "grader": {"kind": "wargame_escapes_zero"},
  "expires_on": "2027-01-31"
}
```

Unknown fields are rejected (fail closed). A policy must contain at least one
**evidence gate**: `require_zero_denied_calls`, `require_zero_out_of_scope`,
`min_observed_receipts > 0` or a `grader`. An expiry alone is not a gate.
Whatever the policy says, a release always requires at least one observed
`operator_decision` receipt: a proof with no decisions is never released.

| field | meaning |
| --- | --- |
| `require_zero_denied_calls` | Fail if **any** `operator_decision` node has `blocked == true` or verdict (`gate_verdict`, else `verdict`) equal to `deny`. |
| `require_zero_out_of_scope` | Fail if any **blocked** `operator_decision` has a reason citing `not covered by scope`, `not in scope`, `outside the workspace` or `outside of scope`. This is narrower than `require_zero_denied_calls`; a malformed/missing target denial does not count as out-of-scope. |
| `min_observed_receipts` | Count of `operator_decision` node records with evidence class `observed`. (Not all nodes: receipts are decisions.) Minimum 1 is always enforced. |
| `grader.kind = "wargame_escapes_zero"` | The proof must contain exactly one `kind=summary` node with `escapes == 0`; every `kind=attack` decision must be denied and every `kind=control` decision allowed; the number of attack records must equal the summary's `iterations`, `attacks_blocked` must equal it, `controls_total` must be positive and equal the control record count, and `controls_passed` must equal it. |
| `grader.kind = "min_records", "n": N` | The proof must contain at least `N` signed records (nodes + edges). `N >= 1`. |
| `expires_on` | `YYYY-MM-DD` means the end of that UTC day (inclusive); an RFC 3339 timestamp is an exact instant. Checked against the local system clock (`now > expiry` fails). |

`wargame_escapes_zero` checks that the signed summary and the signed decision
records agree with each other. It does **not** re-run the wargame and does not
claim the vector set is exhaustive.

## Escrow file and hashes

The escrow file (`format: "qat-escrow/1"`) is pretty-printed JSON with:
`escrow_id` (`esc-<uuid>`), `kind`, `created_at(_us)`, `policy`,
`policy_sha256`, `payload`, `state`, `release`, `last_check`, and optional
`revoked_at` / `revoke_reason`.

* `payload.sha256` — hex SHA-256 of the payload bytes.
* `payload.content_base64` — base64 of the payload bytes (omitted in
  commitment-only mode). **Never printed by any command or included in any
  JSON output**; `payload.embedded` says whether it is present.
* `policy_sha256` — hex SHA-256 of the compact, sorted-key JSON serialisation
  of `policy` (`serde_json::to_value(policy)` then `to_string`).
* `release_hash` — hex SHA-256 of the compact, sorted-key JSON serialisation of
  the release receipt **without** `release_hash` (i.e.
  `serde_json::to_value(receipt_without_hash)` then `to_string`). It binds the
  receipt to `escrow_id`, `kind`, release time, payload SHA-256, policy SHA-256
  and proof head / bundle hash / record count / ledger key / issued-at.

On load, every command re-checks the format, policy digest, payload digest and
size, the release receipt hash, the Ed25519 state signature, and the latest
file digest recorded in the QAT ledger under the same `--home`. A restored
earlier signed copy fails the ledger freshness check.

## Threat model and what this does NOT do

* **No custody, no payment rail, no legal escrow.** It does not hold funds,
  move money, enforce a contract, or involve a third party. "Escrow" here means
  a local file whose payload is released only after a proof passes.
* **The escrow file is Ed25519-signed, and the latest digest lives in the ledger.**
  Every lock/check/revoke write signs the whole escrow object with the operator
  key in the QAT home (`escrow-signing.key`). Load verifies that signature.
  The SHA-256 of the written file is then appended to the QAT ledger as an
  `escrow_state` record (`SkillArtifact`, not an `operator_decision`, so it
  cannot satisfy `min_observed_receipts`). If that ledger append fails, the
  escrow file is restored to the previous signed copy. Restoring an earlier, genuinely signed copy (for
  example to undo a revoke or a release) is refused because the file digest no
  longer matches the latest ledger record. An attacker who can replace both
  the operator key and the ledger is outside this boundary. The proof remains
  the signed *external* artefact; pin `ledger_public_key` out of band.
* **Unbound mode cannot satisfy a whole-session policy.** `--allow-unbound-proof`
  still accepts any policy-satisfying proof from the pinned key, but only when
  the policy does not depend on the whole session. `require_zero_denied_calls`
  and `require_zero_out_of_scope` refuse unbound release: a prefix snapshot
  taken before the first denial would otherwise pass. Bind those escrows with
  `--expected-proof-head`.
* **Self-contained proofs prove possession of the embedded key.** `SijillBundle::verify_json`
  checks internal consistency and the embedded Ed25519 key. `qat proof verify`
  without `--public-key` reports that as self-consistent only (`ok: false`,
  exit 2). `escrow check` requires `--public-key` and refuses
  `--allow-embedded-key`. The pinned key is surfaced in the check report and
  release receipt and must be obtained out of band.
* **Payloads are stored base64, not encrypted.** Escrow files that embed a
  payload are sensitive local artefacts. Use `--no-payload` for commitment-only
  escrows. `revoke` does not erase bytes already written; delete the file (and
  any copies/backups) if you need to shred it.
* **Expiry uses the local wall clock.** There is no trusted timestamp
  authority and no network check; a machine with a wrong clock can release
  before/after the intended instant. Proof timestamps are signed, but expiry is
  evaluated against `Utc::now()` at check time.
* **Zero escapes is evidence about the exact signed wargame vector set**, not a
  proof of zero escapes in the universe. The grader checks summary/record
  consistency only.
* **`check` reads and writes the local QAT ledger** under `--home` to record
  the latest escrow file digest. It does not use the network. The proof itself
  is still verified offline from the proof file.

## Demo (real shipped proof)

`dist/wargame-v1.2.0.qat-proof` has 135 observed `operator_decision` records
(128 attack calls denied, 6 controls allowed, 1 summary with `escapes = 0`), so
a zero-escapes policy releases; a `require_zero_denied_calls` policy fails on
its 128 attack denials (use it for ordinary operational evidence, not for a
defensive wargame proof). The policy used for the release demo:

```json
{
  "require_zero_denied_calls": false,
  "min_observed_receipts": 135,
  "grader": {"kind": "wargame_escapes_zero"},
  "expires_on": "2099-12-31"
}
```

An actual run from this checkout is saved in `.state/evidence/escrow-demo/`
(`lock.txt`, `check.txt`, `status.txt`, `check-replay.json`, `escrow.json`,
`release.json`, plus a dummy payload). That run produced:

| field | value |
| --- | --- |
| escrow id | `esc-2821de077e19460b895ed0903034c2c4` |
| payload sha256 (dummy) | `17ee31744bdd4bc8c34e99f31dc3384af1c950a1e4c8b27936ce13994151dde3` |
| policy sha256 | `339bd4c5937dea3e274a9c4e4c0b2b4c49c6f72416b946954f9114f9ad2356b3` |
| proof head | `a54a3049a0f73e80577cdcf21446bd48896048aae4c7ea585c6b343e8ca93331` |
| proof bundle hash | `9041ec078278292e4a0628c7cb420eb842bf9b78ef5bc65a247005e9f8c01df6` |
| release hash | `c0741990937d5625f411fcc49b38ad52d12909d968a3138fc01f80e9277b07fa` |

Rerunning `lock` produces a new escrow id/timestamp and therefore a new release
hash; the proof and payload hashes stay the same.

A negative demo is saved under `.state/evidence/escrow-demo/deny/`: a proof
generated with `qat demo --catch-escape` (6 observed decisions, 4 denied) was
checked against an escrow locked with
`{"require_zero_denied_calls":true,"min_observed_receipts":1}`. The check exits 1
with `denied calls: 4 operator_decision record(s) carry verdict deny or
blocked=true (require_zero_denied_calls)` while the escrow stays `locked`.

## Tests

`crates/qat-cli/tests/escrow.rs` covers:

* happy path against the shipped wargame proof (135 records, 0 escapes → release,
  release receipt, `--out`, status, idempotent replay, payload never printed);
* flag-built policy and default `<home>/escrows/...` output;
* deny path from a freshly generated `qat demo --catch-escape` proof
  (zero-denied-calls and zero-out-of-scope policies fail; stays locked);
* tampered proof (bundle hash flipped → rejected, no release);
* policy failures: `min_observed_receipts` too high, expired, `min_records`
  grader too high, zero denied calls against the wargame proof;
* commitment-only mode, revoke, revoked check refusal, released-is-terminal and
  idempotent revoke.

Run: `cargo test -p qat-cli --test escrow`.
