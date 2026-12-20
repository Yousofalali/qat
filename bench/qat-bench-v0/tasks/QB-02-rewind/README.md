# QB-02 — Rewind and verify

**Category:** Evidence / time-travel · **Crate:** qat-ledger · **Host:** Windows 11 x64 · **Status at registration:** ready

## Question

Does `qat replay` reproduce the exact historical state at four pre-registered
anchors, is checkout idempotent, and is an exported `.qat-proof` portable and
tamper-evident?

## Fixture and anchors

Same independent ledger fixture family as QB-01 (`ledger-fixture-v1`, seed
`0x51A7`, 300 records). Four anchors, all derived from the specification:

| Anchor | Target | Expected |
|---|---|---|
| genesis | full id of record sequence 1 | 1 record, as_of = base_us |
| timestamp_between_events | microsecond timestamp `1767225600123456` | 124 records, as_of = that timestamp |
| node_hash_prefix_12 | first 12 hex chars of the sequence-233 id | 233 records, as_of = its timestamp |
| head | empty target | 300 records, 250 nodes, 50 edges |

`golden/anchors.json` stores expected counts, `as_of_us`, head sequence and a
SHA-256 digest of the expected node/edge projection slice; the full projection
is in `golden/expected-ledger.json`. Expected slices are computed from the
independent projection, never from `qat replay` output.

## Procedure

1. Seed 300 records; verify; compare full projection to golden.
2. For each anchor: run `qat replay <target> --json` three times; compare the
   snapshot's node ids, edge ids, head, record count and `as_of_us` with the
   expected slice; require byte-identical JSON across the three repeats.
3. Export a proof at the timestamp anchor (`qat replay <ts> --proof …`); copy it
   to a clean directory; verify with `qat proof verify` using an unrelated
   `QAT_HOME` (no ledger, no key). Require ok=true, 124 records, expected head.
4. Change one character of one node label in the proof snapshot and verify
   again: exit 1, ok=false.
5. Check the proof text contains no ledger secret key material.
6. Run `qat replay <timestamp-anchor head id> --json` and require the same node
   ids, edge ids and head as the timestamp anchor.

## Pre-registered pass criteria

| Criterion | Requirement |
|---|---|
| C1_projection_matches_golden | Seeded 300-record projection equals golden |
| C2_anchors_exact_4_of_4 | All four anchor snapshots match the independent slice |
| C3_idempotent_3_of_3 | Each anchor repeated 3× is byte-identical |
| C4_portable_proof_verifies | Proof verifies from a clean directory/unrelated QAT_HOME |
| C5_tampered_proof_rejected | One-character snapshot label edit → exit 1, ok=false |
| C6_no_secret_in_proof | No secret key field/hex in the proof |
| C7_replay_hash_reconstructs | Replay of timestamp head reconstructs the same state |
| C8_within_time_cap | Wall-clock to pass decision ≤ 600000 ms |

Caveat: ids depend on the per-`QAT_HOME` Ed25519 key, so equality is checked after
resolving the actual id map; the golden is the stable projection. `as_of_us` is
compared exactly for each anchor; for the hash replay, state means node/edge id
sets and head (its `as_of_us` is the anchor record's timestamp, one step before
the between-events timestamp).
