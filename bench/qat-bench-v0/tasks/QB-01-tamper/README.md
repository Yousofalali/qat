# QB-01 — Tamper, locate, prove

**Category:** Evidence integrity · **Crate:** qat-ledger · **Host:** Windows 11 x64 · **Status at registration:** ready

## Question

Does `qat ledger verify` detect and localise tampering in a signed ledger, keep an
untouched copy valid, and reject a tampered Sijill proof?

## Fixture and golden

- Fixture: bench generator `ledger-fixture-v1`, seed `0x51A7`, 300 records
  (100 hosts, 100 services, 50 binaries, 50 edges), base timestamp
  `1767225600000000` us (2026-01-01T00:00:00Z), 1000 us between records.
- The generator is `bench/qat-bench-v0/tools/reference_ledger.py`. It is an
  independent Python oracle written from the fixture specification; it never
  invokes the CLI or imports QAT code.
- Node ids, signatures and the public key depend on the per-`QAT_HOME`
  Ed25519 key, so the golden is the **stable projection**: sequence, kind,
  label, evidence class, timestamp, parent labels, attributes, and edge
  relation/endpoints by label. Ids are resolved at run time.
- Tamper plan (pre-registered in the golden): sequence 7 label character,
  sequence 42 `role` attribute value (`host` → `h0st`), sequence 150 parent
  hash first hex character.

## Procedure (executed by `python/qat_bench/graders/qb01_tamper.py`)

1. Fresh `QAT_HOME`; `qat ledger seed --records 300 --seed 0x51A7 --json`.
2. `qat ledger verify --json` → must be valid, 300 records, no issues.
3. `qat ledger list --json` → build the projection and compare with the golden.
4. Copy the clean `QAT_HOME` (ledger + keys) to a second directory.
5. Export a Sijill proof from the clean ledger (`qat replay --proof …`), verify
   it with `qat proof verify`, and confirm no private-key material is present.
6. Open `ledger.db` with a **separate sqlite3 connection** and edit the stored
   canonical `preimage` text for the three targeted records (equivalent to
   `UPDATE records SET preimage = … WHERE sequence = ?`); commit.
7. `qat ledger verify --json` → exit 1, `valid=false`; parse the reported
   `record at position N` issues. Expected: positions {7, 42, 150} exactly.
8. Verify the untouched copy in the second `QAT_HOME` → still valid, same head.
9. Apply the same three semantic edits (label, role attribute, parent hash) to
   the proof's `snapshot` JSON and run `qat proof verify` → exit 1, `ok=false`.

The tamper is made through a separate sqlite3 connection after the clean verify;
`verify` re-reads the DB. The rkyv body is not rewritten — the stored canonical
preimage is — so the detected defect is a canonical-preimage mismatch, not a
corrupted body blob. This is stated so the result is not over-read.

## Pre-registered pass criteria (all must pass in every trial)

| Criterion | Requirement |
|---|---|
| C1_clean_verify_valid | Clean verify exit 0, valid=true, 300 records, issues=[] |
| C2_projection_matches_golden | Full 250-node / 50-edge projection equals the independent golden |
| C3_tamper_detected | After 3 mutations, verify exit 1 and valid=false |
| C4_localisation_3_of_3 | {7,42,150} all reported, no other position reported |
| C5_clean_copy_valid | Pre-tamper copy verifies valid, 300 records, same head |
| C6_clean_proof_verifies | Clean proof verifies offline, ok=true, 300 records |
| C7_tampered_proof_rejected | Tampered proof verify exit 1, ok=false |
| C8_no_secret_in_proof | No `secret_key` field or ledger secret hex in the proof |
| C9_within_time_cap | Wall-clock to pass decision ≤ 300000 ms |

Time cap: 5 minutes. TTA is reported as median and [min,max] over n=5.
See `bench/results/qat-bench-v0/<run-id>/RESULTS.md` for the recorded numbers and
`docs/BENCHMARKS.md` for the evidence index.
