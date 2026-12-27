# QAT Specifications

This directory holds QATT-native wire specifications.

## Drafts

- [draft-almalkawi-qat-sijill-00.md](draft-almalkawi-qat-sijill-00.md) — **Draft — not an IETF submission**: formal wire specification for the `.qat-proof` bundle format `qat-sijill/1` (Sijill v1). Author: Yousof Almalkawi, STEADYWORK. Date: 2026-12-20. Version: draft-00.
- [draft-almalkawi-qat-aegis-effect-receipts-00.md](draft-almalkawi-qat-aegis-effect-receipts-00.md) — **Personal draft — not an IETF submission**: wire format and verification specification for QAT Aegis proof-of-effect receipts and transaction bundles (`qat-aegis.bundle/1`, `qat-aegis.receipt/1`), built on the `qat-sijill/1` proof. Covers the trial → observed effects → policy verdict → optional commit/rollback model, canonicalization and hash domains, Sijill ledger binding, the 14-check verifier, confinement and privacy limits, SCITT/NoA/AP2/x402 comparison, conformance vectors, and what would be needed for real IETF adoption. Author: Yousof Almalkawi, STEADYWORK. Date: 2026-12-26. Version: draft-00. Describes the uncommitted `qat-aegis` crate on `feat/aegis-omega`. **Status update:** the tree now also implements an **optional preview hash-only authorization binding** (`authorization` object, schema `qat-aegis.authorization-binding/1`, adding a 15th `authorization-binding` check when present; see [AUTH_BINDING.md](../AUTH_BINDING.md)). Draft-00 still describes the unbound 14-check format and has not been updated for that preview. A plain-text rendition is at [draft-almalkawi-qat-aegis-effect-receipts-00.txt](draft-almalkawi-qat-aegis-effect-receipts-00.txt).

All documents in this directory are drafts. They are not IETF submissions and create no standards-process, IANA, or registration obligation.

## Standards route (list feedback, 2026-12-21)

Jon Geater (SCITT list) advised that the Sijill proof format is **not SCITT work** and that the SCITT list is the wrong venue; the idea was not rejected, but it needs a different route. For new security-related work without a home, the IETF front door is **SECDISPATCH** (or DISPATCH): subscribe, post a short human-authored message describing the problem, who would implement it, related work (COSE, transparency logs, RFC 3161, etc.) and a link to the draft; then ask the chairs for an IETF 128 slot. For an Informational format that does not need IETF consensus, the **Independent Submissions Stream** is an alternative (<https://www.rfc-editor.org/about/independent/>). The SCITT list has been flooded by bot-like/off-topic mail; do not run automated subscription or posting bots against IETF lists. **No IETF submission has been made; this repository does not claim SCITT conformance or endorsement.**

## Conformance vectors

Conformance vectors are the checked-in fixtures, not a separate corpus. Each draft's conformance section lists its vectors and expected results.

- [clean-vector.qat-proof](../../crates/qat-verify-wasm/tests/fixtures/clean-vector.qat-proof) — valid, 10 records (6 nodes, 4 edges).
- [smoke-05-proof.qat-proof](../../crates/qat-verify-wasm/tests/fixtures/smoke-05-proof.qat-proof) — valid, 1 record.
- [smoke-05-proof-bom-tampered.qat-proof](../../crates/qat-verify-wasm/tests/fixtures/smoke-05-proof-bom-tampered.qat-proof) — parse `error` (leading U+FEFF).
- the 24 mutation tests in [tamper.rs](../../crates/qat-verify-wasm/tests/tamper.rs), applied to `clean-vector.qat-proof`.
- [sample.qat-proof](../wasm/sample.qat-proof) and [sample-tampered.qat-proof](../wasm/sample-tampered.qat-proof).
- the 300-record QAT Bench v0 clean and tampered proofs referenced in the draft's §7.2.

### Aegis vectors

The Aegis draft's §11 lists the full values and expected verification results.

- [allowed.aegis.json](../../examples/aegis-demo/allowed.aegis.json) and [allowed.qat-proof](../../examples/aegis-demo/allowed.qat-proof) — unbound fixtures; verify as valid (14/14 checks, `self-consistent` without a pin and `pinned` with key `cecd31d7…d373`); receipt `588d0083…d2bf`; 4 proof records; decision `allow`; commit `committed` (2 written, 0 deleted).
- [blocked.aegis.json](../../examples/aegis-demo/blocked.aegis.json) and [blocked.qat-proof](../../examples/aegis-demo/blocked.qat-proof) — unbound fixtures; verify as valid (14/14 checks); receipt `c5f31c5e…80d8`; 7 proof records (the historical proof includes the prior allowed transaction); decision `block` with reason `write_not_allowed`; commit `rolled_back` with no real workspace writes. A valid report is not an approval. Current v0 transactions use a fresh in-memory ledger per run, so a newly generated blocked bundle has 3 records; these tracked fixtures preserve the earlier layout.
- the **15 integration tests** in [aegis_run.rs](../../crates/qat-aegis/tests/aegis_run.rs), including allowed commit and offline verification, blocked/rollback, dry run, deletion, command failure, timeout, tamper detection, ADS refusal, workspace/home/program overlap refusal, the confinement gates (`commit` refused with confinement off; unconfined dry runs are recorded with `enforced: false` and **do not verify**), and the optional authorization binding (bound receipt verifies with 15 checks; strict require/expect flags pass on a match and fail on a mismatch or an unbound receipt).
- the 11 composition tests in [compose.rs](../../crates/qat-aegis/tests/compose.rs) (multi-agent aggregate budgets, duplicates, actor allowlist, invalid/blocked inputs).
- the **22 unit tests** in `crates/qat-aegis/src/` (receipt/effect policy, snapshot/diff, policy schema, bounded glob matching, ADS refusal, and authorization-binding normalization/strict expectations).
- negative vectors in the draft's §11.4: commit-count, effect-verdict, policy, after-tree-digest and proof-label mutations, with the exact failed check ids; wrong-key pinning fails only `proof`.

Run: `cargo test -p qat-aegis --tests` (22 unit + 15 integration + 11 composition = 48 passed on Windows, 2026-12-27) and
`qat aegis verify examples/aegis-demo/allowed.aegis.json --json`.
The demo bundles were produced on a Windows host with the `windows-appcontainer-job` backend; offline verification is platform-independent. A separate browser verifier is in [docs/aegis.html](../aegis.html); it is informative and is not part of the Aegis conformance vectors above.
