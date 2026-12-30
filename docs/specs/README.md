# QAT Specifications

The wire formats QAT writes and checks, as texts a second implementation can be built from.

| Text | What it specifies | State |
|---|---|---|
| [draft-almalkawi-qat-sijill-00](draft-almalkawi-qat-sijill-00.md) ([plain text](draft-almalkawi-qat-sijill-00.txt)) | The `.qat-proof` bundle, `qat-sijill/1`: canonical JSON, content ids, signatures, hash chain, offline verification | Submitted on 20 December 2026 and [on the IETF Datatracker](https://datatracker.ietf.org/doc/draft-almalkawi-qat-sijill/) as an individual Internet-Draft. It expires on 23 June 2027 |
| [draft-almalkawi-qat-sijill-01](draft-almalkawi-qat-sijill-01.md) ([plain text](draft-almalkawi-qat-sijill-01.txt), [changes](sijill-01-changes.md)) | The same format, unchanged, plus proposed post-quantum suites, a binding to call-time authorization and retention claims. The proposals are not implemented | Working revision, dated 27 December 2026. In this repository only; not submitted yet |
| [draft-almalkawi-qat-aegis-effect-receipts-00](draft-almalkawi-qat-aegis-effect-receipts-00.md) ([plain text](draft-almalkawi-qat-aegis-effect-receipts-00.txt)) | Aegis receipts and bundles: trial, observed effects, policy verdict, commit or rollback, and the 14 checks of the verifier | Working draft, dated 26 December 2026. In this repository only; not submitted |

**Version 00 is kept as it was submitted.** Its text, including the author's affiliation as it was spelled then, is not edited here. The name used today is STEADYWRK. The plain-text copy differs from the archived one in a single line, the contact address.

An Internet-Draft is a working document. None of these texts is an IETF standard, none has been adopted by a working group, and none asks for an IANA registration. The Aegis draft describes the receipt without the optional authorization binding that came later ([AUTH_BINDING.md](../AUTH_BINDING.md)); with that binding the verifier runs a fifteenth check.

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
