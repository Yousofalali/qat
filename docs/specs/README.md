# QAT Specifications

This directory holds QATT-native wire specifications.

## Drafts

- [draft-al-malkawi-qat-sijill-00.md](draft-al-malkawi-qat-sijill-00.md) — **Draft — not an IETF submission**: formal wire specification for the `.qat-proof` bundle format `qat-sijill/1` (Sijill v1). Author: Yousof Al-Ali Al-Malkawi, STEADYWRK. Date: 2026-12-20. Version: draft-00.

All documents in this directory are drafts. They are not IETF submissions and create no standards-process, IANA, or registration obligation.

## Conformance vectors

Conformance vectors are the checked-in fixtures, not a separate corpus. The draft's §7 lists each vector and its expected result.

- [clean-vector.qat-proof](../../crates/qat-verify-wasm/tests/fixtures/clean-vector.qat-proof) — valid, 10 records (6 nodes, 4 edges).
- [smoke-05-proof.qat-proof](../../crates/qat-verify-wasm/tests/fixtures/smoke-05-proof.qat-proof) — valid, 1 record.
- [smoke-05-proof-bom-tampered.qat-proof](../../crates/qat-verify-wasm/tests/fixtures/smoke-05-proof-bom-tampered.qat-proof) — parse `error` (leading U+FEFF).
- the 24 mutation tests in [tamper.rs](../../crates/qat-verify-wasm/tests/tamper.rs), applied to `clean-vector.qat-proof`.
- [sample.qat-proof](../wasm/sample.qat-proof) and [sample-tampered.qat-proof](../wasm/sample-tampered.qat-proof).
- the 300-record QAT Bench v0 clean and tampered proofs referenced in the draft's §7.2.
