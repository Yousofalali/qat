# QAT → SCITT agent-evidence crosswalk (draft, 2026-12-28)

> **Status: draft field crosswalk plus experimental unsigned encoder.** QAT does not claim SCITT conformance. This document maps existing QAT Aegis evidence to concepts in public IETF drafts, and `tools/qat-scitt/aegis_to_scitt.py` now emits an explicitly non-conformant, unsigned COSE_Sign1-shaped hash envelope using a deterministic CBOR subset (23 tests green locally). It has no issuer signature, signing algorithm/key identifier, transparency receipt, or external anchor; it is not an official SCITT or RFC 9995 Signed Statement.

## 1. Why this crosswalk exists

Two December 2026 drafts describe per-call agent evidence but leave the effect-verification gap open:

- [`draft-thaha-scitt-agent-execution-evidence-04`](https://www.ietf.org/archive/id/draft-thaha-scitt-agent-execution-evidence-04.html) (13 Dec 2026) — agent-execution receipts, confirmations, admission records, cross-operator linking. It states that producer-reported values are not the underlying facts and that harness completeness composes with remote attestation.
- [`draft-thaha-wimse-agent-evidence-binding-05`](https://datatracker.ietf.org/doc/html/draft-thaha-wimse-agent-evidence-binding-05) — binds agent evidence to workload identity; it describes carriers as commitments and producer-reported values rather than the facts themselves.
- [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943) §9.2 — transparent-log registration only proves a statement was produced by an issuer. It does not prove the statement is true.
- [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942) — COSE receipts; revocation/suspension status is out of scope.

**QAT's complement:** QAT v3.0.0 computes a bounded local file-effect receipt by running the command in a trial copy, diffing regular files, evaluating a declarative policy, and sealing the result. Its claim is narrower than the agent's total behavior: *recomputed regular-file effect under a named policy and signing key*. That is exactly the kind of independently recomputable effect evidence a SCITT receipt can commit to by digest without asking the transparency layer to trust the agent.

## 2. Proposed field crosswalk

Names on the left are the target draft concepts; names on the right are existing QAT artifacts. Treat this as an interop proposal to discuss with draft authors, not as a wire-format claim.

| SCITT / agent-evidence concept | QAT artifact / proposed source | Mapping notes and limits |
|---|---|---|
| `request_digest` | SHA-256 digest of the canonical request/action description used for the run | QAT Aegis receipt commits to the executed operation and inputs; the exact canonicalization for a cross-organization request must be pinned and tested. Experimental `qat approve` uses its own length-prefixed canonical grammar, not RFC 8785 JCS. |
| `policy_pack_digest` | Aegis policy snapshot digest included in the receipt | Binds which declarative policy produced the verdict. Policy adequacy (whether it constrains values that matter) is a separate question — see `CRITIQUE_PLAYBOOK.md` §8. |
| `config_integrity_digest` | Receipt commitment to confinement configuration/measured fields (for example Landlock ABI/seccomp/BPF-LSM/cgroup or AppContainer SID) | Measured fields are evidence only when the receipt says they were enforced on that host. Missing/stale/unmeasured backends must stay visibly `unconfirmed`/`unconfined`. Do not turn this into hardware attestation. |
| `confirm_*` / confirmation receipt | Human approval assertion concept: experimental `qat approve` local Ed25519 ticket, or experimental pinned-key WebAuthn assertion verifier over the approval digest | **Not yet wired.** `qat approve` is not part of v3.0.0 and does not yet produce a SCITT confirmation receipt. WebAuthn verification in `qat-approval` is an assertion-building-block prototype; no full ceremony, registry or browser flow ships. |
| Per-call execution receipt payload hash | `qat.aegis.receipt.digest.sha256`, receipt id, and `qat.aegis.effect.root.sha256` | Existing `tools/qat-otel` exporter emits these QAT-namespaced correlation attributes. The experimental `tools/qat-scitt` encoder hashes the canonical receipt JSON as its payload and carries separate raw-input and canonical-receipt digests; it remains unsigned and non-conformant. |
| Producer / issuer identity | QAT ledger signing public key fingerprint / configured issuer identity | The current QAT receipt is self-consistency-verified under its embedded key unless a public key is pinned out of band. It is not a WIMSE workload identity token and not a hardware-rooted key. |
| Effect evidence / outcome | Aegis trial diff, policy verdict, commit status, rollback result for bounded regular files | Exists only for mediated local regular-file content. Not network calls, email, payments, browser actions, ACLs, xattrs, process trees or arbitrary code sandboxing. Remote-effect claims remain drafts in `REMOTE_EFFECT_EVIDENCE.md`. |
| Transparency registration / anchor | Planned `qat anchor` work: RFC 3161 timestamp, Merkle inclusion/consistency, optional witness cosignature | **Not implemented.** v3.0.0 has local tamper-evident proof verification, not an external timestamp/transparency anchor. |
| Revocation / suspension status | Planned neutral status-list work | Not implemented. Do not claim revocation support from a valid receipt alone. |
| Harness completeness | Per-run coverage statement: what was mediated, what was measured, what was not observed | A hash chain is not proof of completeness. A conforming effect profile must state coverage and keep ambiguous outcomes `unknown`. |

## 3. What a `qat-scitt` bridge must do

1. Experimental step implemented: `tools/qat-scitt/aegis_to_scitt.py` deterministically encodes the canonical Aegis receipt digest into an explicitly non-conformant unsigned COSE_Sign1-shaped hash envelope with deterministic CBOR, QAT-namespaced CWT claims, and an empty signature slot. A real issuer-key-signed COSE_Sign1 Signed Statement and a Transparency Service receipt remain unimplemented; do not label the unsigned output as conformant.
2. Keep QAT's effect recomputation **outside** the transparency claim. A logged digest proves consistency and inclusion of a producer statement; it does not prove the file effect happened. Pair the logged receipt with the independently runnable verifier and pinned key.
3. Publish negative vectors first: mutated effect root, wrong policy snapshot, wrong receipt digest, mismatched signer, stale/unmeasured confinement labels, no external anchor when required, wrong tree size/root in inclusion proof.
4. Do not write a twentieth standalone evidence format. Reuse RFC 9942/9943/9995-shaped receipts and existing in-toto/OTel exports where they fit; contribute field mapping and verifier behavior to the SCITT community before IETF 128 (6 Mar 2027).

## 4. Current runnable artifacts

- `qat aegis run|verify|demo` — real bounded local file-effect receipts and offline bundle verification.
- `tools/qat-intoto/aegis_to_intoto.py` — experimental in-toto Statement-shaped export (21 tests green locally; not official in-toto conformance).
- `tools/qat-otel/aegis_to_otel.py` — experimental minimal OTLP/JSON-shaped span export with receipt digest correlation (16 tests green locally; not an OTel exporter or semantic-convention conformance).
- `tools/qat-scitt/aegis_to_scitt.py` — experimental unsigned COSE_Sign1-shaped hash envelope and verifier (23 tests green locally; deterministic CBOR subset; explicit non-conformance labels; no issuer signature, transparency receipt, or external anchor; not an official SCITT/RFC 9995 Signed Statement).
