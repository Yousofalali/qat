# QAT Verified programme

**Status:** programme text for the checks implemented by `qat certify`. Version 0.1.0. 2026-12-20.

QAT Verified is a conformance statement about one implementation or one deployment. It says that a named attestor ran the mechanical checks in this document and signed a dated report. It is not a certification of a company. It is not an AIUC-1 certificate, a SOC 2 report, or a finding that a law applies.

No report is issued by publishing this document. A report exists only when `qat certify issue` writes one.

## What a report covers

The command checks, and the report records, each of the following:

1. **Pinned proof verification.** The `.qat-proof` verifies offline, and the ledger public key matches the key supplied with `--public-key`. Verification without that pin is not accepted for this programme.
2. **Required configuration.** The proof format is `qat-sijill/1`.
3. **Conformance suite.** `python3 standards/conformance/conformance.py` is run from the repository root given by `--repo`. If `--repo` is omitted, the check is `not_run` and the overall result cannot be `pass`.
4. **Benchmark task.** `qat wargame --iterations N --seed 1` is run with the same binary. A non-zero exit fails the check. This covers the seeded vectors in that run. It is not a proof that no other attack exists.

Each check is `pass`, `fail`, or `not_run`. Overall is `pass` only when every check is `pass`. Otherwise overall is `fail` or `incomplete`.

## Who attested it

The report names `--attestor` and `--subject`.

- `--attestation self` means the attestor states that they operate the assessed implementation or deployment. The report says this is not an outside assessment.
- `--attestation third-party` means the attestor states that they are not the operator. The tool records that statement. It does not verify independence, accreditation, or absence of conflict.

A reader tells the two apart from `attestation_kind` and `attestation_statement` on the face of the report.

## How a third party checks a report

```bash
qat certify verify --report report.json --public-key <attestor-64-hex>
```

Verification recomputes the canonical JSON of the payload and checks the Ed25519 signature. It needs no network. Without `--public-key`, the check shows that the file matches the attestor key embedded in it. That is not proof of the signer's identity. Pin the key obtained out of band.

The signing key is a software Ed25519 key at `<QAT_HOME>/keys/certify.ed25519`, created on first issue. On Unix the key file is owner-readable only. It is not hardware-bound.

The signed payload records the BLAKE3 of the proof file, the bundle hash, and the snapshot head. A later reader hashes the proof they were given and compares those fields. The signature covers the report. It does not re-read the proof.

## What a pass does not mean

- It does not mean the organisation is certified.
- It does not mean recorded actions happened, or that the policy is adequate.
- It does not mean the conformance suite covers every verifier bug. The suite is a finite vector set.
- It does not mean a wargame with zero escapes covers attacks outside that seeded run.
- It does not authorise a badge, a logo, or the words "certified secure".

## Commands

```bash
qat proof verify session.qat-proof --public-key <ledger-64-hex>
qat certify issue \
  --proof session.qat-proof \
  --public-key <ledger-64-hex> \
  --attestation self \
  --attestor "Name of the operator" \
  --subject "implementation or deployment name" \
  --repo . \
  --out qat-verified-report.json
qat certify verify --report qat-verified-report.json --public-key <attestor-64-hex>
```

Use `--attestation third-party` only when the attestor is not the operator, and say so in the attestor name field as well.
