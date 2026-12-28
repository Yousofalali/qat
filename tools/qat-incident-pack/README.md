# qat-incident-pack — self-verifying Incident Pack builder (demo fixtures)

**Status: experimental demonstration packager.** Builds a directory bundle from
real repository fixtures and one offline verifier that recomputes the recorded
evidence. It is **not** a real customer incident, audit report, legal or
insurance opinion, and it does not claim production completeness.

## What gets built

```powershell
python tools\qat-incident-pack\build_pack.py --out D:\packs\incident-demo `
  --generated-at 2026-12-28T18:30:00Z
python D:\packs\incident-demo\verify\verify_pack.py D:\packs\incident-demo
```

Pack layout:

| Path | Content |
|---|---|
| `cover.json` | Scope statement, surfaces observed/unobserved, honest limits |
| `manifest.json` | SHA-256 + bytes of every file except `verification-report.json` |
| `evidence/aegis-allowed.json` | Aegis bundle fixture with recorded receipt (copied from `examples/aegis-demo/`) |
| `evidence/aegis-blocked.json` | Same policy, blocked negative bundle fixture |
| `evidence/policy-mutation-report.json` | `qat-aegis.policy-mutation-report/1` over both bundled transactions (`qat-policy-mutation`) |
| `evidence/coverage-report.json` | `qat-run-coverage.report/1` over bundled synthetic inputs (`qat-coverage`) |
| `evidence/tpm-attestation.json` | Real TPM 2.0 hardware-resident RSA-2048 signature over the bytes of `aegis-allowed.json` (`tools/qat-tpm/fixtures/`) |
| `inputs/coverage-*.json` | Synthetic 3-intent run fixture: 2 `done`, 1 `refused`, target records for the 2 done, declared complete over surfaces `["files"]` |
| `verify/` | `verify_pack.py`, `policy_mutation.py`, `coverage.py` (stdlib-only copies) |
| `verification-report.json` | Report emitted by the copied verifier after manifest creation (not listed in the manifest) |

## What the 21 verifier checks prove (and do not)

- **Manifest**: every listed file matches SHA-256/size; unlisted files (including
  `__pycache__` noise excepted) fail `manifest.no_unexpected_files`.
- **Cover**: schema, timestamp, non-empty incident scope, non-empty honest
  limits.
- **Aegis bundles (allowed + blocked)**: recomputes `policy_hash`
  (`qat-aegis/policy/v1` domain hash → `81c848d6…13abbf`), the decision
  (`outcome` + deduped `reasons`) using the recorded confinement backend's case
  semantics, **per-effect verdicts** (`aegis.{label}.effect_verdicts`: each
  recorded effect's `allowed` and `reasons` must equal the recomputed verdict),
  and `effect_root` (`qat-aegis/effects/v1`). All must equal recorded fields.
  On the demo fixtures these reproduce `allow []` and
  `block ["write_not_allowed"]`, both per-effect verdict lists and both effect
  roots.
- **Policy mutation report**: recomputes its digest and **regenerates** the
  report from the bundled policy + transactions; requires identical
  `report_digest` and consistent counts. Score on the demo fixtures:
  **0.2432** (9 of 37 decision-relevant valid mutants killed; most policy
  boundaries are not exercised by the two demos).
- **Coverage report**: recomputes its digest and **re-runs**
  `qat-run-coverage/1` over bundled inputs; requires identical digest,
  `valid: true`, `claimed_complete_accepted: true`.
- **TPM sidecar**: parses the embedded RSA-2048 SPKI, recomputes modulus
  SHA-256, verifies **RSA PKCS#1 v1.5 SHA-256** over the exact bytes of
  `evidence/aegis-allowed.json` in pure Python, checks input digest/size and the
  honest-limits label (`Hardware-resident signing only. No TPM quote/...`).

Not proven: the command was not re-executed; receipts are demo fixtures; the
TPM sidecar is hardware-resident signing only (no quote/PCR freshness, AK
credential, vendor chain or revocation); coverage inputs are synthetic; Sijill
proof/signature, ledger consistency, external timestamps/witnesses and receipt
authenticity are **not** verified here.

## Measured on the local Windows-checkout build (2026-12-28, `--generated-at 2026-12-28T18:30:00Z`)

Digests below cover the checked-out bytes (line endings included); rebuilding
twice on the same checkout reproduces them exactly.

- verification: **21/21 checks passed**, `valid: true`; the builder prints
  `manifest_sha256`/`pack_digest` and `verification_report_digest`, which are
  reproduced exactly when rebuilding twice on the same checkout with the same
  `--generated-at` (the digests depend on the checked-out bytes of the copied
  verifier modules).
- policy hash `81c848d6cfc800c918180204bec2e396f32a39a99f1996d1a84954ba9c13abbf`
- mutation report digest `sha256:d469054b961903f9c44d0522d58119bd110c57f1a10aacbaf77611a6c466231f`, score 0.2432
- TPM child modulus SHA-256 `83ba3c832ee7f760ee1e44e2ea05f81ddced737f9841398173e27e694f94110b`

Building twice with the same `--generated-at` yields identical manifest and
verification-report digests (tested).

## Tamper tests (16 tests, all passing)

`python -m unittest discover -s tools\qat-incident-pack\tests -v`

- build → verify valid; deterministic rebuild matches digests; CLI returns `ok`;
  non-empty output requires `--force`.
- tampered evidence file without manifest update → `manifest.files_hashed` +
  `tpm.input_digest` + `tpm.signature` fail.
- flipped decision **with rehashed manifest** → `aegis.allowed.decision` fails
  (and TPM signature, because the signed bytes changed).
- flipped effect root with rehashed manifest → `aegis.allowed.effect_root` fails.
- tampered TPM signature with rehashed manifest → `tpm.signature` fails, digest
  check still passes (signature is outside the input digest).
- per-effect verdict flip in the blocked bundle **with recomputed effect root
  and rehashed manifest** → `aegis.blocked.effect_verdicts` fails while
  aggregate decision and effect root still pass.
- required documents replaced with JSON `null` (`coverage-report`,
  `policy-mutation-report`, `tpm-attestation`, `aegis-allowed`, `cover`) with
  rehashed manifest → each fails its named check; a `null` manifest fails
  `manifest.schema` instead of skipping validation.
- tampered mutation summary: without digest update `mutation.report_digest`
  fails; with recomputed report digest `mutation.recomputed` fails.
- tampered coverage report: digest update variants fail `coverage.report_digest`
  or `coverage.recomputed`; tampered coverage input with rehashed manifest fails
  `coverage.recomputed` while the stored report still self-verifies.
- unlisted extra file → `manifest.no_unexpected_files`; missing listed file →
  `manifest.files_hashed` + `json.*`.

## Dependencies inside the repository

`build_pack.py` copies `tools/qat-policy-mutation/policy_mutation.py`,
`tools/qat-coverage/coverage.py` and `tools/qat-incident-pack/verify_pack.py`
into the pack's `verify/` directory; the pack then runs with Python 3.11+
stdlib only and no network access.
