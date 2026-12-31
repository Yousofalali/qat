# QAT Cross-language reproduction kit (project-run) — Results

- Generated (UTC): `2026-12-28T08:17:46Z`
- Verdict: **PASS**
- Duration: `125039 ms`
- Work directory (outside git): `<workdir>`
- QAT binary: `<repo>\target\debug\qat.exe` (`qat 3.0.0`, sha256 `97d0fbc48875fba1ff5b6da5120f6b0cdf088a90ccedcc40d164629da686660b`)
- Git provenance: `bc5663b4d35e18f9827061be8c389a83d27c1adc` (`dirty=False`, status `[]`)

## Machine-readable counts

| Metric | Value |
|---|---:|
| checks_total | 170 |
| passed | 166 |
| failed | 0 |
| skipped | 4 |
| tamper_rejections | 17 / 17 |
| independent_checks_total | 170 |
| duration_ms | 125039 |

`checks_total = passed + failed + skipped` covers project-run Python checks, tamper-rejection controls, and optional fixture checks (skipped when fixtures are absent). First-party cross-checks (Rust verifier, Node ATI suite, verifier self-tests) are reported below and excluded from these totals.

## Sections

| Section | Project-run Python | In totals | Status | Total | Passed | Failed | Skipped | Summary |
|---|---|---|---|---:|---:|---:|---:|---|
| `aegis_fresh_independent` | True | True | **PASS** | 34 | 34 | 0 | 0 | two fresh bundles verified; measured confinement evidence + policy/commit semantics checked |
| `aegis_fixtures_independent` | True | True | **PASS** | 30 | 30 | 0 | 0 | 2 captured fixture(s) verified offline |
| `sijill_proofs_independent` | True | True | **PASS** | 2 | 2 | 0 | 0 | fresh demo .qat-proof files verified by the project-run Python implementation |
| `aegis_tamper_independent` | True | True | **PASS** | 14 | 14 | 0 | 0 | 14/14 tampered Aegis bundles rejected |
| `sijill_tamper_independent` | True | True | **PASS** | 3 | 3 | 0 | 0 | 3/3 tampered proofs rejected |
| `rust_first_party_crosscheck` | False | False | **PASS** | 2 | 2 | 0 | 0 | Rust first-party verifier agrees with project-run Python on fresh bundles; excluded from counts |
| `ati_node_first_party` | False | False | **PASS** | 15 | 15 | 0 | 0 | 392 first-party assertions passed, 192 adversarial attacks, 0 failing suites (not counted in project-run Python totals) |
| `eat_cwt_fixtures_independent` | True | True | **PASS** | 24 | 24 | 0 | 0 | 1 EAT/CWT fixture(s) processed; ES256/EdDSA COSE signatures and CWT claims checked in Python |
| `passport_fixtures_independent` | True | True | **PASS** | 43 | 39 | 0 | 4 | 4 passport fixture(s) processed; issuer Ed25519 + Merkle inclusion checked in Python; Bulletproofs remain browser/WASM-only |
| `vm_receipts_independent` | True | True | **PASS** | 20 | 20 | 0 | 0 | 2 qat-vm receipt(s) processed; canonical payload SHA-256 and Ed25519 signature checked in Python |
| `verifier_self_tests` | False | False | **PASS** | 1 | 1 | 0 | 0 | unittest ran 30 test(s), exit=0 |

## Fresh Aegis demo evidence

- Command: `<repo>\target\debug\qat.exe aegis demo --out <workdir>\aegis-fresh --json`
- Fresh directory: `<workdir>\aegis-fresh`

| Bundle | Valid (Python) | Checks | Measured confinement | Receipt id / proof head |
|---|---|---:|---|---|
| `allowed.aegis.json` | True | 15/15 | True (`windows-appcontainer-job`) | receipt `79b71c9e056341191a55ff61a9a630ab6d249270ba622fac7112319eaff1321a`; head `edf5dd0efd57b71d1804a9a4e7f1b064489b2fd9527de8694c6f5383cddd55ed` |
| `blocked.aegis.json` | True | 15/15 | True (`windows-appcontainer-job`) | receipt `b6fa9b3a837a3068899c5f78c9f30bf7b3ac656e8fc6c2b4f538b31a53ae3132`; head `7449ec43b911b89faf4a5eab0bcd006cb73ac1a334302229b9ef7d34a808c408` |

## Tamper rejection controls

| Case | Rejected as expected | Detail |
|---|---|---|
| `aegis-tamper:receipt-id` | True | rejected; expected check 'receipt-id' failed; failed checks: ['receipt-id', 'effect-nodes', 'transaction-node', 'decision-node'] |
| `aegis-tamper:receipt-id-content-stale` | True | rejected; expected check 'receipt-id' failed; failed checks: ['receipt-id', 'transaction-node'] |
| `aegis-tamper:effect-root` | True | rejected; expected check 'effect-root' failed; failed checks: ['receipt-id', 'effect-root', 'transaction-node'] |
| `aegis-tamper:kernel-appcontainer-sid` | True | rejected; expected check 'confinement-evidence' failed; failed checks: ['confinement-evidence', 'receipt-id', 'transaction-node'] |
| `aegis-tamper:kernel-denial-reporting` | True | rejected; expected check 'confinement-evidence' failed; failed checks: ['confinement-evidence', 'receipt-id', 'transaction-node'] |
| `aegis-tamper:proof-bundle-signature` | True | rejected; expected check 'proof' failed; failed checks: ['proof'] |
| `aegis-tamper:proof-bundle-hash` | True | rejected; expected check 'proof' failed; failed checks: ['proof'] |
| `aegis-tamper:proof-record-content` | True | rejected; expected check 'proof' failed; failed checks: ['proof'] |
| `aegis-tamper:tree-root-content` | True | rejected; expected check 'tree-roots' failed; failed checks: ['tree-roots', 'effect-diff'] |
| `aegis-tamper:policy-hash` | True | rejected; expected check 'policy-hash' failed; failed checks: ['receipt-id', 'policy-hash', 'transaction-node', 'decision-node'] |
| `aegis-tamper:policy-verdict` | True | rejected; expected check 'policy-verdict' failed; failed checks: ['receipt-id', 'policy-verdict', 'transaction-node', 'decision-node', 'commit-consistency'] |
| `aegis-tamper:commit-consistency` | True | rejected; expected check 'commit-consistency' failed; failed checks: ['receipt-id', 'transaction-node', 'commit-consistency'] |
| `aegis-tamper:ledger-public-key` | True | rejected; expected check 'ledger-public-key' failed; failed checks: ['ledger-public-key'] |
| `aegis-tamper:transaction-node-binding` | True | rejected; expected check 'transaction-node' failed; failed checks: ['transaction-node', 'decision-node'] |
| `sijill-tamper:proof-record-content` | True | rejected; issues=['record at position 2 (sequence 2): BLAKE3 digest does not match the canonical preimage', 'record at position 2 (sequence 2): SHA-256 digest does not match the canonical preimage', 'record at position 2 (sequence 2): Ed25519 signature verification failed'] |
| `sijill-tamper:proof-bundle-signature` | True | rejected; issues=['bundle signature: Ed25519 signature verification failed'] |
| `sijill-tamper:proof-bundle-hash` | True | rejected; issues=['bundle_hash does not match the canonical bundle payload'] |

## First-party cross-checks (not counted in project-run Python totals)

| Bundle | Rust valid | Python valid | Common checks | Agreed |
|---|---|---|---:|---|
| `allowed.aegis.json` | True | True | 14 common | True |
| `blocked.aegis.json` | True | True | 14 common | True |

- **Node ATI suite** (isolated copy): exit `0`, assertions passed `392`, adversarial attacks `192`, failing suites `0`, verdict `ALL GREEN — first-party suites passed`. This is first-party test execution, not third-party verification.

| ATI suite | Assertions passed | Exit |
|---|---:|---:|
| `test` | 27 | 0 |
| `test2` | 24 | 0 |
| `test3` | 8 | 0 |
| `test4` | 19 | 0 |
| `test5` | 21 | 0 |
| `test6` | 6 | 0 |
| `test7` | 16 | 0 |
| `test8` | 11 | 0 |
| `test9` | 7 | 0 |
| `test10` | 9 | 0 |
| `test11` | 9 | 0 |
| `test12` | 7 | 0 |
| `test13` | 228 | 0 |
| `attack-loop` | 0 | 0 |

- **Verifier self-tests**: `Ran 30 tests`, exit `0`, ok `True`.

## Optional fixtures

- `eat_cwt_fixtures_independent`: **PASS** — 1 EAT/CWT fixture(s) processed; ES256/EdDSA COSE signatures and CWT claims checked in Python
- `passport_fixtures_independent`: **PASS** — 4 passport fixture(s) processed; issuer Ed25519 + Merkle inclusion checked in Python; Bulletproofs remain browser/WASM-only
- `vm_receipts_independent`: **PASS** — 2 qat-vm receipt(s) processed; canonical payload SHA-256 and Ed25519 signature checked in Python

Passport Bulletproofs limitation: the browser/WASM verifier remains the independent verifier for Bulletproofs range proofs. Python only checks the issuer Ed25519 signature and Merkle paths.

## Verified artifacts

| Artifact | Path | Bytes | SHA-256 |
|---|---|---:|---|
| fresh Aegis bundle (allowed) | `<workdir>\aegis-fresh\allowed.aegis.json` | 34863 | `dce67006bb8a258bac3cd928d6c363d3a3223d5f229f83c84461225834224986` |
| fresh Sijill proof (allowed) | `<workdir>\aegis-fresh\allowed.qat-proof` | 25659 | `ccf4a97706edec9406cc090b12266c948df0d311b4a227b9e139e52c1b60c204` |
| fresh Aegis bundle (blocked) | `<workdir>\aegis-fresh\blocked.aegis.json` | 30062 | `ec75cb5010db1451eb7ead5d5bf1dd2c9c95a83b64a2c6b0080966c88e634edc` |
| fresh Sijill proof (blocked) | `<workdir>\aegis-fresh\blocked.qat-proof` | 21337 | `dd854f6f30c941cee4840ac9bf6529cf3a3c08b50021cf45e230ec083f7fed48` |
| captured Aegis fixture (allowed.aegis.json) | `<repo>\repro\fixtures\aegis\allowed.aegis.json` | 35631 | `820cd8a55b95ad69d16add1283a577a3f646f11f14230beec70f6d827751f122` |
| captured Aegis fixture (blocked.aegis.json) | `<repo>\repro\fixtures\aegis\blocked.aegis.json` | 30732 | `12ada21fceba58228cc376aba7b7a9a796206a5ed8b93cc45614a82bb36ceaa1` |

## Environment

```json
{
  "platform": "Windows-11-10.0.26300-SP0",
  "system": "Windows",
  "release": "11",
  "machine": "AMD64",
  "python_version": "3.12.10",
  "python_executable": "<python>",
  "os_name": "nt",
  "workdir": "<workdir>",
  "repo_root": "<repo>",
  "packages": {
    "cryptography": "51.0.1",
    "cbor2": "6.3.0",
    "blake3": "1.0.12",
    "cffi": "2.1.1",
    "pycparser": "3.12"
  },
  "tools": {
    "node": {
      "path": "C:\\Program Files\\nodejs\\node.EXE",
      "version": "v26.15.1"
    },
    "cargo": {
      "path": "C:\\Users\\khaled\\.cargo\\bin\\cargo.EXE",
      "version": "cargo 1.101.0 (6b5fa4792 2026-12-16)"
    },
    "git": {
      "path": "C:\\Program Files\\Git\\cmd\\git.EXE",
      "version": "git version 2.56.1.windows.2"
    }
  },
  "qat_binary": {
    "path": "<repo>\\target\\debug\\qat.exe",
    "sha256": "97d0fbc48875fba1ff5b6da5120f6b0cdf088a90ccedcc40d164629da686660b",
    "bytes": 56788992,
    "version": "qat 3.0.0"
  },
  "git": {
    "head": "bc5663b4d35e18f9827061be8c389a83d27c1adc",
    "branch": "HEAD",
    "dirty": false,
    "status_porcelain": []
  }
}
```

## Honest limits

- Project-run Python checks are self-measurements written from the formats/algorithms; they have not been externally audited.
- Sijill/Aegis proofs are self-consistent unless a ledger public key is pinned out of band; the demo bundles use per-run keys.
- Aegis verification checks regular-file effects in a trial copy; it is not an OS-sandbox escape proof or complete sandbox audit.
- Aegis previews are signed display hints and are not re-derived from tree hashes (matching the reference verifier).
- The Node ATI suite is first-party test execution, not third-party verification, and is excluded from checks_total.
- The Rust aegis verifier cross-check is first-party and is excluded from checks_total.
- Bulletproofs range proofs are not verified in Python; the browser/WASM verifier remains the verifier for Bulletproofs.
- Passport numeric_private disclosures are checked for Merkle inclusion using the stated commitment; Pedersen openings are not independently re-verified in Python.
- EAT/CWT hardware attestation is out of scope: fixtures are software tokens; pinned-key signature/claims are checked, not TEE hardware roots.
- The fresh Aegis bundle is deterministic in command/location only; keys, timestamps, workspace hash and AppContainer SID vary per run.
- No benchmark speedups are computed; this kit reports correctness/coverage counts only.
