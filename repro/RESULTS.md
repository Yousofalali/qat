# QAT Independent Reproduction Kit — Results

- Generated (UTC): `2026-12-28T06:24:07Z`
- Verdict: **PASS**
- Duration: `123961 ms`
- Work directory (outside git): `D:\SteadyWrk\qat-repro-work`
- QAT binary: `D:\SteadyWrk\QAT-ATI\target\debug\qat.exe` (`qat 2.7.0`, sha256 `dc55e9056dbe69a5bb0bcd9fec4cb60b9a89cd9ea382ad4b9b29c4caa209e455`)

## Machine-readable counts

| Metric | Value |
|---|---:|
| checks_total | 170 |
| passed | 166 |
| failed | 0 |
| skipped | 4 |
| tamper_rejections | 17 / 17 |
| independent_checks_total | 170 |
| duration_ms | 123961 |

`checks_total = passed + failed + skipped` covers independent Python checks, tamper-rejection controls, and optional fixture checks (skipped when fixtures are absent). First-party cross-checks (Rust verifier, Node ATI suite, verifier self-tests) are reported below and excluded from these totals.

## Sections

| Section | Independent | In totals | Status | Total | Passed | Failed | Skipped | Summary |
|---|---|---|---|---:|---:|---:|---:|---|
| `aegis_fresh_independent` | True | True | **PASS** | 34 | 34 | 0 | 0 | two fresh bundles verified; measured confinement evidence + policy/commit semantics checked |
| `aegis_fixtures_independent` | True | True | **PASS** | 30 | 30 | 0 | 0 | 2 captured fixture(s) verified offline |
| `sijill_proofs_independent` | True | True | **PASS** | 2 | 2 | 0 | 0 | fresh demo .qat-proof files verified independently |
| `aegis_tamper_independent` | True | True | **PASS** | 14 | 14 | 0 | 0 | 14/14 tampered Aegis bundles rejected |
| `sijill_tamper_independent` | True | True | **PASS** | 3 | 3 | 0 | 0 | 3/3 tampered proofs rejected |
| `rust_first_party_crosscheck` | False | False | **PASS** | 2 | 2 | 0 | 0 | Rust first-party verifier agrees with independent Python on fresh bundles; excluded from counts |
| `ati_node_first_party` | False | False | **PASS** | 15 | 15 | 0 | 0 | 392 first-party assertions passed, 192 adversarial attacks, 0 failing suites (not counted as independent) |
| `eat_cwt_fixtures_independent` | True | True | **PASS** | 24 | 24 | 0 | 0 | 1 EAT/CWT fixture(s) processed; ES256/EdDSA COSE signatures and CWT claims checked in Python |
| `passport_fixtures_independent` | True | True | **PASS** | 43 | 39 | 0 | 4 | 4 passport fixture(s) processed; issuer Ed25519 + Merkle inclusion checked in Python; Bulletproofs remain browser/WASM-only |
| `vm_receipts_independent` | True | True | **PASS** | 20 | 20 | 0 | 0 | 2 qat-vm receipt(s) processed; canonical payload SHA-256 and Ed25519 signature checked in Python |
| `verifier_self_tests` | False | False | **PASS** | 1 | 1 | 0 | 0 | unittest ran 30 test(s), exit=0 |

## Fresh Aegis demo evidence

- Command: `D:\SteadyWrk\QAT-ATI\target\debug\qat.exe aegis demo --out D:\SteadyWrk\qat-repro-work\aegis-fresh --json`
- Fresh directory: `D:\SteadyWrk\qat-repro-work\aegis-fresh`

| Bundle | Valid (Python) | Checks | Measured confinement | Receipt id / proof head |
|---|---|---:|---|---|
| `allowed.aegis.json` | True | 15/15 | True (`windows-appcontainer-job`) | receipt `667e09415122b0c65afd451b67b1ccabce5a815195f689126b3f771975b25cb4`; head `86024f12cc4d6442048c05f368888d90eacd43fd533bb34a18d45a0799cb8907` |
| `blocked.aegis.json` | True | 15/15 | True (`windows-appcontainer-job`) | receipt `910267838ee31c6593b0506f460080a859b26b2c5b73c2488958bbfdf4fb4480`; head `3a32ff9c2bd0525550a78e2b9e01c1c1df45248fe4da4938ff71fa3aef547db2` |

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

## First-party cross-checks (not counted as independent)

| Bundle | Rust valid | Python valid | Common checks | Agreed |
|---|---|---|---:|---|
| `allowed.aegis.json` | True | True | 14 common | True |
| `blocked.aegis.json` | True | True | 14 common | True |

- **Node ATI suite** (isolated copy): exit `0`, assertions passed `392`, adversarial attacks `192`, failing suites `0`, verdict `ALL GREEN — first-party suites passed`. This is first-party test execution, not an independent verification claim.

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
| fresh Aegis bundle (allowed) | `D:\SteadyWrk\qat-repro-work\aegis-fresh\allowed.aegis.json` | 34863 | `62951b1ac74dd3e2dd06d1e3c3f5f78df3c2e50330537d9289fa23fdcb5a5513` |
| fresh Sijill proof (allowed) | `D:\SteadyWrk\qat-repro-work\aegis-fresh\allowed.qat-proof` | 25659 | `54d599fbf63c98ecb976dd86bac600a0f92cf84777a8a9bb29502956ca7cfda9` |
| fresh Aegis bundle (blocked) | `D:\SteadyWrk\qat-repro-work\aegis-fresh\blocked.aegis.json` | 30062 | `c3f9b2eef13623a5868672cc4d44fef00a5c886b251111a5223d13b722bdc438` |
| fresh Sijill proof (blocked) | `D:\SteadyWrk\qat-repro-work\aegis-fresh\blocked.qat-proof` | 21337 | `7b4675037230c51dd31455b8972715b38b7872250b69e0bdf9afd7b504bcf399` |
| captured Aegis fixture (allowed.aegis.json) | `D:\SteadyWrk\QAT-ATI\repro\fixtures\aegis\allowed.aegis.json` | 35631 | `820cd8a55b95ad69d16add1283a577a3f646f11f14230beec70f6d827751f122` |
| captured Aegis fixture (blocked.aegis.json) | `D:\SteadyWrk\QAT-ATI\repro\fixtures\aegis\blocked.aegis.json` | 30732 | `12ada21fceba58228cc376aba7b7a9a796206a5ed8b93cc45614a82bb36ceaa1` |

## Environment

```json
{
  "platform": "Windows-11-10.0.26300-SP0",
  "system": "Windows",
  "release": "11",
  "machine": "AMD64",
  "python_version": "3.12.10",
  "python_executable": "D:\\SteadyWrk\\qat-repro-venv\\Scripts\\python.exe",
  "os_name": "nt",
  "workdir": "D:\\SteadyWrk\\qat-repro-work",
  "repo_root": "D:\\SteadyWrk\\QAT-ATI",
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
    "path": "D:\\SteadyWrk\\QAT-ATI\\target\\debug\\qat.exe",
    "sha256": "dc55e9056dbe69a5bb0bcd9fec4cb60b9a89cd9ea382ad4b9b29c4caa209e455",
    "bytes": 56808960,
    "version": "qat 2.7.0"
  },
  "git": {
    "head": "e5a94841162636825e80ce8383893f8eab3e29ef",
    "branch": "main",
    "dirty": true,
    "status_porcelain": [
      "M repro/fixtures/eat/software-es256.binding.json"
    ]
  }
}
```

## Honest limits

- Independent Python checks are self-measurements written from the formats/algorithms; they have not been externally audited.
- Sijill/Aegis proofs are self-consistent unless a ledger public key is pinned out of band; the demo bundles use per-run keys.
- Aegis verification checks regular-file effects in a trial copy; it is not an OS-sandbox escape proof or complete sandbox audit.
- Aegis previews are signed display hints and are not re-derived from tree hashes (matching the reference verifier).
- The Node ATI suite is first-party test execution, not independent verification, and is excluded from checks_total.
- The Rust aegis verifier cross-check is first-party and is excluded from checks_total.
- Bulletproofs range proofs are not verified in Python; the browser/WASM verifier remains the verifier for Bulletproofs.
- Passport numeric_private disclosures are checked for Merkle inclusion using the stated commitment; Pedersen openings are not independently re-verified in Python.
- EAT/CWT hardware attestation is out of scope: fixtures are software tokens; pinned-key signature/claims are checked, not TEE hardware roots.
- The fresh Aegis bundle is deterministic in command/location only; keys, timestamps, workspace hash and AppContainer SID vary per run.
- No benchmark speedups are computed; this kit reports correctness/coverage counts only.
