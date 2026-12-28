# QAT Independent Reproduction Kit — Results

- Generated (UTC): `2026-12-28T06:07:51Z`
- Verdict: **PASS**
- Duration: `125281 ms`
- Work directory (outside git): `<local path>`
- QAT binary: `<local path>` (`qat 2.7.0`, sha256 `dc55e9056dbe69a5bb0bcd9fec4cb60b9a89cd9ea382ad4b9b29c4caa209e455`)

## Machine-readable counts

| Metric | Value |
|---|---:|
| checks_total | 170 |
| passed | 166 |
| failed | 0 |
| skipped | 4 |
| tamper_rejections | 17 / 17 |
| independent_checks_total | 170 |
| duration_ms | 125281 |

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

- Command: `<local path> aegis demo --out <local path> --json`
- Fresh directory: `<local path>`

| Bundle | Valid (Python) | Checks | Measured confinement | Receipt id / proof head |
|---|---|---:|---|---|
| `allowed.aegis.json` | True | 15/15 | True (`windows-appcontainer-job`) | receipt `4d0cc64460ffae7e2a971e339f48ddcff39ac7e724deeec4fc2da519a4d6da81`; head `85c8e49aef6ed621f95fdb06f93953fafead6226eba18107c0663c91674acfe3` |
| `blocked.aegis.json` | True | 15/15 | True (`windows-appcontainer-job`) | receipt `84f17bbeb047f5a74ceb951ba106c780551183a364136a488e55fae5898a4387`; head `f9230f2aa5fa74feb803c7d2d6340eb3dabc1d3dc896e6cfaca2c5cd3f42686e` |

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
| fresh Aegis bundle (allowed) | `<local path>` | 34866 | `59f432b59b0b7b879bf591c85d56b2a7121ecc5bd1490453331b443bb4dbab63` |
| fresh Sijill proof (allowed) | `<local path>` | 25661 | `7a5bf9f5180e9be8ed207f8ca2387c1661738d5c0dd6d550b57ca8d9be964c28` |
| fresh Aegis bundle (blocked) | `<local path>` | 30062 | `58f8446702a81fbe7d34ff3085e7b15d9ba52675861ab46c9a6185ae6376d05c` |
| fresh Sijill proof (blocked) | `<local path>` | 21337 | `1e7fb009659b3410e7b71dd50f0db5f7f107c63c634826ae0c28cf9ff4d1fa66` |
| captured Aegis fixture (allowed.aegis.json) | `<local path>` | 35631 | `820cd8a55b95ad69d16add1283a577a3f646f11f14230beec70f6d827751f122` |
| captured Aegis fixture (blocked.aegis.json) | `<local path>` | 30732 | `12ada21fceba58228cc376aba7b7a9a796206a5ed8b93cc45614a82bb36ceaa1` |

## Environment

```json
{
  "platform": "Windows-11-10.0.26300-SP0",
  "system": "Windows",
  "release": "11",
  "machine": "AMD64",
  "python_version": "3.12.10",
  "python_executable": "<local path>",
  "os_name": "nt",
  "workdir": "<local path>",
  "repo_root": "<local path>",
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
      "path": "<local path>",
      "version": "cargo 1.101.0 (6b5fa4792 2026-12-16)"
    },
    "git": {
      "path": "C:\\Program Files\\Git\\cmd\\git.EXE",
      "version": "git version 2.56.1.windows.2"
    }
  },
  "qat_binary": {
    "path": "<local path>",
    "sha256": "dc55e9056dbe69a5bb0bcd9fec4cb60b9a89cd9ea382ad4b9b29c4caa209e455",
    "bytes": 56808960,
    "version": "qat 2.7.0"
  },
  "git": {
    "head": "53f5b36790472db0d14e708944c6b4870ee98528",
    "branch": "feat/ati",
    "dirty": true,
    "status_porcelain": [
      "M repro/METRICS.json",
      " M repro/README.md",
      " M repro/RESULTS.json",
      " M repro/RESULTS.md",
      " M repro/scorecard.py",
      " M repro/verify.py",
      " M tools/qat-ati/ATTACK_REPORT.json",
      " M tools/qat-ati/SHIP_REPORT.json",
      " M tools/qat-ati/run-all.mjs",
      " M tools/qat-ati/src/passport-zk.mjs",
      "?? crates/qat-attest/examples/",
      "?? repro/fixtures/eat/",
      "?? repro/fixtures/passport/",
      "?? tools/qat-ati/cases/"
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
