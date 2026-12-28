# QAT Independent Reproduction Kit — Results

- Generated (UTC): `2026-12-28T05:54:29Z`
- Verdict: **PASS**
- Duration: `123649 ms`
- Work directory (outside git): `<local path>`
- QAT binary: `<local path>` (`qat 2.7.0`, sha256 `10bd92940bb4de9fbdd4901acc87fd218c91d5bca4e617010f33dc04cd6336c9`)

## Machine-readable counts

| Metric | Value |
|---|---:|
| checks_total | 86 |
| passed | 83 |
| failed | 0 |
| skipped | 3 |
| tamper_rejections | 17 / 17 |
| independent_checks_total | 86 |
| duration_ms | 123649 |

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
| `ati_node_first_party` | False | False | **PASS** | 14 | 14 | 0 | 0 | 164 first-party assertions passed, 192 adversarial attacks, 0 failing suites (not counted as independent); NOTE checked-in tools/qat-ati/SHIP_REPORT.json says 169 assertions (fresh vs checked-in delta -5); discrepancy recorded in METRICS.json |
| `eat_cwt_fixtures_independent` | True | True | **SKIPPED** | 1 | 0 | 0 | 1 | SKIPPED: no EAT/CWT fixture found under repro/fixtures/eat/ or crates/qat-attest/ (awaiting feat/ati-eat merge or fixtures) |
| `passport_fixtures_independent` | True | True | **SKIPPED** | 1 | 0 | 0 | 1 | SKIPPED: no passport/disclosure/presentation fixture found under repro/fixtures/passport/ or crates/qat-passport/ (awaiting feat/ati-zk merge or fixtures) |
| `vm_receipts_independent` | True | True | **SKIPPED** | 1 | 0 | 0 | 1 | SKIPPED: no qat-vm receipt found under tools/qat-vm/evidence/ or repro/fixtures/vm/ (awaiting feat/ati-vm merge or fixtures) |
| `verifier_self_tests` | False | False | **PASS** | 1 | 1 | 0 | 0 | unittest ran 30 test(s), exit=0 |

## Fresh Aegis demo evidence

- Command: `<local path> aegis demo --out <local path> --json`
- Fresh directory: `<local path>`

| Bundle | Valid (Python) | Checks | Measured confinement | Receipt id / proof head |
|---|---|---:|---|---|
| `allowed.aegis.json` | True | 15/15 | True (`windows-appcontainer-job`) | receipt `3344b5f6ccb91b99e6e32ca75217081e4cbd78f602a9fcc98d799ca78182f0ac`; head `a0f039453715aff67bb70301549a6f5843f027e9237a2d06f230f852df321e5e` |
| `blocked.aegis.json` | True | 15/15 | True (`windows-appcontainer-job`) | receipt `59d4d024184eb4b14f0dfeadacd04ba5e3ed39c1ab2fdbc7420b59ef6c80b37d`; head `62491f5e9ff32909ca94ae1d55d568cb7b145de065cd53a5c36c6f67410d8d3f` |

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

- **Node ATI suite** (isolated copy): exit `0`, assertions passed `164`, adversarial attacks `192`, failing suites `0`, verdict `ALL GREEN — SHIPPABLE`. This is first-party test execution, not an independent verification claim.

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
| `attack-loop` | 0 | 0 |

- **Verifier self-tests**: `Ran 30 tests`, exit `0`, ok `True`.

## Optional fixtures

- `eat_cwt_fixtures_independent`: **SKIPPED** — SKIPPED: no EAT/CWT fixture found under repro/fixtures/eat/ or crates/qat-attest/ (awaiting feat/ati-eat merge or fixtures)
- `passport_fixtures_independent`: **SKIPPED** — SKIPPED: no passport/disclosure/presentation fixture found under repro/fixtures/passport/ or crates/qat-passport/ (awaiting feat/ati-zk merge or fixtures)
- `vm_receipts_independent`: **SKIPPED** — SKIPPED: no qat-vm receipt found under tools/qat-vm/evidence/ or repro/fixtures/vm/ (awaiting feat/ati-vm merge or fixtures)

Passport Bulletproofs limitation: the browser/WASM verifier remains the independent verifier for Bulletproofs range proofs. Python only checks the issuer Ed25519 signature and Merkle paths.

## Verified artifacts

| Artifact | Path | Bytes | SHA-256 |
|---|---|---:|---|
| fresh Aegis bundle (allowed) | `<local path>` | 34860 | `c75d33d836bbde9ef74f4b372ce708ab6965be8fc7fb79a9cdb7f4836dc37f0c` |
| fresh Sijill proof (allowed) | `<local path>` | 25657 | `1eabcc4f7c9765d12c0d5de13420978ed8f2fff736a57daaea1f010773edde43` |
| fresh Aegis bundle (blocked) | `<local path>` | 30065 | `d504d14de4959839e70399e9d61f6e329ce354c27ac8df571c4d9894b2100024` |
| fresh Sijill proof (blocked) | `<local path>` | 21339 | `c223b6a62295146252add0deb4035dd56fc1543323284fefc12c0ad24397a830` |
| captured Aegis fixture (allowed.aegis.json) | `<local path>` | 34863 | `d5d547b5295412dedb2c0734db364bd3c829130d924090e7a2f1d5638590d996` |
| captured Aegis fixture (blocked.aegis.json) | `<local path>` | 30059 | `5d29dae1c07f967fe862c7daee0f0a4848b97e66ca2e62ac3bdbcb61a303a934` |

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
    "sha256": "10bd92940bb4de9fbdd4901acc87fd218c91d5bca4e617010f33dc04cd6336c9",
    "bytes": 56153088,
    "version": "qat 2.7.0"
  },
  "git": {
    "head": "5a4f03987902d329469a004f3f1dd0e5f129134f",
    "branch": "feat/ati-repro",
    "dirty": true,
    "status_porcelain": [
      "?? repro/"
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
