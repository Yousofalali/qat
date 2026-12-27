# Aegis evidence for QAT v2.6.0

**Status: local self-measurement, not an independent audit and not a release asset.** This page summarizes the signed bundle in [`docs/release-evidence/aegis-preview/`](release-evidence/aegis-preview/README.md) produced by the proof-carrying evidence prototype in [`tools/evidence/`](../tools/evidence/README.md). The bundle was rebuilt from the clean v2.6.0 release commit and is committed with the release. It is signed with an ephemeral demo key, not anchored, and is not produced by the GitHub release workflow.

| | |
|---|---|
| Bundle | [`docs/release-evidence/aegis-preview/`](release-evidence/aegis-preview/README.md) — self-contained; 5 signed receipts, raw output, input copies, manifest and changelog |
| Release label / date | `2.6.0` / `2026-12-27` (UTC) |
| Generated (UTC) | `2026-12-27T04:31:41.545Z` |
| Git | `43dbe0ebe9aa7a5e4122a4c69281b1b05c9a54f8` on `main`, **clean** |
| Source tree | 70 files, LF-normalised digest `sha256:0350296a4c28374f977198d58dbc42ded4caf14b5f06efef479f7c757fc43ccb` |
| MANIFEST.json SHA-256 | `e621234d6ee7b94c753b7a023401d1a6eb2a172e7bba4c650e3fb2fc52244fb7` |
| Signing key | `ed25519-4b510bb60b9ec321`, origin **`ephemeral-demo`**, **not anchored** |
| Gate | **PASS** — profile `release`; 5/5 checks passed; 4/4 claims verified; 0 unverified; 0 waived |
| Host | Windows_NT 10.0.26300 (`win32-x64`), Node `v26.15.1`, cargo 1.101.0 (6b5fa4792 2026-12-16), rustc 1.101.0 (4fe83d837 2026-12-22), qat `qat 2.6.0` |

## What ran

All five checks executed on this host and their exact stdout/stderr bytes are in the bundle's `raw/` directory. Receipts are in-toto `Statement` wrappers with detached Ed25519 signatures.

| Check | Command | Receipt | Re-derived result |
|---|---|---|---|
| `aegis.tests` | `cargo test -p qat-aegis --locked` | `vr-SXC823BH4GP0KN93EZETPE7514` | exit 0; **46 tests, 46 passed, 0 failed, 0 ignored** (5 suites; Windows: 21 unit + 14 integration + 11 composition) |
| `aegis.bundle.allowed` | `target/debug/qat.exe aegis verify --json examples/aegis-demo/allowed.aegis.json` | `vr-7VCVWT60XYEETMPEQ672CEVTWR` | VALID; 14 checks passed, 0 failed; Allow / Committed; 2 written, 0 deleted; 2 effects; proof 4 records; self-consistent (no key pin) |
| `aegis.proof.allowed` | `target/debug/qat.exe proof verify examples/aegis-demo/allowed.qat-proof` | `vr-1XVP13AGTC2Z60BCDF70JX1838` | `ok: true`; 4 records; ledger key not pinned |
| `aegis.bundle.blocked` | `target/debug/qat.exe aegis verify --json examples/aegis-demo/blocked.aegis.json` | `vr-2083EB1HRVVEC6RSXTHCF374QG` | VALID; 14 checks passed, 0 failed; Block (`write_not_allowed`) / RolledBack; 0 written, 0 deleted; 1 effect; proof 7 records; self-consistent |
| `aegis.proof.blocked` | `target/debug/qat.exe proof verify examples/aegis-demo/blocked.qat-proof` | `vr-WF9AQHZTVWTEK4XPRSXNCX77ZW` | `ok: true`; 7 records; ledger key not pinned |

The four demo artifacts are tracked in [`examples/aegis-demo/`](../examples/aegis-demo/) so the checks run from a clean clone. They are historical fixtures from the pre-remediation demo; they still verify under the current, stricter verifier (which rejects unconfined transactions and incomplete rollbacks). A newly generated `qat aegis demo` uses a fresh in-memory ledger per transaction, so its blocked proof contains 3 records rather than the historical 7.

Claims verified by the gate:

1. **QATREL-2026-12-26-001** — `cargo test -p qat-aegis --locked` ran 46 tests on Windows: 46 passed, 0 failed, 0 ignored.
2. **QATREL-2026-12-26-002** — `qat aegis verify` reports the allowed `.aegis.json` bundle VALID after recomputing its proof, tree roots, effect diff, policy verdict and commit state: 14 checks passed, 0 failed, in self-consistent mode (no key pin).
3. **QATREL-2026-12-26-003** — `qat proof verify` confirms the allowed `.qat-proof` is unchanged since signing across 4 ledger records; the ledger key is not pinned.
4. **QATREL-2026-12-26-004** — `qat aegis verify` reports the blocked `.aegis.json` bundle VALID: 14 checks passed, 0 failed, with outcome Block and commit state RolledBack (blocked before apply; the disallowed write was not committed).

## Verify it yourself

From the repository root (Node ≥ 22, built-in crypto, no dependencies, no network):

```powershell
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --check-source
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --json
node tools/evidence/bin/evidence.mjs render docs/release-evidence/aegis-preview
```

Expected: exit 0, gate PASS, 5/5 checks and 4/4 claims; `--check-source` confirms the source snapshot covered by the bundle matches the tagged release tree (the source paths are `crates/qat-aegis/**`, `crates/qat-sandbox/**`, `crates/qat-cli/src/aegis.rs`, `examples/aegis-demo/**`, `Cargo.toml`, `Cargo.lock`, `verify/**`, `changes/unreleased/aegis.json` and `tools/evidence/**`). `--require-anchored` exits 2 because the demo key is not pinned in `verify/keys/`.

Verify the Aegis artifacts directly:

```powershell
target/debug/qat.exe aegis verify examples/aegis-demo/allowed.aegis.json
target/debug/qat.exe aegis verify examples/aegis-demo/blocked.aegis.json
target/debug/qat.exe proof verify examples/aegis-demo/allowed.qat-proof
```

## Honest trust limits

- **Ephemeral demo key.** The signing key is generated for this run and is not pinned in `verify/keys/`. The bundle proves internal consistency, not who produced it. Set `QAT_EVIDENCE_SIGNING_KEY` and pin its public key in `verify/keys/` for anchored evidence.
- **No independent reproduction (L2).** One Windows host ran each check once. No external party, CI-protected environment, Sigstore/GitHub attestation, transparency log or SLSA level is claimed.
- **Self-tests only.** `aegis.tests` is the `qat-aegis` crate's own suite on a debug profile. The proof and bundle checks run the local `qat` binary. Passing tests are not a proof of security.
- **The demo artifacts predate the remediation.** They are valid historical fixtures, not a statement that the pre-remediation tree was safe. The red-team report and [remediation status](../research/08-aegis-redteam-remediation.md) are the authoritative record of what broke and what changed.
- **Lens not part of this gate.** The browser Lens has a separate 40-check suite (including headless Chromium and Rust/JS differential); its results are not folded into this evidence bundle.
- **No release asset.** This bundle is not a GitHub Release asset, not a signed binary distribution, not a build-provenance attestation, and its rendered changelog is not the root changelog.

## Reproduce

```powershell
# qat-aegis suite
cargo test -p qat-aegis --locked

# rebuild this bundle (ephemeral key unless QAT_EVIDENCE_SIGNING_KEY is set)
node tools/evidence/bin/evidence.mjs build `
  --manifest verify/checks/aegis-preview.json `
  --policy verify/policy.json `
  --fragments changes/unreleased `
  --waivers verify/waivers.json `
  --out docs/release-evidence/aegis-preview --force
```

The claims and assertions live in [`changes/unreleased/aegis.json`](../changes/unreleased/aegis.json); the five check definitions live in [`verify/checks/aegis-preview.json`](../verify/checks/aegis-preview.json); the gate policy is [`verify/policy.json`](../verify/policy.json).
