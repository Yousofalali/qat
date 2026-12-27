# Aegis preview — release evidence

**Status: preview / local evidence, not a release.** This page summarizes the signed
[`docs/release-evidence/aegis-preview/`](release-evidence/aegis-preview/README.md) bundle produced by the
proof-carrying evidence prototype in [`tools/evidence/`](../tools/evidence/README.md). It is not a tagged
release, and its rendered changelog was **not** merged into the root `CHANGELOG.md`.

| | |
|---|---|
| Bundle | [`docs/release-evidence/aegis-preview/`](release-evidence/aegis-preview/README.md) — self-contained; 5 signed receipts, raw output, input copies, manifest and changelog |
| Release label / date | `aegis-preview` / `2026-12-26` (UTC) |
| Generated (UTC) | `2026-12-27T03:06:59.954Z` |
| Git | `ea501bde07141dcde16cadd24af417f196d8c5e1` on `feat/aegis-omega`, **clean** |
| Source tree | 70 files, LF-normalised digest `sha256:425e0dfdf3deeb78ea2c9455d9e55606fef40cd38270e2555b1823b8a2477e3a` |
| MANIFEST.json SHA-256 | `32d27bf75880dec5a756d2e2b47faf5e35869cccebf45ed39f3c2aef16caf24c` |
| Signing key | `ed25519-4493df83b655e0db`, origin **`ephemeral-demo`**, **not anchored** |
| Gate | **PASS** — profile `release`; 5/5 checks passed; 4/4 claims verified; 0 unverified; 0 waived |
| Host | Windows 11 x64 (`Windows_NT 10.0.26300`), Node `v26.15.1`, cargo/rustc `1.101.0`, qat `2.5.1` |

## What ran

All five checks executed on this host and their exact stdout/stderr bytes are in the bundle's
`raw/` directory. Receipts are in-toto `Statement` wrappers with detached Ed25519 signatures.

| Check | Command | Receipt | Re-derived result |
|---|---|---|---|
| `aegis.tests` | `cargo test -p qat-aegis --locked` | `vr-K6R67KRNDZ04S16T6N8722K1XC` | exit 0; **46 tests, 46 passed, 0 failed, 0 ignored** (5 suites; Windows: 21 unit + 14 integration + 11 composition) |
| `aegis.bundle.allowed` | `qat aegis verify --json examples/aegis-demo/allowed.aegis.json` | `vr-MXPS8PZTY1A986F35172P208D4` | VALID; 14 checks passed, 0 failed; Allow / Committed; 2 written, 0 deleted; 2 effects; proof 4 records; self-consistent (no key pin) |
| `aegis.proof.allowed` | `qat proof verify examples/aegis-demo/allowed.qat-proof` | `vr-8H1GZX3ADZXJGSKE1AAW8K4P6M` | `ok: true`; 4 records; ledger key not pinned |
| `aegis.bundle.blocked` | `qat aegis verify --json examples/aegis-demo/blocked.aegis.json` | `vr-NAC1GSR9RH5G6DE861TJF0Z6RR` | VALID; 14 checks passed, 0 failed; Block (`["write_not_allowed"]`) / RolledBack; 0 written, 0 deleted; 1 effect; proof 7 records; self-consistent |
| `aegis.proof.blocked` | `qat proof verify examples/aegis-demo/blocked.qat-proof` | `vr-C8TDHW11NB58E73YSGVYJ9J0TC` | `ok: true`; 7 records; ledger key not pinned |

The four demo artifacts are tracked in [`examples/aegis-demo/`](../examples/aegis-demo/) so the checks
run from a clean clone. They are historical fixtures from the pre-remediation demo; they still verify
under the current, stricter verifier (which rejects unconfined transactions and incomplete rollbacks).
A newly generated `qat aegis demo` uses a fresh in-memory ledger per transaction, so its blocked proof
contains 3 records rather than the historical 7.

Claims verified by the gate:

1. **QATREL-2026-12-26-001** — `cargo test -p qat-aegis --locked` ran 46 tests on Windows: 46 passed, 0 failed, 0 ignored.
2. **QATREL-2026-12-26-002** — allowed bundle verifies as VALID (14/14), Allow/Committed, self-consistent.
3. **QATREL-2026-12-26-003** — allowed proof verifies unchanged across 4 records, key unpinned.
4. **QATREL-2026-12-26-004** — blocked bundle verifies as VALID (14/14), Block/RolledBack (blocked before apply; not committed), self-consistent.

## Verify it yourself

From the repository root (Node ≥ 22, built-in crypto, no dependencies, no network):

```powershell
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --check-source
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --json
node tools/evidence/bin/evidence.mjs render docs/release-evidence/aegis-preview
```

Expected: exit 0, gate PASS, 5/5 checks and 4/4 claims; `--check-source` confirms the current source
snapshot matches the recorded source-tree digest. `--require-anchored` exits 2 because the demo key is
not pinned in `verify/keys/`.

Verify the Aegis artifacts directly:

```powershell
target/debug/qat.exe aegis verify examples/aegis-demo/allowed.aegis.json
target/debug/qat.exe aegis verify examples/aegis-demo/blocked.aegis.json
target/debug/qat.exe proof verify examples/aegis-demo/allowed.qat-proof
```

## Honest trust limits

- **Ephemeral demo key.** The signing key is generated for this run and is not pinned in `verify/keys/`.
  The bundle proves internal consistency, not who produced it. Set `QAT_EVIDENCE_SIGNING_KEY` and pin
  its public key in `verify/keys/` for anchored evidence.
- **No independent reproduction (L2).** One Windows host ran each check once. No external party,
  CI-protected environment, Sigstore/GitHub attestation, transparency log or SLSA level is claimed.
- **Self-tests only.** `aegis.tests` is the `qat-aegis` crate's own suite on a debug profile. The proof
  and bundle checks run the local `qat` binary. Passing tests are not a proof of security.
- **The demo artifacts predate the remediation.** They are valid historical fixtures, not a statement
  that the pre-remediation tree was safe. The red-team report and
  [remediation status](../research/08-aegis-redteam-remediation.md) are the authoritative record of
  what broke and what changed.
- **Lens not part of this gate.** The browser Lens has a separate 40-check suite (including headless
  Chromium and Rust/JS differential); its results are not folded into this evidence bundle.
- **No release.** This bundle is not a GitHub Release asset, not a signed binary distribution, and not
  a root changelog entry.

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

The claims and assertions live in [`changes/unreleased/aegis.json`](../changes/unreleased/aegis.json);
the five check definitions live in [`verify/checks/aegis-preview.json`](../verify/checks/aegis-preview.json);
the gate policy is [`verify/policy.json`](../verify/policy.json).
