# Aegis preview — release evidence

**Status: local self-measurement evidence; not an audit or supply-chain attestation.** This page summarizes the signed
[`docs/release-evidence/aegis-preview/`](release-evidence/aegis-preview/README.md) bundle produced by the
proof-carrying evidence prototype in [`tools/evidence/`](../tools/evidence/README.md) for the PR #84 rebuild on
top of QAT v2.6.0. Its rendered changelog is **not** merged into the root `CHANGELOG.md`, and the bundle is not
an independent audit or policy attestation.

| | |
|---|---|
| Bundle | [`docs/release-evidence/aegis-preview/`](release-evidence/aegis-preview/README.md) — self-contained; 6 signed receipts, raw output, input copies, manifest and changelog |
| Release label / date | `2.6.0` / `2026-12-27` (UTC) |
| Manifest headline | Aegis proof-of-effect evidence for QAT v2.6.0 (local self-measurement; not an audit). |
| Generated (UTC) | `2026-12-27T04:44:27.266Z` |
| Git | `f1c3a78c888905b241ba13bbcc7aa373f4f3faff` on `feat/aegis-auth-binding`, **dirty** |
| Source tree | 70 files, LF-normalised digest `sha256:ddced9c62b87ed518e55af295099ae3c15009103ce934c86a3dd5751352c54a3` |
| MANIFEST.json SHA-256 | `d07ecb6795e822d7aeaa9d0846ceadacf7b74e1070e66a3a63cebeac2439450c` |
| Signing key | `ed25519-a8018f36fd3d1bbd`, origin **`ephemeral-demo`**, **not anchored** |
| Gate | **PASS** — profile `release`; 6/6 checks passed; 5/5 claims verified; 0 unverified; 0 waived |
| Host | Windows 11 x64 (`Windows_NT 10.0.26300`), Node `v26.15.1`, cargo/rustc `cargo 1.101.0 (6b5fa4792 2026-12-16)` / `rustc 1.101.0 (4fe83d837 2026-12-22)`, qat `qat 2.6.0` |

## What ran

All 6 checks executed on this host and their exact stdout/stderr bytes are in the bundle's
`raw/` directory. Receipts are in-toto `Statement` wrappers with detached Ed25519 signatures.

| Check | Command | Receipt | Re-derived result |
|---|---|---|---|
| `aegis.tests` | `cargo test -p qat-aegis --locked` | `vr-MDZNPBW6VDB3MDD2QXBCND47M4` | exit 0; **48 tests, 48 passed, 0 failed, 0 ignored** (5 suites; Windows: 22 unit + 15 integration + 11 composition) |
| `aegis.bundle.allowed` | `qat aegis verify --json examples/aegis-demo/allowed.aegis.json` | `vr-369AFXZNTG972SFRZ22GCHX1M0` | VALID; 14 checks passed, 0 failed; Allow / Committed; 2 written, 0 deleted; 2 effects; proof 4 records; self-consistent (no key pin) |
| `aegis.proof.allowed` | `qat proof verify examples/aegis-demo/allowed.qat-proof` | `vr-N4DQK453D65KQ0CVJQRVQTAE78` | `ok: true`; 4 records; ledger key not pinned |
| `aegis.bundle.blocked` | `qat aegis verify --json examples/aegis-demo/blocked.aegis.json` | `vr-G26S73J7CH7CE4QZ7E831PPJTW` | VALID; 14 checks passed, 0 failed; Block (write_not_allowed) / RolledBack; 0 written, 0 deleted; 1 effect; proof 7 records; self-consistent |
| `aegis.proof.blocked` | `qat proof verify examples/aegis-demo/blocked.qat-proof` | `vr-T8ARXXBMPJYVBRDG3PC6ZCHPZ4` | `ok: true`; 7 records; ledger key not pinned |
| `aegis.bundle.bound` | `qat aegis verify --json --require-auth-binding --expect-auth-kind wag-token --expect-auth-digest <digest> docs/wasm/sample-bound.aegis.json` | `vr-H2NRT5Y0JPQNXKT5ZQ5NBXGGGM` | VALID; 15 checks passed, 0 failed, 0 issues; Allow / DryRun; receipt 2deeddba9170…; binding matches expected kind and digest; self-consistent (no key pin) |

The four demo artifacts are tracked in [`examples/aegis-demo/`](../examples/aegis-demo/) so the checks
run from a clean clone. They are historical fixtures from the pre-remediation demo; they still verify
under the current, stricter verifier (which rejects unconfined transactions and incomplete rollbacks).
A newly generated `qat aegis demo` uses a fresh in-memory ledger per transaction, so its blocked proof
contains 3 records rather than the historical 7. The bound sample is tracked at
[`docs/wasm/sample-bound.aegis.json`](wasm/sample-bound.aegis.json); it was generated with `--preview`
(no workspace commit), so its commit state is `DryRun`.

Claims verified by the gate:

1. **QATREL-2026-12-26-001** — `cargo test -p qat-aegis --locked` ran 48 tests on Windows: 48 passed, 0 failed, 0 ignored.
2. **QATREL-2026-12-26-002** — `qat aegis verify` reports the allowed `.aegis.json` bundle VALID after recomputing its proof, tree roots, effect diff, policy verdict and commit state: 14 checks passed, 0 failed, in self-consistent mode (no key pin).
3. **QATREL-2026-12-26-003** — `qat proof verify` confirms the allowed `.qat-proof` is unchanged since signing across 4 ledger records; the ledger key is not pinned.
4. **QATREL-2026-12-26-004** — `qat aegis verify` reports the blocked `.aegis.json` bundle VALID: 14 checks passed, 0 failed, with outcome Block and commit state RolledBack (blocked before apply; the disallowed write was not committed).
5. **QATREL-2026-12-26-005** — `qat aegis verify --json --require-auth-binding --expect-auth-kind wag-token --expect-auth-digest <expected digest> docs/wasm/sample-bound.aegis.json` reports the bound bundle VALID with 15 checks passed, 0 failed and 0 issues in self-consistent mode. The receipt's authorization binding is included in the receipt id, transaction node and signed Sijill proof and matches the expected kind and digest.

## Verify it yourself

From the repository root (Node ≥ 22, built-in crypto, no dependencies, no network):

```powershell
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --check-source
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --json
node tools/evidence/bin/evidence.mjs render docs/release-evidence/aegis-preview
```

Expected: exit 0, gate PASS, 6/6 checks and 5/5 claims; `--check-source` confirms the current source
snapshot matches the recorded source-tree digest. `--require-anchored` exits 2 because the demo key is
not pinned in `verify/keys/`.

Verify the Aegis artifacts directly:

```powershell
target/debug/qat.exe aegis verify examples/aegis-demo/allowed.aegis.json
target/debug/qat.exe aegis verify examples/aegis-demo/blocked.aegis.json
target/debug/qat.exe proof verify examples/aegis-demo/allowed.qat-proof
target/debug/qat.exe aegis verify --json --require-auth-binding \
  --expect-auth-kind wag-token --expect-auth-digest <hex> docs/wasm/sample-bound.aegis.json
```

## Honest trust limits

- **Ephemeral demo key.** The signing key is generated for this run and is not pinned in `verify/keys/`.
  The bundle proves internal consistency, not who produced it. Set `QAT_EVIDENCE_SIGNING_KEY` and pin
  its public key in `verify/keys/` for anchored evidence.
- **No independent reproduction (L2).** One Windows host ran each check once. No external party,
  CI-protected environment, Sigstore/GitHub attestation, transparency log or SLSA level is claimed.
- **Self-tests only.** `aegis.tests` is the `qat-aegis` crate's own suite on a debug profile. The proof
  and bundle checks run the local `qat` binary. Passing tests are not a proof of security.
- **Authorization binding is a hash commitment only.** The strict check proves the signed binding
  matches the expected kind and digest. It does not validate token/passport signatures, issuer,
  audience, expiry, revocation or proof of possession; it is not a mandatory control or the full
  proposed `qat-authorization-binding/1` / receipt-v2 profile.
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
the 6 check definitions live in [`verify/checks/aegis-preview.json`](../verify/checks/aegis-preview.json);
the gate policy is [`verify/policy.json`](../verify/policy.json).
