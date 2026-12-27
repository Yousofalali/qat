# QAT release evidence — 2.6.0

> **Preview / local evidence — not a release artifact.** This is a prototype demonstration captured from the local working tree. It is not a tagged release, and its rendered changelog has not been merged into `CHANGELOG.md`.

- **Generated:** `2026-12-27T05:47:06.252Z`
- **Git:** `a655aa17a8d07d3220f6c1bfaa3bae45e9c055c9` on `feat/kernel-memory-limit` (dirty: `false`) — clean tree at the recorded commit
- **Source tree digest:** `sha256:d1e0deee3a64373d76229c33ef8873e7d96f75f16c2d1caae4f21198a475de8e` over 70 files (LF-normalised text, exact bytes for binaries; see `source-tree.json`)
- **Verifier:** tools/evidence on Node `v26.15.1`, `win32-x64`
- **Policy:** `qat-aegis-preview-policy-2026-12-26` (profile `release`), SHA-256 `b372419b1e41c4fe2c03075b0e55894e630e2a40544c957dea5e22ecd59d9d51`

This directory is a self-contained Release Evidence Bundle (REB): 7 signed Verification Receipts, their raw stdout/stderr, hashed input artifacts, the signed manifest, and a changelog rendered only from verified claims.

Verify it offline (Node >= 22, built-in crypto, no dependencies, no network):

```powershell
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview
```

## Gate

Gate: **PASS** — profile `release`; checks 7/7 passed; claims: 6 verified, 0 unverified, 0 waived.

Every required check passed and every claim was re-derived from the captured raw outputs.

### Checks

| Check | Required | Status | Exit | Receipt |
|---|---|---|---|---|
| `aegis.tests` | yes | pass | 0 | [receipts/aegis.tests.json](receipts/aegis.tests.json) |
| `aegis.bundle.allowed` | yes | pass | 0 | [receipts/aegis.bundle.allowed.json](receipts/aegis.bundle.allowed.json) |
| `aegis.proof.allowed` | yes | pass | 0 | [receipts/aegis.proof.allowed.json](receipts/aegis.proof.allowed.json) |
| `aegis.bundle.blocked` | yes | pass | 0 | [receipts/aegis.bundle.blocked.json](receipts/aegis.bundle.blocked.json) |
| `aegis.proof.blocked` | yes | pass | 0 | [receipts/aegis.proof.blocked.json](receipts/aegis.proof.blocked.json) |
| `aegis.bundle.bound` | yes | pass | 0 | [receipts/aegis.bundle.bound.json](receipts/aegis.bundle.bound.json) |
| `sandbox.tests` | yes | pass | 0 | [receipts/sandbox.tests.json](receipts/sandbox.tests.json) |

## Claims

<a id="qatrel-2026-12-26-001"></a>
### QATREL-2026-12-26-001 · L1 — verified

**Aegis test suite** — `cargo test -p qat-aegis --locked` ran 48 tests on Windows: 48 passed, 0 failed, 0 ignored.

- Checks: `aegis.tests`
- Receipts: [receipts/aegis.tests.json](receipts/aegis.tests.json) (`sha256:0846d4fabf324e2ad86f5c0a64bcf080c6e1be484ceb6028c151c366a5a6d7f3`)
- Assertions: 4/4 re-derived true — see [VERIFICATION.md](VERIFICATION.md)
- Caveats: Single Windows host, debug test profile, the crate's own tests only. No independent reproduction (L2) is claimed.

<a id="qatrel-2026-12-26-002"></a>
### QATREL-2026-12-26-002 · L1 — verified

**Allowed transaction verification** — `qat aegis verify` reports the allowed `.aegis.json` bundle VALID after recomputing its proof, tree roots, effect diff, policy verdict and commit state: 14 checks passed, 0 failed, in self-consistent mode (no key pin).

- Checks: `aegis.bundle.allowed`
- Receipts: [receipts/aegis.bundle.allowed.json](receipts/aegis.bundle.allowed.json) (`sha256:83a6547ed5be357a0137f5498915f675bcab0d79bf0d6ac7dc538e79dac62f67`)
- Assertions: 9/9 re-derived true — see [VERIFICATION.md](VERIFICATION.md)
- Caveats: Self-consistent verification under the bundle's own ledger key on this host; not an external audit and not an identity check.

<a id="qatrel-2026-12-26-003"></a>
### QATREL-2026-12-26-003 · L1 — verified

**Allowed proof verification** — `qat proof verify` confirms the allowed `.qat-proof` is unchanged since signing across 4 ledger records; the ledger key is not pinned.

- Checks: `aegis.proof.allowed`
- Receipts: [receipts/aegis.proof.allowed.json](receipts/aegis.proof.allowed.json) (`sha256:407d098c24088a828275e313515318557f6b02df5c599c419ba1b721f3e141c3`)
- Assertions: 3/3 re-derived true — see [VERIFICATION.md](VERIFICATION.md)
- Caveats: No --public-key was supplied; qat's trust note says freshness and completeness are not proven.

<a id="qatrel-2026-12-26-004"></a>
### QATREL-2026-12-26-004 · L1 — verified

**Blocked transaction rollback** — `qat aegis verify` reports the blocked `.aegis.json` bundle VALID: 14 checks passed, 0 failed, with outcome Block and commit state RolledBack (blocked before apply; the disallowed write was not committed).

- Checks: `aegis.bundle.blocked`
- Receipts: [receipts/aegis.bundle.blocked.json](receipts/aegis.bundle.blocked.json) (`sha256:5f258972c3ab49e7148e165a6e3af59b6b6878c7b5b88bf536b293836e7505aa`)
- Assertions: 9/9 re-derived true — see [VERIFICATION.md](VERIFICATION.md)
- Caveats: Recorded demo transaction; the blocked proof was verified offline by the same local qat binary, and the ledger key is not pinned.

<a id="qatrel-2026-12-26-005"></a>
### QATREL-2026-12-26-005 · L1 — verified

**Strict authorization-binding verification** — `qat aegis verify --json --require-auth-binding --expect-auth-kind wag-token --expect-auth-digest <expected digest> docs/wasm/sample-bound.aegis.json` reports the bound bundle VALID with 15 checks passed, 0 failed and 0 issues in self-consistent mode. The receipt's authorization binding is included in the receipt id, transaction node and signed Sijill proof and matches the expected kind and digest.

- Checks: `aegis.bundle.bound`
- Receipts: [receipts/aegis.bundle.bound.json](receipts/aegis.bundle.bound.json) (`sha256:c6f9f43e86b9318375a295ed576cef9b6f548911aab41a14678aff52d4112894`)
- Assertions: 11/11 re-derived true — see [VERIFICATION.md](VERIFICATION.md)
- Caveats: Hash commitment only: the digest is the SHA-256 of a synthetic token text created for the demo, not a real WAG token. The sample was produced with `--preview` (no workspace commit), so its commit state is DryRun rather than Committed. Verification checks that the signed binding matches the expected kind and digest; it does not validate token/passport signatures, expiry, issuer, audience, revocation or proof of possession. The run has no key pin, so the ledger key remains self-consistent rather than identity-anchored.

<a id="qatrel-2026-12-26-006"></a>
### QATREL-2026-12-26-006 · L1 — verified

**Windows sandbox confinement and kernel memory ceiling** — `cargo test -p qat-sandbox --locked` ran 17 tests on Windows: 17 passed, 0 failed, 0 ignored, including the Windows AppContainer confinement suite and the kernel-enforced Job Object memory-ceiling test.

- Checks: `sandbox.tests`
- Receipts: [receipts/sandbox.tests.json](receipts/sandbox.tests.json) (`sha256:396b220a5aa809422bb259d48a1e2327a8e68851697175181e96742296f1a9ce`)
- Assertions: 5/5 re-derived true — see [VERIFICATION.md](VERIFICATION.md)
- Caveats: Self-tests on one Windows host. The memory-ceiling test runs a confined child under a 128 MiB Job Object limit and checks that an 8 MiB allocation is reported as ALLOC_OK while a 512 MiB allocation is not; the kernel rejects the over-limit allocation. This demonstrates the limit path, not absence of sandbox escapes or a CPU/disk/GPU quota.

### Not claimed in this preview

- No SLSA build level or supply-chain attestation is claimed; the receipts are local Ed25519 signatures, not GitHub/Sigstore attestations.
- No independent reproduction (L2) is claimed: every check ran once on one Windows host against the recorded local working tree.
- The Aegis demo ledger key is not anchored to an external identity: `qat proof verify` ran without `--public-key`, and `qat aegis verify` reported self-consistent mode (no key pin).
- No formal verification, coverage, or vulnerability-free claim is made; the tests are the qat-aegis crate's own suite and the qat-sandbox crate's own confinement tests.
- The Aegis demo artifacts were produced by the demo harness; they show the mechanism on recorded inputs, not production behaviour.
- Generated: this bundle is signed with ephemeral demo Ed25519 key generated for this run (`ed25519-fb58a02fca3d6316`, origin `ephemeral-demo`); the public key is not pinned in verify/keys, so signatures prove internal consistency since generation, not who produced the evidence.
- Generated: no GitHub/Sigstore attestation, transparency-log entry, independent reproduction (L2), formal proof (L3/L4), or SLSA build level is established by this bundle.

## How this bundle is signed

- **Key:** `ed25519-fb58a02fca3d6316` (origin `ephemeral-demo`), anchored: `false`
- **Key label:** ephemeral demo Ed25519 key generated for this run
- **Warning:** Ephemeral demo key: it is not a CI identity, is not persisted, and is not pinned in verify/keys. A valid signature proves internal consistency since this run, not who produced the evidence. Set QAT_EVIDENCE_SIGNING_KEY and pin its public key in verify/keys for anchored evidence.
- Each receipt is an in-toto Statement v1 wrapper (predicateType `https://qat.steadywrk.app/attestations/verification-receipt/v1`) with a detached Ed25519 signature file; the manifest is signed over its canonical JSON; `SHA256SUMS` lists every file.
- A valid signature proves the bundle matches what this key signed since generation. It does not prove who controlled the key, that the runner or verifier was uncompromised, or that the checks are sufficient.

## Trust limits

- This is a local prototype, not an independent verification. The same host generated the evidence and the receipts.
- No GitHub artifact attestation, Sigstore/Rekor entry, SLSA build level, Kani/Verus proof, or second-host reproduction is claimed.
- Producer limitations are recorded per check in `VERIFICATION.md`. For the Aegis preview, `qat proof verify` ran without `--public-key` and `qat aegis verify` reported self-consistent mode (no key pin); those checks establish internal consistency, not signer identity.
- A digit in a claim is only a claim when an assertion value covers it. `not_claimed` items and unverified/waived claims are excluded from verified release notes.
- The checks manifest, policy, waivers, fragments, Node runtime, Ed25519 implementation, parsers and verifier are part of the trusted computing base.

## Environment

| Tool | Version | Digest |
|---|---|---|
| node | v26.15.1 | (process runtime) |
| qat | qat 2.6.0 | `sha256:4ddaa7572fb2785b2fec2d62b68b2f316391726ac5e2d2bfd1298bbd3106a11d` |
| cargo | cargo 1.101.0 (6b5fa4792 2026-12-16) | — |
| rustc | rustc 1.101.0 (4fe83d837 2026-12-22) | — |

## Captured input artifacts

| Bundle path | Source | SHA-256 | Size |
|---|---|---|---|
| `inputs/docs/wasm/sample-bound.aegis.json` | `docs/wasm/sample-bound.aegis.json` | `a0db82e54527a4221275e5b3f916b7a1b161252b33bbe120d3db08653aa82e3b` | 28397 |
| `inputs/examples/aegis-demo/allowed.aegis.json` | `examples/aegis-demo/allowed.aegis.json` | `56bcb003be3602aeb8bec66f97ab792d427f9a633725ff6121f8583c1577ca42` | 34336 |
| `inputs/examples/aegis-demo/allowed.qat-proof` | `examples/aegis-demo/allowed.qat-proof` | `b098d69b0b3a41577096b7b6510a52a26a3dfbe4d6e68600b2978768d141654f` | 25301 |
| `inputs/examples/aegis-demo/blocked.aegis.json` | `examples/aegis-demo/blocked.aegis.json` | `de1ce8c4564504f2f98c92cd360c2633601a4f1505a0884007c5650e04f08325` | 55303 |
| `inputs/examples/aegis-demo/blocked.qat-proof` | `examples/aegis-demo/blocked.qat-proof` | `5093e13c046fb7416d6773e4f2d75a50beb7e19dba85fa1817eb2669b16cd476` | 45695 |

## Bundle layout

- `MANIFEST.json` — signed index: release, git, environment, source tree, checks, claims, gate, files, signature.
- `SHA256SUMS` — SHA-256 of every file in this directory (including `MANIFEST.json`, excluding itself).
- `receipts/` — one in-toto Statement and one detached Ed25519 signature per check.
- `raw/` — exact stdout/stderr bytes captured for each check; assertions are re-derived from these.
- `inputs/` — copies of the artifacts the checks verified, hashed in the receipts.
- `config/` — frozen copies of the checks manifest, policy, waivers and changelog fragments used.
- `source-tree.json` — source files + LF-normalised hashes bound by every receipt (`issuer.treeSha256`).
- `CHANGELOG.md` — deterministic changelog section rendered only from verified claims.
- `VERIFICATION.md` — gate report, check/claim tables and every re-derived assertion.
- `VERIFY.md` — offline verification steps and exit codes.
- `CHANGELOG.evidence.json` — machine-readable claim/receipt/rendered-file evidence record.

## Regenerate

From the repository root:

```powershell
node tools/evidence/bin/evidence.mjs build --manifest verify/checks/aegis-preview.json --policy verify/policy.json --fragments changes/unreleased --waivers verify/waivers.json --out docs/release-evidence/aegis-preview --force
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --check-source
```

Rebuilding without `QAT_EVIDENCE_SIGNING_KEY` generates a new ephemeral demo key; the committed bundle verifies with the key embedded in its manifest until it is rebuilt or pinned.

