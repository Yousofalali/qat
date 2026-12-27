## [2.6.0] - 2026-12-27

**Aegis proof-of-effect evidence for QAT v2.6.0 (local self-measurement; not an audit).** Every number below re-derives from a signed receipt; claims that could not be verified are listed under *Not claimed*.

### Added

- **Aegis test suite** — `cargo test -p qat-aegis --locked` ran 48 tests on Windows: 48 passed, 0 failed, 0 ignored. Evidence: [QATREL-2026-12-26-001 · L1](docs/release-evidence/aegis-preview/README.md#qatrel-2026-12-26-001) · [receipt](docs/release-evidence/aegis-preview/receipts/aegis.tests.json)
- **Allowed transaction verification** — `qat aegis verify` reports the allowed `.aegis.json` bundle VALID after recomputing its proof, tree roots, effect diff, policy verdict and commit state: 14 checks passed, 0 failed, in self-consistent mode (no key pin). Evidence: [QATREL-2026-12-26-002 · L1](docs/release-evidence/aegis-preview/README.md#qatrel-2026-12-26-002) · [receipt](docs/release-evidence/aegis-preview/receipts/aegis.bundle.allowed.json)
- **Allowed proof verification** — `qat proof verify` confirms the allowed `.qat-proof` is unchanged since signing across 4 ledger records; the ledger key is not pinned. Evidence: [QATREL-2026-12-26-003 · L1](docs/release-evidence/aegis-preview/README.md#qatrel-2026-12-26-003) · [receipt](docs/release-evidence/aegis-preview/receipts/aegis.proof.allowed.json)
- **Blocked transaction rollback** — `qat aegis verify` reports the blocked `.aegis.json` bundle VALID: 14 checks passed, 0 failed, with outcome Block and commit state RolledBack (blocked before apply; the disallowed write was not committed). Evidence: [QATREL-2026-12-26-004 · L1](docs/release-evidence/aegis-preview/README.md#qatrel-2026-12-26-004) · [receipt](docs/release-evidence/aegis-preview/receipts/aegis.bundle.blocked.json)
- **Strict authorization-binding verification** — `qat aegis verify --json --require-auth-binding --expect-auth-kind wag-token --expect-auth-digest <expected digest> docs/wasm/sample-bound.aegis.json` reports the bound bundle VALID with 15 checks passed, 0 failed and 0 issues in self-consistent mode. The receipt's authorization binding is included in the receipt id, transaction node and signed Sijill proof and matches the expected kind and digest. Evidence: [QATREL-2026-12-26-005 · L1](docs/release-evidence/aegis-preview/README.md#qatrel-2026-12-26-005) · [receipt](docs/release-evidence/aegis-preview/receipts/aegis.bundle.bound.json)
- **Windows sandbox confinement and kernel memory ceiling** — `cargo test -p qat-sandbox --locked` ran 17 tests on Windows: 17 passed, 0 failed, 0 ignored, including the Windows AppContainer confinement suite and the kernel-enforced Job Object memory-ceiling test. Evidence: [QATREL-2026-12-26-006 · L1](docs/release-evidence/aegis-preview/README.md#qatrel-2026-12-26-006) · [receipt](docs/release-evidence/aegis-preview/receipts/sandbox.tests.json)

### Not claimed in this preview

- No SLSA build level or supply-chain attestation is claimed; the receipts are local Ed25519 signatures, not GitHub/Sigstore attestations.
- No independent reproduction (L2) is claimed: every check ran once on one Windows host against the recorded local working tree.
- The Aegis demo ledger key is not anchored to an external identity: `qat proof verify` ran without `--public-key`, and `qat aegis verify` reported self-consistent mode (no key pin).
- No formal verification, coverage, or vulnerability-free claim is made; the tests are the qat-aegis crate's own suite and the qat-sandbox crate's own confinement tests.
- The Aegis demo artifacts were produced by the demo harness; they show the mechanism on recorded inputs, not production behaviour.
- Generated: this bundle is signed with ephemeral demo Ed25519 key generated for this run (`ed25519-fb58a02fca3d6316`, origin `ephemeral-demo`); the public key is not pinned in verify/keys, so signatures prove internal consistency since generation, not who produced the evidence.
- Generated: no GitHub/Sigstore attestation, transparency-log entry, independent reproduction (L2), formal proof (L3/L4), or SLSA build level is established by this bundle.
