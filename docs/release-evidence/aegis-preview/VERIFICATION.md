# Verification report — aegis-preview

**Gate: PASS** (profile `release`)

- Release date: `2026-12-26` · bundle generatedAt: `2026-12-27T01:32:44.332Z`
- Git: `e06127f064cc3f81d2d0f41ea5d1569457fb3387` on `feat/aegis-omega` (dirty: `false`)
- Policy: `qat-aegis-preview-policy-2026-12-26` · max claim level `L1` · required checks: `aegis.tests`, `aegis.bundle.allowed`, `aegis.proof.allowed`, `aegis.bundle.blocked`, `aegis.proof.blocked`
- Signing: `ed25519-dfb50eb99c85e53c` (origin `ephemeral-demo`, anchored `false`)
- Counts: 5/5 checks passed, 0 failed, 0 error; 4 claims verified, 0 unverified, 0 waived.

## Checks

| Check | Status | Exit | Expected | Duration (ms) | Receipt SHA-256 | Raw stdout |
|---|---|---|---|---|---|---|
| `aegis.tests` | pass | 0 | 0 | 25941 | `0eb4a9c0e9c761c8f6bf33a6d9fff7596ba8a14f3f36dc61cd9ff9138daf5850` | [raw/aegis.tests.stdout.txt](raw/aegis.tests.stdout.txt) |
| `aegis.bundle.allowed` | pass | 0 | 0 | 50 | `defd929d221b382825fa2cd6bdf6a1e99724fb58cb13b8ee2bc22f5e1d7056e7` | [raw/aegis.bundle.allowed.stdout.txt](raw/aegis.bundle.allowed.stdout.txt) |
| `aegis.proof.allowed` | pass | 0 | 0 | 45 | `3f1203cde34c7f8304842e3d96ef1d0742ad83ec0b42c9c5c4e852b6a96b9432` | [raw/aegis.proof.allowed.stdout.txt](raw/aegis.proof.allowed.stdout.txt) |
| `aegis.bundle.blocked` | pass | 0 | 0 | 40 | `18f68349eedbd4ca1205a5083f42bf6c925e220c2c13c1167b1d47b83ad8bf2e` | [raw/aegis.bundle.blocked.stdout.txt](raw/aegis.bundle.blocked.stdout.txt) |
| `aegis.proof.blocked` | pass | 0 | 0 | 38 | `d87e74c251119023b701da13bd3f1bb433745bec4f492a6cf374f6ad7a806efc` | [raw/aegis.proof.blocked.stdout.txt](raw/aegis.proof.blocked.stdout.txt) |

### Commands

```text
[aegis.tests] (cwd: .) $ cargo test -p qat-aegis --locked
[aegis.bundle.allowed] (cwd: .) $ target/debug/qat.exe aegis verify --json examples/aegis-demo/allowed.aegis.json
[aegis.proof.allowed] (cwd: .) $ target/debug/qat.exe proof verify examples/aegis-demo/allowed.qat-proof
[aegis.bundle.blocked] (cwd: .) $ target/debug/qat.exe aegis verify --json examples/aegis-demo/blocked.aegis.json
[aegis.proof.blocked] (cwd: .) $ target/debug/qat.exe proof verify examples/aegis-demo/blocked.qat-proof
```

### Producer limitations

- `aegis.tests`: Runs the qat-aegis crate's own unit and integration tests on the local host in the debug profile; no independent reproduction.
- `aegis.tests`: Counts are re-derived from cargo's `test result:` summary lines; timings and compiler diagnostics are not claims.
- `aegis.bundle.allowed`: Verified by the local qat binary: it recomputes ledger signatures, tree roots, diff, policy and commit state; it is not an independent verifier.
- `aegis.bundle.allowed`: The run has no key pin (`--public-key` absent), so the report says self-consistent (no key pin); the demo ledger key is not anchored.
- `aegis.proof.allowed`: Run without `--public-key`: qat reports the proof as unchanged since signing across the embedded ledger key but does not establish who signed it.
- `aegis.proof.allowed`: qat's own trust note adds that freshness and completeness are not proven by `qat proof verify`.
- `aegis.bundle.blocked`: Verified by the local qat binary in self-consistent mode (no key pin); the demo ledger key is not anchored.
- `aegis.bundle.blocked`: The bundle records a demo transaction whose write was blocked before apply (not committed); it does not prove Aegis behaviour on other inputs.
- `aegis.proof.blocked`: Run without `--public-key`: qat reports the proof as unchanged since signing across the embedded ledger key but does not establish who signed it.

## Claim gate

| Claim | Level | Status | Checks | Assertions holding | Reasons |
|---|---|---|---|---|---|
| `QATREL-2026-12-26-001` | L1 | verified | `aegis.tests` | 4/4 | — |
| `QATREL-2026-12-26-002` | L1 | verified | `aegis.bundle.allowed` | 9/9 | — |
| `QATREL-2026-12-26-003` | L1 | verified | `aegis.proof.allowed` | 3/3 | — |
| `QATREL-2026-12-26-004` | L1 | verified | `aegis.bundle.blocked` | 9/9 | — |

## Assertions re-derived from raw output

### QATREL-2026-12-26-001 · L1 — verified

- `[aegis.tests] result.tests_run equals 35` — actual `35` — holds: **true**
- `[aegis.tests] result.passed equals 35` — actual `35` — holds: **true**
- `[aegis.tests] result.failed equals 0` — actual `0` — holds: **true**
- `[aegis.tests] result.ignored equals 0` — actual `0` — holds: **true**
- Verdict: **verified** — all named checks passed and all assertions hold against recomputed raw output.

### QATREL-2026-12-26-002 · L1 — verified

- `[aegis.bundle.allowed] result.valid equals true` — actual `true` — holds: **true**
- `[aegis.bundle.allowed] result.verdict equals "VALID"` — actual `"VALID"` — holds: **true**
- `[aegis.bundle.allowed] result.checkCount equals 14` — actual `14` — holds: **true**
- `[aegis.bundle.allowed] result.passed equals 14` — actual `14` — holds: **true**
- `[aegis.bundle.allowed] result.failed equals 0` — actual `0` — holds: **true**
- `[aegis.bundle.allowed] result.keyPinned equals false` — actual `false` — holds: **true**
- `[aegis.bundle.allowed] result.verificationMode equals "self-consistent"` — actual `"self-consistent"` — holds: **true**
- `[aegis.bundle.allowed] result.outcome equals "Allow"` — actual `"Allow"` — holds: **true**
- `[aegis.bundle.allowed] result.commitState equals "Committed"` — actual `"Committed"` — holds: **true**
- Verdict: **verified** — all named checks passed and all assertions hold against recomputed raw output.

### QATREL-2026-12-26-003 · L1 — verified

- `[aegis.proof.allowed] result.ok equals true` — actual `true` — holds: **true**
- `[aegis.proof.allowed] result.records equals 4` — actual `4` — holds: **true**
- `[aegis.proof.allowed] result.keyPinned equals false` — actual `false` — holds: **true**
- Verdict: **verified** — all named checks passed and all assertions hold against recomputed raw output.

### QATREL-2026-12-26-004 · L1 — verified

- `[aegis.bundle.blocked] result.valid equals true` — actual `true` — holds: **true**
- `[aegis.bundle.blocked] result.verdict equals "VALID"` — actual `"VALID"` — holds: **true**
- `[aegis.bundle.blocked] result.checkCount equals 14` — actual `14` — holds: **true**
- `[aegis.bundle.blocked] result.passed equals 14` — actual `14` — holds: **true**
- `[aegis.bundle.blocked] result.failed equals 0` — actual `0` — holds: **true**
- `[aegis.bundle.blocked] result.outcome equals "Block"` — actual `"Block"` — holds: **true**
- `[aegis.bundle.blocked] result.commitState equals "RolledBack"` — actual `"RolledBack"` — holds: **true**
- `[aegis.bundle.blocked] result.written equals 0` — actual `0` — holds: **true**
- `[aegis.bundle.blocked] result.deleted equals 0` — actual `0` — holds: **true**
- Verdict: **verified** — all named checks passed and all assertions hold against recomputed raw output.

## Waivers

No waivers are configured for this bundle. A waiver would be listed here and would keep the gate blocked (fail-closed).

### Not claimed in this preview

- No SLSA build level or supply-chain attestation is claimed; the receipts are local Ed25519 signatures, not GitHub/Sigstore attestations.
- No independent reproduction (L2) is claimed: every check ran once on one Windows host against the recorded local working tree.
- The Aegis demo ledger key is not anchored to an external identity: `qat proof verify` ran without `--public-key`, and `qat aegis verify` reported self-consistent mode (no key pin).
- No formal verification, coverage, or vulnerability-free claim is made; the tests are the qat-aegis crate's own suite.
- The Aegis demo artifacts were produced by the demo harness; they show the mechanism on recorded inputs, not production behaviour.
- Generated: this bundle is signed with ephemeral demo Ed25519 key generated for this run (`ed25519-dfb50eb99c85e53c`, origin `ephemeral-demo`); the public key is not pinned in verify/keys, so signatures prove internal consistency since generation, not who produced the evidence.
- Generated: no GitHub/Sigstore attestation, transparency-log entry, independent reproduction (L2), formal proof (L3/L4), or SLSA build level is established by this bundle.

This report is deterministic: re-rendering it from the verified receipts reproduces the same bytes.

