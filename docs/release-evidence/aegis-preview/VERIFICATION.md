# Verification report — aegis-preview

**Gate: PASS** (profile `release`)

- Release date: `2026-12-26` · bundle generatedAt: `2026-12-27T04:24:53.791Z`
- Git: `6d0870430d2c2e46312a9a8412e6b22685cd3c9f` on `feat/aegis-auth-binding` (dirty: `false`)
- Policy: `qat-aegis-preview-policy-2026-12-26` · max claim level `L1` · required checks: `aegis.tests`, `aegis.bundle.allowed`, `aegis.proof.allowed`, `aegis.bundle.blocked`, `aegis.proof.blocked`, `aegis.bundle.bound`
- Signing: `ed25519-23465e471ec4acdb` (origin `ephemeral-demo`, anchored `false`)
- Counts: 6/6 checks passed, 0 failed, 0 error; 5 claims verified, 0 unverified, 0 waived.

## Checks

| Check | Status | Exit | Expected | Duration (ms) | Receipt SHA-256 | Raw stdout |
|---|---|---|---|---|---|---|
| `aegis.tests` | pass | 0 | 0 | 130285 | `b0102513d49c2fb6318e9e835d17f322f05a600478a592b3ea4313cbf07a8c0e` | [raw/aegis.tests.stdout.txt](raw/aegis.tests.stdout.txt) |
| `aegis.bundle.allowed` | pass | 0 | 0 | 47 | `beff0003692f2cac838b53a30031dabd1cab1079757b44ea9d1d6efeba637bd3` | [raw/aegis.bundle.allowed.stdout.txt](raw/aegis.bundle.allowed.stdout.txt) |
| `aegis.proof.allowed` | pass | 0 | 0 | 39 | `4d56b6bc10f8ec43682e7c0f5d37513e9dfd9d62e8dda61493c99ceed4f9f2b4` | [raw/aegis.proof.allowed.stdout.txt](raw/aegis.proof.allowed.stdout.txt) |
| `aegis.bundle.blocked` | pass | 0 | 0 | 42 | `028abe35cca93cca70e21ff376644c976947fea00d7d17d76c6ab9b54e1638a3` | [raw/aegis.bundle.blocked.stdout.txt](raw/aegis.bundle.blocked.stdout.txt) |
| `aegis.proof.blocked` | pass | 0 | 0 | 39 | `dd17c5c10a68dbf52a79c6bf3243157a16ad35d51aac096420ca0108ff7377a6` | [raw/aegis.proof.blocked.stdout.txt](raw/aegis.proof.blocked.stdout.txt) |
| `aegis.bundle.bound` | pass | 0 | 0 | 39 | `4ebbcd0042a5549cfa817179341e8d889386844f4da17954d4694ff7c66244f9` | [raw/aegis.bundle.bound.stdout.txt](raw/aegis.bundle.bound.stdout.txt) |

### Commands

```text
[aegis.tests] (cwd: .) $ cargo test -p qat-aegis --locked
[aegis.bundle.allowed] (cwd: .) $ target/debug/qat.exe aegis verify --json examples/aegis-demo/allowed.aegis.json
[aegis.proof.allowed] (cwd: .) $ target/debug/qat.exe proof verify examples/aegis-demo/allowed.qat-proof
[aegis.bundle.blocked] (cwd: .) $ target/debug/qat.exe aegis verify --json examples/aegis-demo/blocked.aegis.json
[aegis.proof.blocked] (cwd: .) $ target/debug/qat.exe proof verify examples/aegis-demo/blocked.qat-proof
[aegis.bundle.bound] (cwd: .) $ target/debug/qat.exe aegis verify --json --require-auth-binding --expect-auth-kind wag-token --expect-auth-digest f6236c236f2febcf9ece17840e72751282dcef9cb2ea5e23229a802b005dd61c docs/wasm/sample-bound.aegis.json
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
- `aegis.bundle.bound`: Verified by the local qat binary: the binding is a SHA-256 hash commitment over a synthetic token text used for the demo; it is not a real WAG token.
- `aegis.bundle.bound`: The verifier checks the signed binding's shape and its match to the expected kind/digest; it does not validate token or passport signatures, expiry, issuer, audience, revocation or proof of possession.
- `aegis.bundle.bound`: The run has no key pin (`--public-key` absent), so the report says self-consistent (no key pin); the demo ledger key is not anchored.

## Claim gate

| Claim | Level | Status | Checks | Assertions holding | Reasons |
|---|---|---|---|---|---|
| `QATREL-2026-12-26-001` | L1 | verified | `aegis.tests` | 4/4 | — |
| `QATREL-2026-12-26-002` | L1 | verified | `aegis.bundle.allowed` | 9/9 | — |
| `QATREL-2026-12-26-003` | L1 | verified | `aegis.proof.allowed` | 3/3 | — |
| `QATREL-2026-12-26-004` | L1 | verified | `aegis.bundle.blocked` | 9/9 | — |
| `QATREL-2026-12-26-005` | L1 | verified | `aegis.bundle.bound` | 11/11 | — |

## Assertions re-derived from raw output

### QATREL-2026-12-26-001 · L1 — verified

- `[aegis.tests] result.tests_run equals 48` — actual `48` — holds: **true**
- `[aegis.tests] result.passed equals 48` — actual `48` — holds: **true**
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

### QATREL-2026-12-26-005 · L1 — verified

- `[aegis.bundle.bound] result.valid equals true` — actual `true` — holds: **true**
- `[aegis.bundle.bound] result.verdict equals "VALID"` — actual `"VALID"` — holds: **true**
- `[aegis.bundle.bound] result.receiptId equals "2deeddba917074711d60f102db89945f86104103b2067c9562055d94e30cdde5"` — actual `"2deeddba917074711d60f102db89945f86104103b2067c9562055d94e30cdde5"` — holds: **true**
- `[aegis.bundle.bound] result.checkCount equals 15` — actual `15` — holds: **true**
- `[aegis.bundle.bound] result.passed equals 15` — actual `15` — holds: **true**
- `[aegis.bundle.bound] result.failed equals 0` — actual `0` — holds: **true**
- `[aegis.bundle.bound] result.issues equals 0` — actual `0` — holds: **true**
- `[aegis.bundle.bound] result.keyPinned equals false` — actual `false` — holds: **true**
- `[aegis.bundle.bound] result.verificationMode equals "self-consistent"` — actual `"self-consistent"` — holds: **true**
- `[aegis.bundle.bound] result.outcome equals "Allow"` — actual `"Allow"` — holds: **true**
- `[aegis.bundle.bound] result.commitState equals "DryRun"` — actual `"DryRun"` — holds: **true**
- Verdict: **verified** — all named checks passed and all assertions hold against recomputed raw output.

## Waivers

No waivers are configured for this bundle. A waiver would be listed here and would keep the gate blocked (fail-closed).

### Not claimed in this preview

- No SLSA build level or supply-chain attestation is claimed; the receipts are local Ed25519 signatures, not GitHub/Sigstore attestations.
- No independent reproduction (L2) is claimed: every check ran once on one Windows host against the recorded local working tree.
- The Aegis demo ledger key is not anchored to an external identity: `qat proof verify` ran without `--public-key`, and `qat aegis verify` reported self-consistent mode (no key pin).
- No formal verification, coverage, or vulnerability-free claim is made; the tests are the qat-aegis crate's own suite.
- The Aegis demo artifacts were produced by the demo harness; they show the mechanism on recorded inputs, not production behaviour.
- Generated: this bundle is signed with ephemeral demo Ed25519 key generated for this run (`ed25519-23465e471ec4acdb`, origin `ephemeral-demo`); the public key is not pinned in verify/keys, so signatures prove internal consistency since generation, not who produced the evidence.
- Generated: no GitHub/Sigstore attestation, transparency-log entry, independent reproduction (L2), formal proof (L3/L4), or SLSA build level is established by this bundle.

This report is deterministic: re-rendering it from the verified receipts reproduces the same bytes.

