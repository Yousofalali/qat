# Verification report — 2.7.0

**Gate: PASS** (profile `release`)

- Release date: `2026-12-27` · bundle generatedAt: `2026-12-27T06:21:26.305Z`
- Git: `e3d22bb30405b37166ef1247aebc58b038dc5ff4` on `release/v2.7.0` (dirty: `false`)
- Policy: `qat-aegis-preview-policy-2026-12-26` · max claim level `L1` · required checks: `aegis.tests`, `aegis.bundle.allowed`, `aegis.proof.allowed`, `aegis.bundle.blocked`, `aegis.proof.blocked`, `aegis.bundle.bound`, `sandbox.tests`
- Signing: `ed25519-beb2eae4d5a531ce` (origin `ci-env`, anchored `true`)
- Counts: 7/7 checks passed, 0 failed, 0 error; 6 claims verified, 0 unverified, 0 waived.

## Checks

| Check | Status | Exit | Expected | Duration (ms) | Receipt SHA-256 | Raw stdout |
|---|---|---|---|---|---|---|
| `aegis.tests` | pass | 0 | 0 | 24705 | `c235107fd57ac26a66cb649cc45947d925f26dbf9be9989fd960465cad70a2ac` | [raw/aegis.tests.stdout.txt](raw/aegis.tests.stdout.txt) |
| `aegis.bundle.allowed` | pass | 0 | 0 | 52 | `db606f87942c9ac619f88637448fac3115b9cf1ae7cc3e95cedf6d2752007fd1` | [raw/aegis.bundle.allowed.stdout.txt](raw/aegis.bundle.allowed.stdout.txt) |
| `aegis.proof.allowed` | pass | 0 | 0 | 44 | `a212afd9376ab890496c38e489caf79ea3f3c5c1b26dcc33e4cf548b26580267` | [raw/aegis.proof.allowed.stdout.txt](raw/aegis.proof.allowed.stdout.txt) |
| `aegis.bundle.blocked` | pass | 0 | 0 | 47 | `95a9f583ec1ae13ea1b7f534e9e8cc22e67bfbd88ec08f3b426f29e1519ccf9f` | [raw/aegis.bundle.blocked.stdout.txt](raw/aegis.bundle.blocked.stdout.txt) |
| `aegis.proof.blocked` | pass | 0 | 0 | 45 | `4b9d99853016fdd5d77833b4cd03d678dfe65f9aea6a8adc62a652f7faa3fde4` | [raw/aegis.proof.blocked.stdout.txt](raw/aegis.proof.blocked.stdout.txt) |
| `aegis.bundle.bound` | pass | 0 | 0 | 44 | `db3c1dc05f656df8775aeedab92af36208549ca1e61c6158fe5817c5cdb764e7` | [raw/aegis.bundle.bound.stdout.txt](raw/aegis.bundle.bound.stdout.txt) |
| `sandbox.tests` | pass | 0 | 0 | 22722 | `4f05b64cef714f11a01bbc0d121b2e852f2b0ced853320a7ddebc92b2239ceb3` | [raw/sandbox.tests.stdout.txt](raw/sandbox.tests.stdout.txt) |

### Commands

```text
[aegis.tests] (cwd: .) $ cargo test -p qat-aegis --locked
[aegis.bundle.allowed] (cwd: .) $ target/debug/qat.exe aegis verify --json examples/aegis-demo/allowed.aegis.json
[aegis.proof.allowed] (cwd: .) $ target/debug/qat.exe proof verify examples/aegis-demo/allowed.qat-proof
[aegis.bundle.blocked] (cwd: .) $ target/debug/qat.exe aegis verify --json examples/aegis-demo/blocked.aegis.json
[aegis.proof.blocked] (cwd: .) $ target/debug/qat.exe proof verify examples/aegis-demo/blocked.qat-proof
[aegis.bundle.bound] (cwd: .) $ target/debug/qat.exe aegis verify --json --require-auth-binding --expect-auth-kind wag-token --expect-auth-digest f6236c236f2febcf9ece17840e72751282dcef9cb2ea5e23229a802b005dd61c docs/wasm/sample-bound.aegis.json
[sandbox.tests] (cwd: .) $ cargo test -p qat-sandbox --locked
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
- `sandbox.tests`: Runs the qat-sandbox crate's own unit and Windows confinement tests on the local Windows host; it is not an OS sandbox escape test or independent audit.
- `sandbox.tests`: The Windows confinement tests require AppContainer; on a host without it, tests that gate on the capability skip rather than pass enforcement. The recorded host supports it.
- `sandbox.tests`: The memory-ceiling test is a kernel-enforced self-test: a control allocation succeeds under the configured Job Object limit and an over-limit allocation does not. It is not a claim about non-Windows backends.

## Claim gate

| Claim | Level | Status | Checks | Assertions holding | Reasons |
|---|---|---|---|---|---|
| `QATREL-2026-12-26-001` | L1 | verified | `aegis.tests` | 4/4 | — |
| `QATREL-2026-12-26-002` | L1 | verified | `aegis.bundle.allowed` | 9/9 | — |
| `QATREL-2026-12-26-003` | L1 | verified | `aegis.proof.allowed` | 3/3 | — |
| `QATREL-2026-12-26-004` | L1 | verified | `aegis.bundle.blocked` | 9/9 | — |
| `QATREL-2026-12-26-005` | L1 | verified | `aegis.bundle.bound` | 11/11 | — |
| `QATREL-2026-12-26-006` | L1 | verified | `sandbox.tests` | 5/5 | — |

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

### QATREL-2026-12-26-006 · L1 — verified

- `[sandbox.tests] result.tests_run equals 17` — actual `17` — holds: **true**
- `[sandbox.tests] result.passed equals 17` — actual `17` — holds: **true**
- `[sandbox.tests] result.failed equals 0` — actual `0` — holds: **true**
- `[sandbox.tests] result.ignored equals 0` — actual `0` — holds: **true**
- `[sandbox.tests] result.suites equals 4` — actual `4` — holds: **true**
- Verdict: **verified** — all named checks passed and all assertions hold against recomputed raw output.

## Waivers

No waivers are configured for this bundle. A waiver would be listed here and would keep the gate blocked (fail-closed).

### Not claimed in this preview

- No SLSA build level or supply-chain attestation is claimed; the receipts are local Ed25519 signatures, not GitHub/Sigstore attestations.
- No independent reproduction (L2) is claimed: every check ran once on one Windows host against the recorded local working tree.
- The Aegis demo ledger key is not anchored to an external identity: `qat proof verify` ran without `--public-key`, and `qat aegis verify` reported self-consistent mode (no key pin).
- No formal verification, coverage, or vulnerability-free claim is made; the tests are the qat-aegis crate's own suite and the qat-sandbox crate's own confinement tests.
- The Aegis demo artifacts were produced by the demo harness; they show the mechanism on recorded inputs, not production behaviour.
- Generated: this bundle is signed with Ed25519 key supplied via QAT_EVIDENCE_SIGNING_KEY (`ed25519-beb2eae4d5a531ce`, origin `ci-env`); the public key matches a pinned key in verify/keys.
- Generated: no GitHub/Sigstore attestation, transparency-log entry, independent reproduction (L2), formal proof (L3/L4), or SLSA build level is established by this bundle.

This report is deterministic: re-rendering it from the verified receipts reproduces the same bytes.

