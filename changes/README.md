# Change fragments

User-visible changes are described by **fragments** under `changes/unreleased/`. Each fragment is a
reviewable JSON file whose claims cite named checks and assertions. The evidence engine renders the
changelog section **only from claims whose receipts verify and whose assertions re-derive**; it never
edits the root `CHANGELOG.md` unless a maintainer explicitly copies the rendered section in.

The preview fragment is [`unreleased/aegis.json`](unreleased/aegis.json); its rendered output is
[`docs/release-evidence/aegis-preview/CHANGELOG.md`](../docs/release-evidence/aegis-preview/CHANGELOG.md).
The root `CHANGELOG.md` was intentionally **not** modified by the prototype.

## Contract (`qat.change-fragment.v1`)

```jsonc
{
  "schema": "qat.change-fragment.v1",
  "id": "20261226-aegis-proof-of-effect",        // [a-z0-9][a-z0-9._-]*; unique
  "title": "Aegis proof-of-effect transactions",  // fallback bullet label
  "kind": "feat",                                  // security | feat | fix | perf | refactor | docs | chore
  "scope": ["qat-aegis", "qat-cli"],
  "semver": "minor",                               // patch | minor | major (recorded; semver gate not yet wired)
  "claims": [
    {
      "id": "QATREL-2026-12-26-001",               // ^QATREL-YYYY-MM-DD-NNN$; globally unique
      "title": "Aegis test suite",                 // optional bullet label (digits are scanned too)
      "level": "L1",                               // L0..L4; policy caps what evidence supports
      "text": "`cargo test -p qat-aegis --locked` ran 35 tests: 35 passed, 0 failed, 0 ignored.",
      "checks": ["aegis.tests"],                   // checks behind the claim
      "evidence_required": ["aegis.tests"],        // every listed check must exist and pass
      "assertions": [
        { "check": "aegis.tests", "kind": "equals", "path": "result.tests_run", "value": 31 },
        { "check": "aegis.tests", "kind": "equals", "path": "result.failed", "value": 0 }
      ],
      "caveats": "Single Windows host, debug test profile, the crate's own tests only."
    }
  ],
  "not_claimed": [
    "No SLSA build level or supply-chain attestation is claimed."
  ]
}
```

### Claim rules that actually gate

1. **Every digit is a claim.** Digits in a claim's `title` + `text` must be covered by that claim's
   assertion `value`s (numbers or digits in expected strings). `1,000` normalises to `1000`, `3.50`
   to `3.5`. A digit with no assertion value makes the claim `unverified` and blocks the gate.
2. **Superlatives/comparatives need L3 + a named `reviewer`**: `first`, `only`, `fastest`, `best`,
   `most`, `least`, `always`, `never`, `100%`, `better`, `faster`, `10x`, etc. The preview policy caps
   claims at L1, so they cannot be used in the preview.
3. **Level honesty.** The preview policy allows at most L1 (one recorded local host). L2 requires
   independent reproduction; L3 a kernel/model-checked property or independent reproduction + human
   review; L4 external attestation/audit. The renderer prints the level beside each verified claim.
4. **Named checks only.** Missing, failed, error, or `advisory` checks cannot satisfy a claim. An
   assertion that does not re-derive (e.g. the raw output says 30 tests, the claim says 31) blocks it.
5. **Narratives** (`"narrative": true`) are non-quantitative: they require a `reviewer`, at least one
   passing check, no assertions, and no digits in title/text. No narrative is used in the preview
   because no human reviewer has signed off on one.
6. **`not_claimed` is generated.** Unverified/waived claims, explicit `not_claimed` items, and
   generated trust notes (demo key, no attestation/SLSA) all appear under *Not claimed*.

### Assertion grammar

`path` is a strict JSONPath subset over the recomputed check context
`{ result, exitCode, expectedExit, status }`: identifiers, `.` and `[index]` only, e.g.
`result.passed`, `result.issues.length`, `result.policyReasons[0]`. `__proto__`, `constructor`,
`prototype`, eval, wildcards and filters are refused.

Kinds: `equals` (deep JSON equality), `gte`, `lte`, `count_zero` (length/zero), `contains`
(string/array), `matches` (regex on a string), `set_equals` (order-insensitive array equality).

Parsed results available to claims:

- `cargo-test` → `result.tests_run`, `.passed`, `.failed`, `.ignored`, `.filtered_out`, `.suites`,
  `.status` (`ok` / `failed`); `exitCode`.
- `qat-proof-verify-json` → `result.ok`, `.records`, `.head`, `.ledgerPublicKey`, `.keyPinned`,
  `.pinnedPublicKey`, `.trust`; `exitCode`.
- `qat-aegis-verify-json` → `result.valid`, `.verdict` (`VALID`/`INVALID`), `.receiptId`,
  `.proofHead`, `.keyPinned`, `.verificationMode`, `.checkCount`, `.passed`, `.failed`, `.issues`,
  `.proofRecords`, `.effectsRecomputed`, `.policyVerdict`, `.policyReasons`, `.outcome`,
  `.commitState`, `.written`, `.deleted`; `exitCode`.
- `json` → the parsed stdout document at `result.*`; `none` → `{ exitCode }`.

### Waivers

`verify/waivers.json` is the only waiver register:

```jsonc
{
  "schema": "qat.evidence-waivers.v1",
  "waivers": [
    {
      "claimId": "QATREL-2026-12-26-004",   // or "checkId": "aegis.proof.blocked"
      "reason": "Tracked in issue N; fix before release",
      "approvedBy": "release-manager@example.invalid",
      "expiresAt": "2026-12-31"             // YYYY-MM-DD; must be >= release date
    }
  ]
}
```

A valid claim waiver marks the claim `waived`; a valid check waiver can cover missing/failed checks
but never an assertion mismatch on a passing check. **Waived is not verified.** In this prototype a
waiver never unblocks the gate (fail-closed); waived claims are listed under *Not claimed* with the
waiver, approver and expiry. Expired waivers do not apply and are reported as unverified claims.

### Review and release

- Fragments are proposals. Numeric claims must cite receipts; humans own the policy and the final
  wording. An agent may write a fragment, but an agent's self-report is never evidence.
- For a real release: wire `semver` to `cargo-semver-checks` and `Cargo.toml`/tag consistency, copy
  the verified `CHANGELOG.md` section into the root changelog under the real version heading, and run
  `scripts/check_public_tree.py` against the base tag to prove no existing entry was lost.
- The current preview version is `aegis-preview`, not a semver release, and its rendered section is
  deliberately not merged into `CHANGELOG.md`.

## Current preview claims

`changes/unreleased/aegis.json` ties four L1 claims to five checks:

| Claim | Checks | What it asserts |
|---|---|---|
| `QATREL-2026-12-26-001` | `aegis.tests` | `cargo test -p qat-aegis --locked`: 31 tests, 31 passed, 0 failed, 0 ignored |
| `QATREL-2026-12-26-002` | `aegis.bundle.allowed` | `qat aegis verify --json` on the allowed bundle: VALID, 14 checks passed, 0 failed, Allow/Committed, self-consistent |
| `QATREL-2026-12-26-003` | `aegis.proof.allowed` | `qat proof verify` on the allowed proof: ok, 4 records, key unpinned |
| `QATREL-2026-12-26-004` | `aegis.bundle.blocked` | `qat aegis verify --json` on the blocked bundle: VALID, 14 checks passed, 0 failed, Block/RolledBack, 0 written |

`aegis.proof.blocked` (7 records) is a required check in the policy and its receipt exists in the
bundle even though no changelog bullet cites its count. No claim uses a superlative, L2+ level, or
waiver. All five checks must pass for the gate to pass.
