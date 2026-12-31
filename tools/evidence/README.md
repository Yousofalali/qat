# QAT evidence engine (prototype)

Proof-carrying CI and an evidence-derived changelog for QAT, implemented as a dependency-free
Node.js (>= 22, ESM, built-in `node:crypto` Ed25519) prototype. It is the Phase-1 slice of
`research/03-verification-and-changelog-engine.md`: every release claim becomes a signed,
offline-re-verifiable **Verification Receipt**, and every changelog bullet is rendered only from
claims whose assertions re-derive from captured raw output.

**Status: prototype / preview.** No SLSA build level, GitHub/Sigstore attestation, independent
reproduction (L2), or formal proof (L3/L4) is claimed. See [Trust model](#trust-model-what-this-does-and-does-not-prove) below.

## Quick start

From the repository root:

```powershell
# 1. Verify the committed preview bundle offline (no network, no dependencies).
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview

# 2. Also confirm the signed source snapshot still matches this checkout.
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --check-source

# 3. Machine-readable verdict.
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --json

# 4. Require a pinned key: passes for an anchored bundle, exits 2 for an ephemeral demo key.
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --require-anchored

# 5. Re-render the changelog/report from the verified receipts (no wall clock, no network).
node tools/evidence/bin/evidence.mjs render docs/release-evidence/aegis-preview

# 6. Re-run the Aegis preview checks and rebuild the bundle (takes ~1 minute; needs cargo + the
#    existing target/debug/qat.exe and dist/aegis-demo-run3 artifacts).
node tools/evidence/bin/evidence.mjs build --manifest verify/checks/aegis-preview.json --policy verify/policy.json --fragments changes/unreleased --waivers verify/waivers.json --out docs/release-evidence/aegis-preview --force

# 7. Tests (Node >= 22).
cd tools/evidence
node --test test/
```

The committed preview bundle is `docs/release-evidence/aegis-preview/`; the human summary is
[`docs/RELEASE_EVIDENCE.md`](../../docs/RELEASE_EVIDENCE.md).

## What is in the box

```
tools/evidence/
  bin/evidence.mjs        CLI entry (build · verify · render · pubkey)
  src/
    cli.mjs               argument parsing, exit codes, human/JSON output
    run.mjs               run checks, capture raw I/O, sign receipts, write manifest + SHA256SUMS
    verify.mjs            offline verifier: signatures, digests, raw re-derivation, claims, re-render
    render.mjs            deterministic changelog / README / VERIFICATION / VERIFY / evidence record
    claims.mjs            evidence-gated claim evaluation and fail-closed gate
    parsers.mjs           cargo-test / qat proof verify / qat aegis verify / JSON parsers + deriveCheck
    config.mjs            checks manifest, policy, fragment and waiver validation
    crypto.mjs            Ed25519 keys, receipt/manifest signatures, trusted-key anchoring
    assertions.mjs        JSONPath subset, assertion kinds, numeric-token + superlative rules
    source-tree.mjs       LF-normalised source snapshot digest
    util.mjs / errors.mjs canonical JSON, hashing, globs, path safety, exit codes
  test/                   node --test suites (signatures, tamper, gating, deterministic rendering)
  test/fixtures/          synthetic checks/fragments/policy used by the tests

verify/
  checks/aegis-preview.json   checks manifest for the preview (commands, cwd, expected exit, parser)
  policy.json                 gate rules: required checks, max claim level, superlatives, freshness
  waivers.json                waiver register (empty for the preview; fail-closed semantics)
  keys/README.md              how to pin a CI public key; no private keys live here
  README.md                   how to add checks, pin keys and wire this into CI

changes/
  README.md                   fragment format and claim rules
  unreleased/aegis.json       the preview's Aegis claims, tied to named checks

docs/release-evidence/
  .gitattributes              `* -text` so committed evidence is hashed as exact bytes
  aegis-preview/              generated, self-contained Release Evidence Bundle (REB)
docs/RELEASE_EVIDENCE.md      concise human summary + verify steps + trust limits
```

## Commands

```text
node tools/evidence/bin/evidence.mjs build  [--manifest PATH] [--policy PATH] [--fragments DIR]
                                            [--waivers PATH] [--out DIR] [--trusted-keys DIR]
                                            [--force] [--require-anchored] [--json]
node tools/evidence/bin/evidence.mjs verify <bundle-dir> [--trusted-keys DIR] [--require-anchored]
                                            [--check-source] [--source-root DIR] [--json]
node tools/evidence/bin/evidence.mjs render <bundle-dir> [--out DIR] [--force] [--trusted-keys DIR] [--json]
node tools/evidence/bin/evidence.mjs pubkey [--out FILE]
```

`build` runs the checks in manifest order, captures exact stdout/stderr bytes, derives each
check's result and assertions, signs one receipt per check, evaluates the fragment claims, renders
the five deterministic artifacts, signs `MANIFEST.json`, writes `SHA256SUMS`, and verifies its own
output before returning.

`render --out DIR` verifies the bundle and writes the five rendered files to another directory;
without `--out` it prints `CHANGELOG.md` to stdout. Both `build` and `verify` re-render as part of
verification, so a hand-edited `CHANGELOG.md` is rejected.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Integrity verified, anchor requirement satisfied (if requested), gate `pass`. |
| `1` | Integrity verified but the claim gate is `blocked` (unverified/waived claims or failed/missing required checks). Build/verify/render still emit and verify a signed bundle so the blocked state is inspectable. |
| `2` | Signature, digest, raw re-derivation, render or trust-anchor failure — tampering, stale/inconsistent evidence, or `--require-anchored` with an unpinned key. |
| `3` | Usage or configuration error. |

Integrity failures take precedence over gate failures (a tampered blocked bundle exits 2).

## Verification Receipts

Each check produces two files under `receipts/`:

- `<check-id>.json` — an **in-toto Statement v1**:
  - `_type`: `https://in-toto.io/Statement/v1`
  - `subject`: `source-tree.json`, raw stdout, raw stderr and every declared artifact, with SHA-256 digests
  - `predicateType`: `https://qat.steadywrk.app/attestations/verification-receipt/v1`
  - `predicate`: `schema: qat.verification-receipt.v1`, `receipt_id`, `issued_at`, `issuer`, `subject`,
    `policy`, `environment`, `producer` (command, cwd, expected exit, actual exit, timing, raw inputs/outputs,
    parsed `result`, recomputed receipt assertions, `verdict`, limitations), `limits`
- `<check-id>.sig.json` — a detached Ed25519 signature over
  `qat-evidence-signature.v1\nreceipt\n<keyId>\n<receiptSha256>\n<signedAt>`.

`receipt_id` is content-addressed: `vr-` + Crockford base32 of SHA-256 over canonical JSON of
`{checkId, issuedAt, treeSha256, subject}`. `MANIFEST.json` binds every file digest, the gate, the
claims, the signing key and the source tree; its Ed25519 signature covers the canonical JSON of the
manifest without the `signature` member. `SHA256SUMS` covers every file including `MANIFEST.json`
and excludes itself.

Canonical JSON is a documented RFC 8785-style subset: sorted object keys by UTF-16 code units, no
insignificant whitespace, UTF-8, integers/booleans/strings/arrays/plain objects (non-finite numbers
refused). The signed bytes are not "pretty JSON".

### Re-derive, don't trust

The verifier never trusts cached booleans. For every check it re-reads the raw stdout/stderr bytes,
re-runs the same parser with the reviewed `expectedExit`, recomputes the parsed result, receipt
assertions and verdict, and compares them with the receipt and manifest. Claim assertions are then
evaluated against the **recomputed** state. Claim verdicts and the gate are recomputed from the
bundle's frozen config copies. Finally every rendered artifact is re-rendered and byte-compared.

## Checks manifest (`verify/checks/<profile>.json`)

```jsonc
{
  "schema": "qat.evidence-checks.v1",
  "release": {
    "version": "aegis-preview",        // used in the changelog heading
    "date": "2026-12-26",              // fixed release date; NEVER the wall clock
    "headline": "Aegis preview evidence (local demo, not a release).",
    "linkPrefix": "docs/release-evidence/aegis-preview/",
    "preview": true
  },
  "sourcePaths": ["crates/qat-aegis/**", "Cargo.toml", "Cargo.lock", "verify/checks/aegis-preview.json",
                  "verify/policy.json", "verify/waivers.json", "changes/unreleased/aegis.json", "tools/evidence/**"],
  "checks": [
    {
      "id": "aegis.tests",             // [a-z0-9][a-z0-9._-]*
      "title": "qat-aegis test suite",
      "command": ["cargo", "test", "-p", "qat-aegis", "--locked"],   // "${NODE}" expands to process.execPath
      "cwd": ".",                      // repo-relative, must stay inside the repo
      "expectedExit": 0,
      "timeoutSeconds": 900,
      "parser": "cargo-test",          // cargo-test | qat-proof-verify-json | qat-aegis-verify-json | json | none
      "class": "deterministic",        // deterministic | seeded-deterministic | stochastic-bounded | advisory
      "artifacts": [],                 // repo-relative files copied under inputs/ and hashed in the receipt
      "limitations": ["..."]           // printed in VERIFICATION.md and signed into the receipt
    }
  ],
  "environment": {
    "tools": [
      { "name": "qat", "versionCommand": ["target/debug/qat.exe", "--version"], "digestPath": "target/debug/qat.exe" }
    ]
  }
}
```

- `cwd` and `artifacts` are validated to stay inside the repository. Paths use `/` in config.
- Commands run **without** `QAT_EVIDENCE_SIGNING_KEY` in their environment; stdout/stderr are captured
  as exact bytes, capped at 64 MiB, and killed after `timeoutSeconds`.
- Only the declared `parser`s are accepted. `advisory` checks (AI review, etc.) can never satisfy a
  claim or the gate; failed/missing/error checks can never satisfy a claim.
- Artifacts are copied into `inputs/<repo-relative-path>` so offline verification is self-contained
  even when the originals are gitignored (as `dist/` is).
- `source-tree.json` records LF-normalised SHA-256 digests for text files and exact-byte digests for
  binaries, over `sourcePaths`. Its digest is bound into every receipt (`issuer.treeSha256`);
  `verify --check-source` re-hashes the checkout to detect a stale snapshot. The recorded git commit
  is provenance only: a dirty working tree is flagged in the manifest, README and warnings.

## Change fragments (`changes/unreleased/*.json`)

One JSON fragment per user-visible change. Claims carry the prose, a level, and assertions tied to
**named checks**:

```jsonc
{
  "schema": "qat.change-fragment.v1",
  "id": "20261226-aegis-proof-of-effect",
  "title": "Aegis proof-of-effect transactions",   // fragment title (fallback bullet title)
  "kind": "feat",                                   // security | feat | fix | perf | refactor | docs | chore
  "scope": ["qat-aegis", "qat-cli"],
  "semver": "minor",                                // patch | minor | major (recorded; not yet cross-checked against semver-checks)
  "claims": [
    {
      "id": "QATREL-2026-12-26-001",                // ^QATREL-YYYY-MM-DD-NNN$, globally unique
      "title": "Aegis test suite",                  // optional bullet label
      "level": "L1",                                // L0..L4; policy caps what the evidence supports
      "text": "`cargo test -p qat-aegis --locked` ran 46 tests: 46 passed, 0 failed, 0 ignored.",
      "checks": ["aegis.tests"],                    // named checks behind this claim
      "evidence_required": ["aegis.tests"],         // every listed check must exist and pass
      "assertions": [
        { "check": "aegis.tests", "kind": "equals", "path": "result.tests_run", "value": 31 },
        { "check": "aegis.tests", "kind": "equals", "path": "result.failed", "value": 0 }
      ],
      "caveats": "Single Windows host, debug test profile, the crate's own tests only."
    }
  ],
  "not_claimed": ["No SLSA build level is claimed."]
}
```

Rules enforced by the gate:

1. **Every digit is a claim.** Numeric tokens in a claim's `title` + `text` must be covered by a
   value in that claim's assertions (numbers, or digits inside expected strings; `1,000` → `1000`,
   `3.50` → `3.5`). A digit with no assertion value → `unverified`, gate `blocked`.
2. **Superlatives/comparatives** (`first`, `only`, `fastest`, `best`, `most`, `least`, `always`,
   `never`, `100%`, `better`, `faster`, `10x`, …) require level ≥ `superlativeMinLevel` (default L3)
   and a named `reviewer`. With the preview policy capped at L1 they always fail.
3. **Level honesty.** A claim above `policy.claimRules.maxClaimLevel` is refused. The preview policy
   caps at L1 because the evidence is one local host; L2 needs independent reproduction, L3 a proof
   or independent reproduction + review, L4 external attestation/audit.
4. **Named checks only.** Missing, failed, error, or `advisory` checks cannot satisfy a claim; an
   assertion that does not re-derive blocks the claim.
5. **Narratives** (`"narrative": true`) are for non-quantitative prose: they require a `reviewer`, at
   least one passing check, no assertions, and no digits in title/text.
6. **Waivers** (`verify/waivers.json`) are recorded with reason, approver and expiry. They can mark a
   claim `waived`, but waived is **not verified** and the gate stays **blocked** (fail-closed). Waived
   and unverified claims are listed under *Not claimed* in the changelog; they are never rendered as
   verified bullets.
7. **`not_claimed` is generated**, not optional: unverified/waived claims, fragment `not_claimed`
   items, and generated trust notes all appear under *Not claimed*.

`kind` order for rendering: `security`, `feat`, `fix`, `perf`, `refactor`, `docs`, `chore`; within a
kind, claims are sorted by fragment id then claim id. Rendering is byte-identical across runs, input
order, Windows/Linux line endings and wall-clock time: the changelog has no timestamp, uses LF only,
and formats integers without locale.

## Release Evidence Bundle layout

```
docs/release-evidence/aegis-preview/
  MANIFEST.json            signed index: release, generatedAt, git, environment, signing key, source tree,
                           config, inputs, checks, claims, waivers, gate, limits, files, signature
  SHA256SUMS               digest of every file including MANIFEST.json (excluding itself)
  README.md                human index: gate, claims, not claimed, signing key, trust limits, environment,
                           captured artifacts, layout, regenerate commands
  VERIFICATION.md          gate report, per-check table, commands, claim gate table, every re-derived
                           assertion, waivers, not claimed
  VERIFY.md                exact offline commands, what is checked, exit codes
  CHANGELOG.md             the deterministic changelog section (preview; not merged into root CHANGELOG.md)
  CHANGELOG.evidence.json  machine-readable claims, assertions, receipts, rendered-file hashes
  config/                  frozen copies of checks manifest, policy, waivers and fragments used
  source-tree.json         source file list + LF-normalised hashes + digest
  receipts/                one in-toto Statement and one detached Ed25519 signature per check
  raw/                     exact captured stdout/stderr per check
  inputs/                  copied, hashed artifacts the checks verified
```

## Signature keys and anchoring

- **No env key:** `build` generates a fresh ephemeral Ed25519 key, signs all receipts and the
  manifest with it, and embeds only the public key in `MANIFEST.json` (`origin: "ephemeral-demo"`,
  `anchored: false`). The private key is never written anywhere. The bundle is self-consistent: a
  valid signature proves the bytes have not changed since this run under this key, **not who signed
  them**. Anyone can generate an equivalent bundle with their own ephemeral key.
- **Env key:** set `QAT_EVIDENCE_SIGNING_KEY` to a PKCS#8 Ed25519 PEM, 64 hex characters, or
  base64/base64url of a 32-byte seed. The manifest records `origin: "ci-env"`. The key is still
  **unanchored** until its public key is committed under `verify/keys/*.pub` (or passed via
  `--trusted-keys`). Generate the PEM with:

  ```powershell
  $env:QAT_EVIDENCE_SIGNING_KEY = "<base64 seed>"
  node tools/evidence/bin/evidence.mjs pubkey --out verify/keys/ci-ed25519-2026.pub
  ```

  Never commit the private key or seed. In GitHub Actions, set `GITHUB_ACTIONS=true` (already set)
  and receipts record `issuer.kind: "ci-workflow"` plus workflow/ref/run id/job when available; the
  Ed25519 key should come from a protected environment secret and its public key must be pinned in
  `verify/keys/`.
- **Verification anchoring:** `verify` matches the manifest's embedded public key against
  `verify/keys/*.pub` (or `--trusted-keys`). Matching → `trust.anchored = true`. No match →
  self-consistent only with a warning. `--require-anchored` turns a missing pin into exit 2. A
  manifest that records `anchored: true` but whose key is absent from the verifier's trust store is
  rejected (fail-closed).
- A bundle is anchored only when its embedded public key matches a `*.pub` file in `verify/keys/`.
  A build without `QAT_EVIDENCE_SIGNING_KEY` uses a fresh ephemeral demo key and is self-consistent
  only. A release build with `QAT_EVIDENCE_SIGNING_KEY` records `anchored: true` when its public key
  is pinned; the v2.7.0 release key is pinned in `verify/keys/qat-release-2027.pub`.

`qat proof verify` was run without `--public-key` and `qat aegis verify` in self-consistent mode, so
the Aegis ledger key is likewise not anchored to an external identity. That is disclosed in the
preview fragment's `not_claimed` and in the README trust limits.

## Trust model (what this does and does not prove)

Established:

- The signed manifest, receipts, raw outputs, artifacts and rendered files are mutually consistent
  and have not changed since signing under the embedded key (tamper-evident).
- For each check, the recorded result and assertions re-derive from the captured stdout/stderr bytes
  with the reviewed expected exit code and checked parser.
- Every rendered bullet's digits are covered by assertions that re-derived; unverified/waived claims
  are excluded and block the gate; the changelog/report bytes are reproducible from the receipts.

Not established:

- **Signer identity** unless the key is pinned in `verify/keys/`. With a demo key the evidence is
  self-consistent only.
- That the host, Node runtime, Ed25519 implementation, qat binary, cargo/rustc, parsers, verifier,
  checks manifest, policy or fragments are uncompromised. They are the trusted computing base.
- That the checks are sufficient, complete or independent; that a green run means "secure" or
  "vulnerable-free". Test counts are counts of the crate's own tests; the Aegis checks run the local
  `qat` verifier against recorded demo artifacts.
- Independent reproduction (L2), formal proofs (L3), external attestation/transparency logs (L4),
  SLSA build provenance, or any GitHub/Sigstore attestation.
- Freshness/completeness of qat proofs: `qat proof verify` itself says freshness and completeness
  are not proven; key pinning requires `--public-key`, which was not used.

A real release would need: a CI Ed25519 key from a protected environment with its public key pinned
in `verify/keys/`; GitHub artifact attestations (custom predicate) for receipts/manifest; a second
host for L2 reproduction; cargo-semver-checks + Cargo.toml/tag consistency; and human review of
policy, fragments and any waiver. Those are out of scope for this prototype.

## Out of scope / next steps

- GitHub/Sigstore attestation bundles and `actions/attest@v4` custom predicates; native DSSE/Sigstore
  bundle verification. The receipts are in-toto Statements so this is an additive step.
- Kani/Verus/proptest/differential/fuzzing producers; semver/API gate cross-check; Kani/mutation
  receipts. The manifest/parser plumbing accepts new checks (`json`, `none` parsers) but no such
  producers are wired.
- CI workflow files; a protected release environment; key rotation ceremony.
- Cross-platform reproductions (this preview was produced on Windows x64).
- Persisted raw logs beyond the 64 MiB capture cap; large artifacts should be attached with digests.
- Schema files under `schemas/`; validation is hand-rolled in `src/config.mjs` and tested.

## Tests

```powershell
cd tools/evidence
node --test test/
```

Covers: canonical JSON + numeric/superlative rules + JSONPath safety; Ed25519 receipt and manifest
signatures, env key parsing and trusted-key anchoring; parser/`deriveCheck` behavior; claim gating
(numeric coverage, assertion mismatch, missing/failed/advisory checks, levels, superlatives,
waivers, narratives, gate); deterministic rendering (two golden changelogs, permutation/time
independence, LF-only, evidence hashes); and an end-to-end fixture bundle (build, offline verify,
tamper matrix, re-signed render tamper, foreign-key receipts, blocked-claim gating, CLI build/render).
