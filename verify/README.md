# Verification configuration

Everything the evidence engine reads from the repository lives here. The engine itself is in
[`tools/evidence/`](../tools/evidence/README.md); the committed preview bundle is
[`docs/release-evidence/aegis-preview/`](../docs/release-evidence/aegis-preview/README.md).

```
verify/
  checks/aegis-preview.json   checks manifest: commands, cwd, expected exit, parser, artifacts, source paths
  policy.json                 gate policy: required checks, max claim level, superlatives, freshness
  waivers.json                waiver register (empty for the preview)
  keys/README.md              pinning instructions; *.pub files here are ANCHORED signing keys
```

## Run the preview

From the repository root:

```powershell
# Verify the committed preview bundle offline.
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview

# Confirm the signed source snapshot still matches this checkout.
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --check-source

# Rebuild from the checks manifest (runs cargo test + qat verify commands; ~1 minute).
node tools/evidence/bin/evidence.mjs build `
  --manifest verify/checks/aegis-preview.json `
  --policy verify/policy.json `
  --fragments changes/unreleased `
  --waivers verify/waivers.json `
  --out docs/release-evidence/aegis-preview --force
```

Committed evidence is covered by `docs/release-evidence/.gitattributes` (`* -text`): every digest is
over exact bytes, so never let tooling re-wrap or add CRLF to files under `docs/release-evidence/`.

## What gates the preview

`verify/policy.json` sets:

- `claimRules.maxClaimLevel = "L1"` — one recorded local host. L2 (independent reproduction), L3
  (proof / independent reproduction + review) and L4 (external attestation/audit) are refused until
  the policy and evidence actually support them.
- `claimRules.superlativeMinLevel = "L3"` and `requireReviewerForSuperlative = true` — superlatives
  and comparatives require L3 + a named reviewer. With the preview cap they always fail.
- `claimRules.scanNumericTokens = true` — every digit in a claim's title/text must be covered by an
  assertion value.
- `requiredChecks` — all five preview checks must exist and pass:
  `aegis.tests`, `aegis.bundle.allowed`, `aegis.proof.allowed`, `aegis.bundle.blocked`,
  `aegis.proof.blocked`.
- `freshness.maxReceiptAgeHours = 24` — receipts must be issued no later than the manifest and no
  more than 24h before its `generatedAt` (no wall-clock comparison during offline verify).
- Waivers are fail-closed: a valid waiver marks a claim `waived`, excludes it from verified bullets
  and keeps the gate **blocked**. There is no waiver that unblocks this policy.

The five checks are tied to claims in [`changes/unreleased/aegis.json`](../changes/unreleased/aegis.json);
see [changes/README.md](../changes/README.md) for the fragment contract.

## Adding or changing checks

1. Edit `verify/checks/aegis-preview.json` (or add a new `<profile>.json`).
2. Add a command, `cwd`, `expectedExit`, `timeoutSeconds`, a supported `parser`
   (`cargo-test`, `qat-proof-verify-json`, `qat-aegis-verify-json`, `json`, `none`), optional
   `artifacts`, `limitations`, and `class` (`deterministic`, `seeded-deterministic`,
   `stochastic-bounded`, `advisory`). `advisory` checks never satisfy claims.
3. Add the check id to `policy.json` `requiredChecks` if it is a gate requirement.
4. Extend `sourcePaths` if the check's inputs (code, config, data) should bind the signed source
   snapshot. `source-tree.json` normalises CRLF/CR to LF for text files; binaries are hashed exactly.
5. Update fragments with assertions on the new check's parsed paths (e.g. `result.failed`).
6. Rebuild the bundle and run `verify --check-source` plus `node --test` in `tools/evidence/`.

Check ids are lowercase `[a-z0-9][a-z0-9._-]*`; claim ids match `QATREL-YYYY-MM-DD-NNN`.
`${NODE}` in a command expands to the running `node` executable (used by test fixtures).

## Pinning a CI key (real releases)

1. Generate/provide a dedicated Ed25519 CI key in a protected environment. Put the seed/PKCS#8 PEM
   in `QAT_EVIDENCE_SIGNING_KEY`; never commit it.
2. Export its public key into this directory as a `.pub` PEM with a descriptive name:

   ```powershell
   $env:QAT_EVIDENCE_SIGNING_KEY = "<base64 seed or PKCS#8 PEM>"
   node tools/evidence/bin/evidence.mjs pubkey --out verify/keys/ci-ed25519-2026.pub
   ```

3. Commit the `.pub` file through normal review (treat `verify/keys/**` as protected policy).
4. Build with the same env key. The manifest records `origin: "ci-env"` and `anchored: true`; the
   embedded public key must match the pinned key. Verify with `--require-anchored` in release gates.
5. Rotate by adding a new `.pub`, rebuilding evidence, and removing the old key in a reviewed change.

`verify/keys/*.pub` files are treated as anchored keys by `verify`, `render`, `build` and
`--trusted-keys`. There are currently **no** pinned keys in this directory: the committed preview
bundle is a demo-key, self-consistent-only artifact, and `verify --require-anchored` is expected to
exit 2 until a CI key is pinned. See [`keys/README.md`](keys/README.md).

## Wiring into CI (not done in this prototype)

The prototype is designed so a CI job can:

- run `evidence.mjs build --out <artifact-dir> --require-anchored` with a protected Ed25519 key and a
  pinned public key in this directory;
- upload the bundle as an artifact / attach receipts to a GitHub release, and add
  `actions/attest@v4` with the custom predicate
  `https://qat.steadywrk.app/attestations/verification-receipt/v1`;
- run `evidence.mjs verify <bundle> --require-anchored` and `render` + `git diff` on PRs touching
  `changes/`, `verify/` or `CHANGELOG.md`;
- require human review for `verify/policy.json`, `verify/keys/**`, `verify/checks/**` and `changes/**`.

No workflow files, attestation bundles, SLSA level, or key rotation automation are included or
claimed by this prototype.

## Honest limits

- The checks verify recorded demo artifacts with the local `qat` binary; they are not an independent
  implementation or an external audit.
- `qat proof verify` ran without `--public-key`; `qat aegis verify` reported self-consistent mode, so
  the Aegis ledger key is not anchored to an external identity.
- No formal verification, coverage, mutation, fuzzing, Kani/Verus, semver check or independent
  reproduction is included.
- The Node runtime, `node:crypto`, qat, cargo/rustc, parsers, verifier, policy and manifests are the
  trusted computing base. A compromised host can lie about what it ran.
- `requiredChecks` executes in manifest order but the verifier treats evidence as data, not as
  isolated processes; it does not sandbox the checks it runs during `build`.
