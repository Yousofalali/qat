# QAT Aegis — GitHub Action

A composite action that builds the Rust verifier from this repository and verifies a bundle offline. It fails closed: an invalid bundle makes the step exit non-zero, and a pinned public key mismatch fails the `proof` check.

**Status:** in tree, not yet published to the GitHub Actions Marketplace. The action builds `qat-cli` from source with `Cargo.lock` (`--locked`), so the runner needs a Rust toolchain and network for crates.io on the first build. Pin the action to a commit SHA once the branch is merged.

## Usage

After this branch is merged (or using the preview ref), add a workflow step to the repository that stores the evidence bundle:

```yaml
name: Verify QAT Aegis evidence

on:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  aegis:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - name: Verify the submitted bundle
        uses: Yousofalali/qat/.github/actions/qat-aegis-verify@main
        with:
          bundle: evidence/release.aegis.json
          public-key: ${{ vars.QAT_AEGIS_PUBLIC_KEY }}   # optional; pin out of band
```

For the preview branch before merge, use `gptdiamondsridge-gif/qat/.github/actions/qat-aegis-verify@feat/aegis-omega` (and review/pin the commit). Once the action lives on the canonical repo, pin to a commit, not a moving tag.

The action writes the JSON verification report to `$RUNNER_TEMP/qat-aegis-verify-report.json` and exposes its path as the `report` output.

## What it proves and does not prove

- It runs the same Rust verifier as `qat aegis verify`: proof, roots, diff, policy, node bindings, confinement/commit consistency and effect facts.
- A passing step means the bundle verified under its embedded ledger key (or the supplied pin). Without a pin, it is **self-consistent**, not an identity check.
- It is not an audit, not a guarantee that the bundle's recorder was honest, and not a sandbox.
- The action builds from source; it does not consume the prebuilt release asset. Add supply-chain attestations / pinned release artifact verification before relying on it in a high-assurance pipeline.

## More automation

- For multiple bundles, use the CLI directly:

  ```bash
  qat aegis compose --json --out composition.json a.aegis.json b.aegis.json
  ```

- For a small Python wrapper, see [`sdks/python/`](../sdks/python/README.md).
- For the evidence engine that generated the preview bundle, see [`tools/evidence/`](../tools/evidence/README.md).
