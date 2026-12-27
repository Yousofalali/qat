# QAT Aegis Verify - GitHub Action and Marketplace plan

**Current state (2026-12-26):** the composite action exists in this repository
at [`.github/actions/qat-aegis-verify/action.yml`](../../../.github/actions/qat-aegis-verify/action.yml).
It is **not** published to the GitHub Actions Marketplace and has **not** been
executed on GitHub-hosted runners in this work. It builds the Rust verifier
from source, so a runner needs a Rust toolchain and crates.io access on first
build. The action is fail-closed: an invalid bundle makes the step exit
non-zero.

The action's inputs are `bundle` (required) and `public-key` (optional 64-hex
pin); its single output is `report` (path to the JSON verification report in
`$RUNNER_TEMP`). It runs `qat aegis verify --json` and verifies signatures,
roots, diff, policy, node bindings, commit consistency and effect facts. A pass
without a pinned key means **self-consistency**, not identity.

## Use the in-tree action (no Marketplace listing required)

Pin a commit, not a moving branch or tag:

```yaml
- name: Verify the submitted Aegis bundle
  uses: Yousofalali/qat/.github/actions/qat-aegis-verify@<full-40-char-commit-sha>
  with:
    bundle: evidence/release.aegis.json
    public-key: ${{ vars.QAT_AEGIS_PUBLIC_KEY }}   # optional; pin out of band
```

For the unmerged preview branch, reference the fork with a pinned commit, for
example `gptdiamondsridge-gif/qat/.github/actions/qat-aegis-verify@<sha>`.
See [`docs/GITHUB_ACTION.md`](../../../docs/GITHUB_ACTION.md) for the full
usage and limits.

## Why there is no Marketplace listing yet

GitHub Marketplace requires the action metadata file (`action.yml` /
`action.yaml`) at the **repository root** of a public repository, and a
release must be drafted and the "Publish this Action to the GitHub Marketplace"
box ticked manually. The Aegis action lives in a subdirectory, and the main
repository's root already contains a different action (`action.yml`, "QAT Proof
Verify"). Adding a second root action would mean changing files outside this
packaging scope and risks breaking the existing action. Therefore:

- **Short term:** consume the in-tree composite action by pinned commit SHA.
  No Marketplace step is required, and none is claimed.
- **Marketplace option:** create a dedicated public wrapper repository
  (suggested name `Yousofalali/qat-aegis-verify`) whose root `action.yml` is a
  thin composite that delegates to the in-tree action at a pinned upstream
  commit. A ready template is in
  [`marketplace/action.yml`](marketplace/action.yml); replace
  `REPLACE_WITH_PINNED_QAT_COMMIT_SHA` before committing it to that repository.
  The wrapper adds no verification logic; it re-exports inputs/outputs.

The template still requires Rust and network access on the runner because the
upstream composite action builds `qat-cli` from source. Do not advertise it as
a prebuilt, supply-chain-attested binary verifier.

## Owner steps for the Marketplace option (manual)

1. Create the public wrapper repository (or choose another name; the
   Marketplace action name must not collide with an existing listing).
2. Copy `marketplace/action.yml` to the wrapper repository root, replace the
   placeholder with a reviewed full commit SHA of `Yousofalali/qat`, and add a
   README, LICENSE and NOTICE that link to the main repository and state the
   limits above.
3. Add a smoke workflow in the wrapper repository that checks out a fixture
   bundle and runs the action (with `QAT_BIN` unset so the from-source build is
   exercised). Use a test release only; never use real evidence.
4. Create a tag such as `v1.0.0` on the tested wrapper commit and draft a
   GitHub Release. Tick "Publish this Action to the GitHub Marketplace" and
   pick categories (primary: Security; secondary if offered: Continuous
   integration). Complete the Marketplace developer agreement and verification
   steps as prompted.
5. After listing, pin examples to the full commit SHA (not the moving tag).
   Keep `marketplace/LISTING.md` in sync with the listing text.
6. Re-test the listed action from a separate repository before announcing it.

The owner must not publish to the Marketplace from a fork, and nothing in this
package performs those steps. See `marketplace/LISTING.md` for listing copy,
tags, categories and release notes.

## What it proves and does not prove

- Runs the same Rust verifier as `qat aegis verify`.
- A passing run means the bundle verified under its embedded ledger key (or the
  supplied pin). Without a pin it is self-consistent, not an identity check.
- It is not an audit, not proof that the recorder was honest, and not a
  sandbox. It builds from source and does not verify a prebuilt release asset
  signature; add release verification/attestations in high-assurance pipelines.
