# GitHub Marketplace listing draft - QAT Aegis Verify

**Status: DRAFT. Not submitted.** Use only after the wrapper repository and
action release exist (see `../README.md`).

## Listing fields

- **Action name:** QAT Aegis Verify
- **Short description (action.yml, <= 125 chars):**
  `Verify an Aegis .aegis.json bundle offline with the signed Rust verifier; fails closed.`
- **Primary category:** Security
- **Secondary category (if offered):** Continuous integration
- **Tags:** `qat`, `aegis`, `verification`, `offline`, `proof-of-effect`,
  `agent-security`, `rsa` (add only tags the Marketplace supports; keep the set
  small and accurate)
- **Repository:** the dedicated wrapper repository (suggested
  `Yousofalali/qat-aegis-verify`), which delegates to
  `Yousofalali/qat/.github/actions/qat-aegis-verify@<pinned-sha>`
- **License:** Apache-2.0

## Usage block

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
        uses: Yousofalali/qat-aegis-verify@<full-40-char-commit-sha>
        with:
          bundle: evidence/release.aegis.json
          public-key: ${{ vars.QAT_AEGIS_PUBLIC_KEY }}   # optional; pin out of band
```

## Release notes draft (v1.0.0 of the wrapper repository)

> First Marketplace release of QAT Aegis Verify. This composite action builds
> the Rust `qat` verifier from the pinned QAT source and runs
> `qat aegis verify --json` on a caller-supplied `.aegis.json` bundle. It fails
> closed on an invalid bundle and reports named failing checks in the JSON
> report. Passing without `public-key` means the bundle is self-consistent
> under its embedded ledger key, not that the signer's identity was verified.
> The action needs a Rust toolchain and crates.io network access on first
> build. It is not a sandbox and makes no remote-attestation claim.

## Pre-submission checklist

- [ ] Wrapper repository is public and its root contains exactly one
      `action.yml` (this template with the placeholder replaced).
- [ ] The referenced upstream commit SHA exists in `Yousofalali/qat` and
      contains `.github/actions/qat-aegis-verify/action.yml`.
- [ ] A smoke workflow in the wrapper repository passes with the action pinned
      to the release tag, using a test bundle only.
- [ ] README, LICENSE and NOTICE are present; the README links to the main
      repository, `docs/GITHUB_ACTION.md`, `docs/AEGIS_CLAIMS.md` and states the
      limits above.
- [ ] Release is drafted from a tested tag; "Publish this Action to the GitHub
      Marketplace" is ticked manually; categories and developer agreement are
      completed.
- [ ] Listing text contains no unverified claims (no "independent verifier",
      "formal verification", "remote attestation", "TEE" or "post-quantum").
- [ ] No automated submission, star/vote solicitation or duplicate listings.
