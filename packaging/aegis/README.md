# QAT Aegis release packaging

Release-ready, **unpublished** packaging for QAT Aegis across PyPI, npm,
crates.io, GHCR and the Official MCP Registry, plus the GitHub Action
Marketplace plan and the manual directory-submission kit. Nothing here ships
or downloads a `qat` binary: every wrapper delegates verification to the signed
Rust `qat` binary. See [`docs/PUBLISHING.md`](../../docs/PUBLISHING.md) for
credentials, owner actions, blockers and rollback; see
[`VALIDATION.md`](VALIDATION.md) for exact local test evidence.

| Artifact | Coordinate | Status |
| --- | --- | --- |
| Python client/CLI | PyPI `qat-proof` (import `qat_proof`, CLI `qat-proof`) | wheel + sdist built and tested; **not published** |
| Node client/CLI | npm `@steadywrk/qat` (bin `qat-aegis`) | tarball built and tested; **not published**; `@steadywrk` scope ownership required |
| Rust thin client | crates.io `qat-verify` (template, not a workspace member) | tests + `cargo package` + `cargo publish --dry-run` passed; **not published**; owner must approve claiming the name |
| Container | `ghcr.io/yousofalali/qat:aegis-<version>` and `:aegis` | Dockerfiles + smoke script + static checks; **not built locally (no Docker daemon)**; upstream repository only |
| MCP Registry | `io.github.yousofalali/qat` | gated manual-sync job + existing upstream workflow; **not synced by this work**; GitHub OIDC from `Yousofalali/qat` only |
| GitHub Action | `.github/actions/qat-aegis-verify` | in tree; **not on Marketplace**; wrapper-repo template provided |
| Directory submissions | - | draft packet generator + policy only; **no PRs/issues/outreach** |

## Layout

```text
packaging/aegis/
  registry.json                 coordinates, registry URLs, publish inputs, environment
  python/                       qat-proof (pyproject, src/qat_proof, tests, README, LICENSE, NOTICE)
  node/                         @steadywrk/qat (package.json, bin/qat-aegis.js, lib/, tests, README)
  crates/qat-verify/            standalone Cargo package template (own [workspace]; not a member)
  docker/                       Dockerfile (prebuilt Linux binary), Dockerfile.source, smoke script, README
  scripts/                      validators/build helpers (see below)
  action/                       Marketplace plan + wrapper action.yml template + listing draft
  directories/POLICY.md         anti-spam / manual-submission policy
  VALIDATION.md                 exact local test commands and results
```

The Python and Node packages **vendor** the SDKs from `sdks/python/qat_aegis.py`
and `sdks/node/qat-aegis.mjs` with a generated header and hash record. Refresh
with:

```sh
python packaging/aegis/scripts/sync-sdk.py --update
python packaging/aegis/scripts/sync-sdk.py --check
```

`packaging/aegis/scripts/`:

- `check-versions.py` - all package versions/names agree with `Cargo.toml`,
  `server.json`, `registry.json` and the workflow default; stable X.Y.Z only.
- `check-workflow.py` - manual-only trigger, dry-run defaults, publish gates,
  environment protection, SHA-pinned actions, no secrets in build jobs, no
  PR/issue automation.
- `check-dockerfile.py` - static Dockerfile/context/smoke-script checks.
- `validate-artifacts.py` - wheel/sdist/RECORD, npm tarball allowlist, `.crate`
  contents, Docker context and checksums.
- `stage-docker-context.py` - build the small Docker context from a Linux ELF
  `qat` binary plus examples and licence files.
- `directory-packet.py` - draft only packet for manual directory submissions;
  `--check-live` does read-only HTTPS GETs.
- `sync-sdk.py` - vendor/sync the SDK snapshots.

## Quick local dry run

From the repository root (use a build of `qat` that has the `aegis` subcommand):

```sh
python packaging/aegis/scripts/sync-sdk.py --check
python packaging/aegis/scripts/check-versions.py --expected-version 2.5.1
python packaging/aegis/scripts/check-workflow.py

# Python: build, twine check, install wheel, run tests (19 tests)
python -m build --outdir packaging/aegis/dist/python packaging/aegis/python
python -m twine check packaging/aegis/dist/python/*
python -m pip install --no-deps --target .tmp/qat-proof packaging/aegis/dist/python/qat_proof-2.5.1-py3-none-any.whl
PYTHONPATH=.tmp/qat-proof QAT_BIN=target/release/qat.exe python -m unittest discover -s packaging/aegis/python/tests -v

# npm: tests (11 tests), pack and inspect
QAT_BIN=target/release/qat.exe node --test packaging/aegis/node/test/
(cd packaging/aegis/node && npm pack --pack-destination ../dist/npm)

# Rust template: tests, package, dry-run publish (not a workspace member)
CARGO_TARGET_DIR=packaging/aegis/dist/cargo-target QAT_BIN=target/release/qat.exe \
  cargo test --manifest-path packaging/aegis/crates/qat-verify/Cargo.toml --locked
cargo package --manifest-path packaging/aegis/crates/qat-verify/Cargo.toml --allow-dirty
cargo publish --dry-run --manifest-path packaging/aegis/crates/qat-verify/Cargo.toml --allow-dirty

# Artifact and Dockerfile static validation
python packaging/aegis/scripts/validate-artifacts.py --version 2.5.1 \
  --python-dist packaging/aegis/dist/python \
  --npm-tarball packaging/aegis/dist/npm/steadywrk-qat-2.5.1.tgz \
  --crate packaging/aegis/dist/crate/qat-verify-2.5.1.crate
python packaging/aegis/scripts/stage-docker-context.py --qat-bin target/release/qat   # Linux ELF only
python packaging/aegis/scripts/check-dockerfile.py --context packaging/aegis/dist/docker-context
```

Windows local runs cannot produce a Linux image; stage with `--allow-non-linux`
only for structural checks and never to build/push an image. Actual
`docker build` + smoke runs in the publishing workflow template.

## Release and publish

The template lives at `packaging/aegis/workflows/aegis-publish.yml` and must be
installed at `.github/workflows/aegis-publish.yml` by an owner with the GitHub
`workflow` scope before it can be dispatched. It is `workflow_dispatch` only
and defaults to a build/validate dry run (`publish=false`). Publishing requires
`publish=true`, at least one `publish_*` target, the protected `aegis-publish`
environment, and valid credentials/trusted-publisher configuration. GHCR and
MCP publishing are refused outside repository `Yousofalali/qat`. No workflow
trigger, pull request, issue or submission is created automatically. Full
runbook: [`docs/PUBLISHING.md`](../../docs/PUBLISHING.md).

## Current blockers (short form)

1. The fork preview release `v2.5.1-aegis-preview.2` is a pre-release and is not
   the stable `v2.5.1` release the workflow requires; upstream `v2.5.0`
   predates Aegis. Workspace, `server.json` and these manifests are aligned on
   `2.5.1`, but the workflow refuses to publish until a stable upstream
   `v2.5.1` release that ships Aegis exists (with the zip asset checked by
   `scripts/verify-release.ps1`).
2. No upstream write access from the current GitHub account; GHCR and MCP need
   repository `Yousofalali/qat` identity/permissions.
3. Credentials are not configured by this work: PyPI token or trusted
   publisher, npm token or trusted publisher (plus `@steadywrk` scope), crates.io
   token (or trusted publishing after the crate exists), environment approval.
4. Docker was unavailable locally; the image build/smoke path is only verified
   statically and must pass in CI before a first GHCR publish.
5. npm/GitHub artifact provenance requires a public repository; PyPI attestations
   need PyPI trusted publishing. Private-repo runs skip GitHub attestations and
   npm OIDC is rejected with a clear error unless `NPM_TOKEN` is supplied.

No registry publish, PR, Marketplace submission, commit or push was performed.
