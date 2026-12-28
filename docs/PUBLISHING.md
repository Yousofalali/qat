# Publishing QAT Aegis packages (historical v2.7.0-era runbook)

> **Historical status (2026-12-27, v2.7.0-era; superseded by v3.0.0):** This runbook records the
> packaging snapshot from that date. The current release is **v3.0.0**. At snapshot time,
> the Aegis wrapper packages were still unpublished. The main QAT release (`qat-v2.7.0-*` assets,
> SBOM, checksums) is public. The PyPI `qat-proof`, npm `@steadywrk/qat`,
> crates.io `qat-verify` and GHCR image described on this page have not been
> published. The metadata-only QAT entry in the Official MCP Registry was published
> through GitHub Actions OIDC ([run](https://github.com/Yousofalali/qat/actions/runs/52126758121));
> it describes a local stdio server, not a package or hosted endpoint. No directory
> or Marketplace submission was made. Section
> [Current blockers](#current-blockers) lists what remains.

> **Workflow template location (2026-12-27):** the publishing workflow is stored at
> `packaging/aegis/workflows/aegis-publish.yml`, not under `.github/workflows/`,
> because the available credential lacks GitHub's `workflow` OAuth scope.
> An owner with workflow scope (or the GitHub web UI) must copy it to
> `.github/workflows/aegis-publish.yml` before dispatching. Its contents and
> safety checks are unchanged; no workflow was run. The workflow's release
> preflight still expects the flat preview zip layout
> (`qat-aegis-preview-win64.zip`); the standard v2.7.0 Windows zip does not have
> that layout, so the preflight needs updating before it can gate on v2.7.0.

This page is the runbook for the Aegis distribution artifacts requested for
the Aegis branch:

| Artifact | Coordinate | Build location | Publish gate |
| --- | --- | --- | --- |
| Python client + CLI | PyPI `qat-proof` (import `qat_proof`) | `packaging/aegis/python` | `publish_pypi` |
| Node client + CLI | npm `@steadywrk/qat` (bin `qat-aegis`) | `packaging/aegis/node` | `publish_npm` |
| Rust thin client | crates.io `qat-verify` (template, not a workspace member) | `packaging/aegis/crates/qat-verify` | `publish_crates` |
| Container | `ghcr.io/yousofalali/qat:aegis-<version>`, `:aegis` | `packaging/aegis/docker` | `publish_ghcr` |
| Official MCP Registry | `io.github.Yousofalali/qat` | root `server.json` | `publish_mcp` |
| GitHub Action | `.github/actions/qat-aegis-verify` (in tree) | Marketplace plan under `packaging/aegis/action` | manual, not in workflow |

All three language packages are **thin clients**: the wrappers build argv,
launch the signed `qat` binary, return its JSON and propagate fail-closed exit
codes. They do not re-implement verification and they do not ship or download a
`qat` binary. PyPI and npm carry a vendored, byte-identical SDK snapshot (see
`SYNC.json` and `packaging/aegis/scripts/sync-sdk.py`); the crates.io template
is an independent zero-dependency CLI wrapper.

Useful companions:

- [`packaging/aegis/README.md`](../packaging/aegis/README.md) - layout and local dry run
- [`packaging/aegis/VALIDATION.md`](../packaging/aegis/VALIDATION.md) - exact local test evidence
- [`packaging/aegis/directories/POLICY.md`](../packaging/aegis/directories/POLICY.md) - anti-spam policy
- [`packaging/aegis/action/README.md`](../packaging/aegis/action/README.md) - Action/Marketplace plan
- [`docs/GITHUB_ACTION.md`](GITHUB_ACTION.md), [`docs/RELEASE.md`](RELEASE.md), [`docs/AEGIS_CLAIMS.md`](AEGIS_CLAIMS.md)
- Existing workflows: [`.github/workflows/ci.yml`](../.github/workflows/ci.yml),
  [`.github/workflows/release.yml`](../.github/workflows/release.yml),
  [`.github/workflows/publish-gh-packages.yml`](../.github/workflows/publish-gh-packages.yml),
  [`.github/workflows/publish-mcp-registry.yml`](../.github/workflows/publish-mcp-registry.yml)
- Publishing workflow template: [`packaging/aegis/workflows/aegis-publish.yml`](../packaging/aegis/workflows/aegis-publish.yml)
  (owner must install it at `.github/workflows/aegis-publish.yml`; see note above)

## What is tested vs what is not

**Built and tested locally (Windows host, offline):**

- Python wheel and sdist built with `build==1.6.1` + `hatchling==1.33.0`;
  `twine check` passed; wheel RECORD hashes and contents validated; 19 tests
  passed against the installed wheel with the real `qat` release binary
  (including CLI exit codes and the OS-confinement demo on this host).
- npm tarball built with `npm pack`; 11 package tests passed; installed from the
  tarball and the `qat-aegis` bin verified a bundle; 8 underlying Node SDK tests
  also passed against the real binary.
- `qat-verify` crate template: unit + integration tests passed, `cargo package`
  passed, `cargo publish --dry-run --allow-dirty` reached "aborting upload due
  to dry run".
- `scripts/verify-release.ps1` passed against the public fork release
  `v2.5.1-aegis-preview.2`: downloaded zip SHA-256 matched the published
  `SHA256SUMS.txt`; allowed/blocked verify, compose and demo all passed. The
  local `dist/release/SHA256SUMS.txt` is identical to the release checksums.
- Validators: 44 artifact checks, 62 Dockerfile/static-context checks, 177
  workflow-safety checks, version/name agreement checks and SDK sync checks all
  passed; `python -m compileall` passed; workflow YAML parses (15 jobs).
- The existing Python SDK tests (`sdks/python`) passed 7/7.

**Not tested here (real blockers or owner-only actions):**

- **Docker image build/push/run:** no Docker daemon/CLI on the authoring host.
  Dockerfiles and smoke script passed static checks using a *structurally*
  staged context (Windows binary staged with `--allow-non-linux` only for
  structure checks; this is not a usable image). `docker build`, smoke, and
  GHCR push are implemented in CI but have **not been run**.
- **The GitHub Actions workflow has not been dispatched.** YAML structure,
  gates, action pins and scripts were statically validated; registry APIs,
  trusted-publishing exchanges, GHCR login/push, attestations and the MCP
  publisher have not been exercised from this host.
- **No registry publish, GHCR push, MCP sync, Marketplace submission, PR,
  commit or git push** was performed. No secrets were read or printed.
- **Name availability is only an unauthenticated snapshot** (see below); a 404
  does not reserve a name.
- **npm scope ownership, PyPI/crates.io account ownership, upstream repository
  write access** cannot be verified without credentials and were not tested.
- At the time of this historical snapshot, the stable `v2.7.0` release was current on `main`
  and contained Aegis (superseded by `v3.0.0`). The workspace, `server.json` and these package
  manifests were then aligned on **`2.7.0`**. Publishing the wrapper packages is still blocked: the workflow
  template is not installed, the registry credentials and protected environment
  are not configured, and its release preflight expects the flat preview zip
  layout rather than the standard `qat-v2.7.0-windows-x64.zip` tree.

## Current blockers

| Blocker | Detail | Who can unblock |
| --- | --- | --- |
| Workflow not installed | The template is at `packaging/aegis/workflows/aegis-publish.yml`; it must be copied to `.github/workflows/aegis-publish.yml` by an owner with GitHub's `workflow` OAuth scope (or the web UI). | Repository owner. |
| Release preflight layout | The workflow expects a Windows zip with `qat.exe` and `examples/` at the zip root (`qat-aegis-preview-win64.zip`, consumed by `scripts/verify-release.ps1`). The standard `qat-v2.7.0-windows-x64.zip` is a `qat/` tree with no `examples/`, so the preflight cannot gate on it unchanged. | Owner: update the preflight/script for the standard release layout, or provide the flat zip as a release asset. |
| No credentials configured | `PYPI_API_TOKEN`, `NPM_TOKEN`, `CARGO_REGISTRY_TOKEN` are not set by this work; trusted publishers are not configured. Nothing here creates or reads secrets. | Owner, in GitHub/npm/PyPI/crates.io settings. |
| No protected environment | Publish jobs use environment `aegis-publish`; it must exist with required reviewers and a deployment-branch/tag policy, or GitHub creates it unprotected on first use. | Repository owner. |
| No Docker validation | Local Docker unavailable; image build/smoke must pass in CI before the first GHCR publish. | Owner/CI (GitHub-hosted `ubuntu-24.04` has Docker). |
| Provenance preconditions | npm provenance and npm OIDC trusted publishing require a public repository; GitHub artifact attestations are skipped when the repository is private; npm's `repository.url` must match the publishing repository; PyPI attestations need trusted publishing. | Repository owner (visibility) and release operator. |
| `@steadywrk` scope | npm scoped package names require ownership of the `@steadywrk` org/scope. `@yousofalali/qat` was unclaimed at check time and is the fallback (rename requires editing `package.json`, `registry.json`, workflow envs, validators, and READMEs). | npm account/org owner. |
| Marketplace | The Aegis action is a subdirectory action; the main repo root already has a different `action.yml`. A separate public wrapper repo is required for a Marketplace listing; it does not exist yet. | Owner (manual steps in `packaging/aegis/action/README.md`). |
| MCP metadata version (historical) | At snapshot time `server.json` was `io.github.Yousofalali/qat` at `2.7.0`, aligned with the workspace and v2.7.0 release. Its metadata-only entry was published through the existing GitHub Actions OIDC workflow ([run](https://github.com/Yousofalali/qat/actions/runs/52126758121)). The entry describes the local stdio server; it does not publish the wrapper packages or provide a hosted endpoint. | No current blocker for this metadata entry. Future versions still require a matching release and maintainer-authorized workflow run. |

## Registry name checks (snapshot)

Read-only `HEAD` requests on 2026-12-26 (no authentication) returned `404` for
all of the following. This means only that they were not publicly resolvable at
that moment; names are not reserved until the first publish.

| Registry | Names checked | Result |
| --- | --- | --- |
| PyPI | `qat-proof`, `qat-aegis`, `qat-proxy` | 404 (not found) |
| npmjs | `@steadywrk/qat`, `@yousofalali/qat`, `@yousofalali/qat-proxy`, `qat-aegis` | 404 (not found) |
| crates.io | `qat-verify`, `qat-verify-wasm`, `qat-aegis` | 404 (not found) |

Re-check immediately before publishing:

```sh
curl -s -o /dev/null -w 'pypi qat-proof: %{http_code}\n' https://pypi.org/pypi/qat-proof/json
npm view @steadywrk/qat version            # expect 404 before first publish
curl -s -o /dev/null -w 'crates qat-verify: %{http_code}\n' https://crates.io/api/v1/crates/qat-verify
```

Notes:

- PyPI normalizes `qat-proof`, `qat_proof` and `QAT-Proof` to the same project
  name. Do not publish `qat-aegis` as a second project for this package.
- npm scoped packages require the scope owner. A 404 does not mean the
  `@steadywrk` scope is available.
- `qat-verify` (crates.io template package) is distinct from the workspace
  crate `qat-verify-wasm`, which builds the `qat_verify` binary (underscore).
  The template is a thin wrapper, not the WASM verifier. Existing workspace
  crates are not renamed.
- The existing `packaging/pypi` (`qat-proxy`) and `packaging/npm`
  (`@yousofalali/qat-proxy`) launchers are separate packages and remain
  unpublished on PyPI/npmjs. `@yousofalali/qat-proxy` is published only to
  GitHub Packages by `publish-gh-packages.yml` when that workflow runs.

## Workflow template: `packaging/aegis/workflows/aegis-publish.yml`

Install at `.github/workflows/aegis-publish.yml` with an owner session or a
credential carrying GitHub's `workflow` scope before running the commands below.

Manual trigger only (`workflow_dispatch`; no push, tag, release, schedule or PR
trigger). Top-level `permissions: {}`. Action pins are full commit SHAs
(resolved 2026-12-26), except the toolchain action, which is pinned to a commit
of its `stable` branch and further constrained by the `toolchain: 1.100.1`
input.

### Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `version` | `2.7.0` | Stable `X.Y.Z`; must equal `Cargo.toml`, `server.json`, all three package manifests, `qat_proof.__version__`, `registry.json` names and the workflow default. |
| `release_tag` | empty | Empty = no release verification for a build-only dry run. When publishing, defaults to `v<version>`. Any supplied tag must equal `v<version>`. |
| `release_zip_asset` | `qat-aegis-preview-win64.zip` | Windows zip in the release with the flat `qat.exe` + `examples/` layout that `scripts/verify-release.ps1` consumes. |
| `publish` | `false` | Master switch. `false` = build/validate only; any `publish_*` flags are ignored with a warning. |
| `publish_pypi` | `false` | Publish `qat-proof` to PyPI. |
| `publish_npm` | `false` | Publish `@steadywrk/qat` to npmjs. |
| `publish_crates` | `false` | Publish `qat-verify` to crates.io. |
| `publish_ghcr` | `false` | Push the verifier image to GHCR. Requires repository `Yousofalali/qat`. |
| `publish_mcp` | `false` | Sync `io.github.Yousofalali/qat` after selected package publishes succeed. Requires repository `Yousofalali/qat`. |
| `build_source_image` | `false` | Also build/smoke-test `Dockerfile.source` from source (slow, never pushes). |
| `directory_packet` | `false` | Generate a draft directory-submission packet artifact (no PRs/outreach). |

### Jobs and order

1. `meta` - validates versions/names (`check-versions.py`), SDK snapshots
   (`sync-sdk.py --check`), workflow safety (`check-workflow.py`) and publish
   gates. Fails if `publish=true` with no target, or if GHCR/MCP publishing is
   requested outside `Yousofalali/qat`.
2. `linux-cli` - builds `qat-cli` with Rust 1.100.1 (`cargo build --release -p
   qat-cli --bin qat --locked`), checks `qat --version` equals `version`,
   verifies allowed/blocked bundles and rejects the tampered sample; uploads the
   binary + SHA-256 as artifact `qat-linux-x64`.
3. `python-package` - builds wheel/sdist, `twine check`, checksums, validates
   contents/RECORD, installs the wheel in a clean venv and runs the 19 tests
   against the real `qat` binary; optionally attests artifacts (public repos);
   uploads `python-dist`.
4. `node-package` - runs the 11 tests, `npm pack`, checksum + metadata/content
   validation, installs the tarball and smoke-tests the installed bin; uploads
   `npm-tarball`.
5. `crate-package` - runs crate unit/integration tests, `cargo package
   --locked`, checksum + `.crate` validation; uploads `crate-package`.
6. `docker-image` - stages the Docker context from the Linux binary, runs
   `check-dockerfile.py` + `validate-artifacts.py`, builds the image, checks the
   non-root user and runs the offline smoke script. Never pushes.
7. `release-preflight` (only if `publish` or `release_tag` is set) - requires an
   existing, non-draft, **non-prerelease** `v<version>` release in the current
   repository.
8. `release-asset` (same condition) - downloads the release zip + checksum file
   and runs `scripts/verify-release.ps1` on `windows-latest`.
9. Publish jobs (`publish-pypi`, `publish-npm`, `publish-crates`,
   `publish-ghcr`) - require `publish=true` and their target flag, the
   protected environment `aegis-publish`, and all build/validation jobs plus
   both release jobs. PyPI/npm/crates publish jobs download and re-validate the
   exact built distributions/tarball/`.crate`; `publish-ghcr` downloads the
   same validated Linux `qat` binary and re-stages the validated Docker context,
   rebuilding/pushing the image with buildx provenance and SBOM. Each then
   polls the registry read-only to confirm the version is live.
10. `publish-mcp` - runs with `always()` after the publish jobs, but only when
    `publish=true`, `publish_mcp=true` and the repository is
    `Yousofalali/qat`. It refuses to run if any **selected** package publish job
    did not succeed. It checks out the release tag, verifies `server.json`,
    cosign-verifies the pinned `mcp-publisher` (v1.8.43), validates, logs in with
    GitHub OIDC and publishes.
11. `docker-source` (optional, `build_source_image=true`) and
    `directory-packet` (optional, `directory_packet=true`).

Build jobs get no publish credentials. Secrets (`PYPI_API_TOKEN`, `NPM_TOKEN`,
`CARGO_REGISTRY_TOKEN`) are referenced only in the three publish jobs that can
use tokens, never echoed. GHCR uses `GITHUB_TOKEN` with `packages: write`; MCP
uses OIDC. The workflow does not create PRs/issues or contact maintainers; the
`check-workflow.py` meta step fails if PR/issue automation appears.

### Environment protection (owner, one-time)

Create the environment **`aegis-publish`** in the repository settings:

- Required reviewers (at least the owner) so a publish run waits for approval.
- Deployment branches and tags: restrict to `main` and `v*` tags (or just
  `main`) so only reviewed refs can deploy.
- Store `PYPI_API_TOKEN`, `NPM_TOKEN`, `CARGO_REGISTRY_TOKEN` as **environment
  secrets** on `aegis-publish` (preferred) or as repository secrets. Omit a
  token secret to use the OIDC/trusted-publishing path described below.

The environment is attached only to publish jobs, so dry runs and image smoke
builds do not require approval.

### Auth paths

**PyPI (`publish-pypi`)** - if secret `PYPI_API_TOKEN` is non-empty, the job
uses `twine` with `__token__`. Otherwise it uses
`pypa/gh-action-pypi-publish` with OIDC. Trusted publisher for a new project
(PyPI "Pending publishers"): project `qat-proof`, owner `Yousofalali`,
repository `qat`, workflow `aegis-publish.yml`, environment `aegis-publish`.
After the project exists, the same values go in the project's Publishing
settings. PEP 740 attestations are produced by the action on the OIDC path.

**npm (`publish-npm`)** - if secret `NPM_TOKEN` is non-empty, the job writes a
temporary `.npmrc` under `$RUNNER_TEMP` (mode 600, env-token interpolation) and
publishes the tested tarball with `--provenance` when the repository is public.
Otherwise it uses npm Trusted Publishing over OIDC (npm CLI >= 11.5.1, Node >=
22.14; the job uses Node 24, which bundles npm 11.21.3 and asserts the minimum
versions). npm's trusted publisher is configured per package under Settings ->
Trusted publishing: organization/user, repository, workflow filename
`aegis-publish.yml`, optional environment `aegis-publish`, and allowed action
`npm publish`. Existing trusted publishers must allow direct `npm publish`; a
newer npm trusted publisher may require that explicitly. For a brand-new scoped
package the first publish may need the `NPM_TOKEN` bootstrap before the trusted
publisher exists; configure the trusted publisher after the first publish and
then remove the token. The package's `repository.url` must match the publishing
repository (it is currently `https://github.com/Yousofalali/qat.git`), so
**publish from the upstream repository**, not the fork. Trusted publishing is
rejected on private repositories with a clear error; use `NPM_TOKEN` there (no
provenance).

**crates.io (`publish-crates`)** - if secret `CARGO_REGISTRY_TOKEN` is non-empty,
the job runs `cargo publish --locked` with that token. Otherwise it exchanges
GitHub OIDC for a short-lived token via
`rust-lang/crates-io-auth-action@v1.0.6` and runs the same command. Trusted
publishing on crates.io is configured in the **crate's** settings after the
crate exists, so the first publish of `qat-verify` requires
`CARGO_REGISTRY_TOKEN`; then add the trusted publisher (repository
`Yousofalali/qat`, workflow `aegis-publish.yml`, environment `aegis-publish`)
and remove the token secret if desired. The template has zero dependencies and
is not a workspace member; `--locked` uses its checked-in `Cargo.lock`.

**GHCR (`publish-ghcr`)** - no secret. Logs in with `github.actor` /
`github.token`; job permissions include `packages: write`, `id-token: write`,
`attestations: write`. Buildx pushes with `provenance: mode=max` and `sbom:
true`. Job and meta gates restrict this to repository `Yousofalali/qat`; the
fork cannot push `ghcr.io/yousofalali/qat`. The first GHCR publish creates a
private package: the owner must set visibility to public and link it to the
repository before external `docker pull` works without auth. Tags are
`aegis-<version>` and moving `aegis`; no `latest` is moved.

**MCP (`publish-mcp`)** - GitHub OIDC only; no secret. See the dedicated
section below.

## Owner runbook: dry run, then publish

The workflow must exist on the repository's default branch before
`workflow_dispatch` works. Use the upstream repository (`Yousofalali/qat`) for
GHCR/MCP and (for npm provenance/trusted publishing) for npm.

### 1. Prepare versions and release

The Aegis workflow publishes only stable versions that agree everywhere. Do not
publish from the preview branch/tag. For a release candidate `X.Y.Z`:

1. Merge the Aegis work to `main` upstream; make the repository public if
   provenance/attestations and npm OIDC are wanted.
2. Update the version in all of:
   - `Cargo.toml` `[workspace.package] version` (drives the binary's
     `qat --version` and `qat-linux-x64` smoke check);
   - `packaging/aegis/python/pyproject.toml` and
     `packaging/aegis/python/src/qat_proof/__init__.py`;
   - `packaging/aegis/node/package.json`;
   - `packaging/aegis/crates/qat-verify/Cargo.toml` and its `Cargo.lock`;
   - `server.json`;
   - `.github/workflows/aegis-publish.yml` input default `version` (the
     validator checks it).
3. Run `python packaging/aegis/scripts/check-versions.py --expected-version X.Y.Z`
   and `python packaging/aegis/scripts/sync-sdk.py --check`.
4. Commit, tag `vX.Y.Z`, push the tag; `.github/workflows/release.yml` builds
   and publishes the GitHub release. Ensure the release includes the Windows zip
   in the flat Aegis layout (`release_zip_asset`, default
   `qat-aegis-preview-win64.zip`) and `SHA256SUMS.txt`/`CHECKSUMS.txt`. If the
   release uses a different zip layout, update `scripts/verify-release.ps1` and
   the input before expecting the publish gate to pass.
   > Historical note: at snapshot time the stable `v2.7.0` release existed and the tree
   > declared `2.7.0`, so the version/tag gate was satisfied. This is superseded by
   > v3.0.0; the remaining preflight mismatch was the zip layout described in
   > [Current blockers](#current-blockers).

### 2. Dry run (no credentials needed, no publishing)

```sh
gh workflow run aegis-publish.yml --repo Yousofalali/qat --ref main \
  -f version=X.Y.Z

gh run watch --repo Yousofalali/qat
```

Defaults are `publish=false`; all build jobs, Docker build + smoke, and
artifact validation run. With no `release_tag`, release verification is
skipped. To also verify the stable release and its Windows zip without
publishing:

```sh
gh workflow run aegis-publish.yml --repo Yousofalali/qat --ref main \
  -f version=X.Y.Z -f release_tag=vX.Y.Z
```

Optional dry-run extras: `-f build_source_image=true` (slow from-source image
build) and `-f directory_packet=true`.

### 3. Publish (explicit flags + environment approval)

Example: publish everything in one run (approve the `aegis-publish` deployment
when prompted):

```sh
gh workflow run aegis-publish.yml --repo Yousofalali/qat --ref main \
  -f version=X.Y.Z \
  -f publish=true \
  -f publish_pypi=true -f publish_npm=true -f publish_crates=true \
  -f publish_ghcr=true -f publish_mcp=true
```

Publish in stages if you prefer: PyPI/npm/crates first, verify them, then GHCR,
then MCP (`-f publish=true -f publish_mcp=true` after packages are live). The
`publish_mcp` job will not run for a repository other than
`Yousofalali/qat`, and will refuse if any selected package publish in the same
run failed. A publish run always re-runs all builds/tests and both release
gates first.

Manual fallback commands (owner, from a clean checkout on the release tag; must
be run by a human with credentials, never from this agent session):

```sh
# Python (PyPI)
python -m build --outdir packaging/aegis/dist/python packaging/aegis/python
python -m twine check packaging/aegis/dist/python/*
TWINE_USERNAME=__token__ python -m twine upload packaging/aegis/dist/python/qat_proof-X.Y.Z*

# npm (from the upstream repo; needs the @steadywrk scope)
(cd packaging/aegis/node && npm pack --pack-destination ../dist/npm)
npm publish packaging/aegis/dist/npm/steadywrk-qat-X.Y.Z.tgz \
  --access public --provenance --registry https://registry.npmjs.org

# crates.io
cargo publish --manifest-path packaging/aegis/crates/qat-verify/Cargo.toml --locked

# GHCR (Linux ELF binary; equivalent to the publish-ghcr job)
python packaging/aegis/scripts/stage-docker-context.py --qat-bin target/release/qat --version X.Y.Z
docker build -f packaging/aegis/docker/Dockerfile --build-arg VERSION=X.Y.Z \
  -t ghcr.io/yousofalali/qat:aegis-X.Y.Z packaging/aegis/dist/docker-context
docker run --rm --entrypoint /usr/local/bin/qat-aegis-smoke ghcr.io/yousofalali/qat:aegis-X.Y.Z
echo "$GHCR_TOKEN" | docker login ghcr.io -u Yousofalali --password-stdin
docker tag ghcr.io/yousofalali/qat:aegis-X.Y.Z ghcr.io/yousofalali/qat:aegis
docker push ghcr.io/yousofalali/qat:aegis-X.Y.Z
docker push ghcr.io/yousofalali/qat:aegis
```

Do not paste tokens into command lines or logs; use environment variables,
`docker login --password-stdin`, or GitHub environment secrets. Prefer the
workflow over manual publishing.

### 4. Verify what is live

```sh
curl -fsS https://pypi.org/pypi/qat-proof/X.Y.Z/json | jq '.info.version, .info.license_expression'
npm view @steadywrk/qat@X.Y.Z version dist.integrity dist.attestations
curl -fsS -A 'qat-release-check/1.0' https://crates.io/api/v1/crates/qat-verify/X.Y.Z | jq '.version.num'
docker buildx imagetools inspect ghcr.io/yousofalali/qat:aegis-X.Y.Z
curl -fsS 'https://registry.modelcontextprotocol.io/v0/servers?search=io.github.Yousofalali/qat' | head -c 2000
```

The last URL is a convenience check; confirm the current Official MCP Registry
query format in its documentation.

## Official MCP Registry

- **Namespace constraint:** GitHub OIDC authentication binds the server name to
  the GitHub identity that runs the publisher. The entry is
  `io.github.Yousofalali/qat`; it can only be published from repository
  **`Yousofalali/qat`** (owner `Yousofalali`) with `id-token: write`. A fork,
  including `Yousofalali/qat`, cannot publish this namespace. Both the
  existing `publish-mcp-registry.yml` and this workflow's `publish-mcp` job
  enforce the upstream restriction.
- **Metadata, not packages:** `server.json` describes the local stdio MCP server
  (`mcp/qat_mcp_server.py`) and currently has no `packages` array. Publishing
  the PyPI/npm/crates wrappers does not change the registry entry. Sync only
  after `server.json`'s `version` is bumped with the release; the job requires
  `server.json.version == version`, the `io.github.Yousofalali/qat` name, a
  description <= 100 chars and an HTTPS website, and it checks out the release
  tag.
- **Existing upstream workflow:** `.github/workflows/publish-mcp-registry.yml`
  triggers on `release: published` and `workflow_dispatch` on `main` in
  `Yousofalali/qat`; it validates `server.json` against the workspace version,
  downloads and cosign-verifies `mcp-publisher` v1.8.43, validates, logs in with
  `github-oidc` and publishes. It is upstream-only and was not modified here.
  If it succeeds on the release, do not also run `publish_mcp` for the same
  version; keep one path.
- **Manual/controlled sync:** `publish_mcp=true` in `aegis-publish.yml` runs
  after selected package publishes in the same run. It uses the same pinned
  publisher and cosign verification steps as the existing workflow. The latest
  publisher release observed on 2026-12-26 was v1.8.44; both workflows pin
  v1.8.43, so bump both deliberately after reviewing the new release and its
  cosign identity.
- **No OIDC token exchange is possible from this host or a fork**, and no MCP
  publish was attempted.

## GitHub Action Marketplace and `scripts/verify-release.ps1`

**Action.** The composite action in `.github/actions/qat-aegis-verify` is
usable by a pinned commit SHA but is **not on the Marketplace**. GitHub
Marketplace requires `action.yml` at the root of a public repository; the main
repository root already has a different `action.yml` (QAT Proof Verify), so a
separate public wrapper repository is the Marketplace path. Templates and the
full manual checklist are in `packaging/aegis/action/README.md`,
`action/marketplace/action.yml` (replace `REPLACE_WITH_PINNED_QAT_COMMIT_SHA`)
and `action/marketplace/LISTING.md`. Nothing in the publish workflow submits to
the Marketplace or changes the existing root action.

**Release verification.** `scripts/verify-release.ps1` checks a zip against a
`SHA256SUMS.txt` line, extracts it, verifies `examples/allowed.aegis.json` and
`examples/blocked.aegis.json`, composes allowed with itself, and runs the demo.
It expects the flat preview layout (`qat.exe` and `examples/` at the zip root).
It passed locally against the historical preview asset
`v2.5.1-aegis-preview.2/qat-aegis-preview-win64.zip` with that release's
`SHA256SUMS.txt`. The canonical v2.6.0 Windows zip does not carry `examples/` at
the root, so this check has not been run against v2.6.0. In the workflow,
`release-preflight` + `release-asset` run it
on `windows-latest` whenever `publish` is true or `release_tag` is supplied,
and all publish jobs depend on it. The canonical-asset command below is the
equivalent for v2.6.0; it is **not yet verified** until the zip layout or the
script is adapted for the portable-tree layout:

```powershell
gh release download v2.6.0 --repo Yousofalali/qat `
  --pattern qat-v2.6.0-windows-x64.zip --pattern SHA256SUMS.txt --dir release-assets
pwsh -NoProfile -File scripts/verify-release.ps1 `
  -ZipPath release-assets/qat-v2.6.0-windows-x64.zip `
  -SumsPath release-assets/SHA256SUMS.txt
```

## Directory / ecosystem-list submissions (no spam)

The user-requested "auto-PR to ecosystem lists" is **intentionally not
implemented**. Automated PRs to awesome-lists and similar directories are
low-quality outreach, often violate contribution rules, and harm the project's
reputation. Instead:

- `directory_packet=true` runs `packaging/aegis/scripts/directory-packet.py`
  and uploads `PACKET.md` + `packet.json` as an artifact. It writes a draft
  with coordinates, canonical links, suggested descriptions, a per-directory
  checklist and the policy. It does not open PRs, create issues, email anyone or
  post anywhere; `check-workflow.py` fails if PR/issue automation is added.
- `--check-live` performs read-only HTTPS GETs and records HTTP status; it is
  off by default and never submits.
- The owner submits manually, one list at a time, only where the project fits,
  after reading the current contribution guidelines, with affiliation
  disclosed and only verifiable claims. See
  [`packaging/aegis/directories/POLICY.md`](../packaging/aegis/directories/POLICY.md).

## Rollback, yank and revocation

Published versions are effectively permanent on public registries. Prefer a
patch release; use yanking/deprecation only for real defects.

| Registry | Mitigation / rollback | Notes |
| --- | --- | --- |
| PyPI | Yank the release in the PyPI web UI (project -> Manage -> Releases -> Yank) and publish a patch; revoke API tokens; delete/replace the pending/trusted publisher in project settings. | Yanked versions are hidden from resolvers but remain downloadable by exact pin; files/versions cannot generally be deleted/reused. |
| npm | `npm deprecate @steadywrk/qat@X.Y.Z "reason"`; `npm dist-tag`; `npm unpublish @steadywrk/qat@X.Y.Z --force` only if registry policy/time window allows; revoke the token and remove the trusted publisher; publish a patch. | Unpublishing breaks consumers and may be blocked; provenance entries in the transparency log are not removed. |
| crates.io | `cargo yank --vers X.Y.Z --manifest-path packaging/aegis/crates/qat-verify/Cargo.toml`; `cargo yank --vers X.Y.Z --undo` to restore; revoke tokens; remove the trusted publisher; publish a patch. | Versions cannot be deleted; yanked versions stay in the index and are hidden from new resolutions. |
| GHCR | Push a fixed image with a new version tag; retag `:aegis` to a known-good digest; delete a bad package version/tag in GitHub package settings; restrict visibility. | Deleting a digest used by others can break pulls; prefer a new patch and retagging. |
| Official MCP Registry | Publish corrected `server.json` at a new version via upstream OIDC; follow registry documentation for removal/correction if a bad entry must be taken down. | No delete operation is implemented in this repo. |
| GitHub Marketplace | Unpublish/disable the listing from the wrapper repository release page; move tags only with care because consumers pin SHAs. | Manual, owner-only; no listing exists yet. |
| Provenance/attestations | Cannot be "rolled back"; publish a new version and document the incident. Revoke tokens/trusted publishers immediately if compromised. | GitHub/npm/PyPI transparency logs are append-only evidence. |

## Supply-chain caveats

- **SHA-pinned actions.** All actions in `aegis-publish.yml` are pinned to full
  commit SHAs resolved 2026-12-26 (except `dtolnay/rust-toolchain`, pinned to a
  commit of its `stable` branch and constrained by `toolchain: 1.100.1`).
  Re-resolve and review pins before bumping. The MCP publisher is additionally
  cosign-verified by certificate identity before execution.
- **Pinned build tools.** Python build uses `build==1.6.1`, `twine==7.0.0`,
  `hatchling==1.33.0` (in `pyproject.toml`) and `pyyaml==6.0.5` for validators.
  Node uses Node 24.24.x / npm 11.21.3 on GitHub-hosted runners; the job
  asserts npm >= 11.5.1 and Node >= 22.14 for trusted publishing.
- **Least privilege.** Top-level permissions empty; build jobs grant only
  `contents: read` plus OIDC/attestations for optional artifact attestations;
  publish jobs add only `id-token: write` (and `packages: write` for GHCR);
  secrets are referenced only in publish jobs.
- **No binary bundling.** The wrappers contain no binary and do not download
  one. Users must obtain the signed `qat` binary themselves (release, installer
  or `cargo build`), which is a deliberate trust boundary. A missing/unknown
  binary fails closed (exit 1).
- **Thin-wrapper honesty.** These packages are not independent verifiers, not
  sandboxes and not attestation services. Public descriptions, READMEs and the
  directory packet say so explicitly.
- **Vendored SDK drift.** The Python/Node SDK snapshots are hash-checked
  (`sync-sdk.py --check`) before builds; CI fails if `sdks/` changed without a
  re-sync. The packaging adds only the CLI/helper layer.
- **Provenance limits.** GitHub artifact attestations and npm provenance require
  a public repository (and npm's `repository.url` must match the publishing
  repo). Private-repository runs skip GitHub attestation steps and reject npm
  OIDC without `NPM_TOKEN`. PyPI PEP 740 attestations require trusted
  publishing. GHCR buildx provenance/SBOM is enabled on push. These
  attestations describe how an artifact was built; they do not prove the code
  is correct or that a recorder was honest.
- **Split trust between release assets and packages.** The GHCR image is built
  in the workflow from `qat-cli` compiled at the release commit; the Windows
  release zip gate uses the published zip and its checksums. Neither the
  workflow nor the wrappers cryptographically verify the Rust verifier's source
  against an external anchor.
- **No automatic publishing on tags/pushes.** Image/package publication always
  requires a manual dispatch, explicit flags and environment approval (when
  configured). Existing workflows `publish-gh-packages.yml` and
  `publish-mcp-registry.yml` have their own triggers; review them separately.
- **Action/runner drift.** Re-check GitHub Action SHAs, PyPI/npm/crates trusted
  publisher settings and the `@steadywrk` scope before a release. Registry
  policies change; this document records a point-in-time state.

## Release checklist (linking existing workflows)

1. [ ] `ci.yml` is green on the branch and the Aegis work is merged to upstream
   `main` (or the owner explicitly authorizes publishing from the fork for
   PyPI/npm/crates; GHCR/MCP remain upstream-only).
2. [ ] Decide the stable version `X.Y.Z`; bump `Cargo.toml`, all three package
   manifests, `qat_proof.__version__`, the crate `Cargo.lock`, `server.json`
   (for MCP sync) and the workflow default; run `check-versions.py`.
3. [ ] Re-run `sync-sdk.py --check`, `check-workflow.py`, artifact/Docker static
   validators and the local tests; archive results in the release PR/notes.
4. [ ] Configure the protected environment `aegis-publish`, secrets/tokens
   and/or trusted publishers (PyPI pending/real publisher, npm trusted
   publisher after bootstrap, crates.io trusted publisher after bootstrap).
5. [ ] Make the repository public if provenance/PyPI/npm attestations are
   required; confirm `@steadywrk` scope ownership.
6. [ ] Update `server.json` and the release notes; ensure `docs/GITHUB_ACTION.md`
   usage points at a pinned commit.
7. [ ] Tag `vX.Y.Z`; let `release.yml` publish the stable GitHub release. Confirm
   `SHA256SUMS.txt`/`CHECKSUMS.txt`, the flat Windows preview zip asset for
   `verify-release.ps1`, and the SBOM/attestations.
8. [ ] Existing `publish-gh-packages.yml` may publish
   `@yousofalali/qat-proxy` to GitHub Packages on the tag; that is a separate
   package/registry and not part of this release. Existing
   `publish-mcp-registry.yml` may sync MCP metadata on the release; if it
   succeeds, skip `publish_mcp` in the Aegis workflow.
9. [ ] Dispatch `aegis-publish.yml` with `version=X.Y.Z -f release_tag=vX.Y.Z`
   and `publish=false`; confirm all builds, Docker smoke and release checks
   pass.
10. [ ] Dispatch with `publish=true` and the desired `publish_*` flags; approve
    the `aegis-publish` environment deployment. Do not approve if the dry run
    failed or the release/version is wrong.
11. [ ] Verify live: PyPI JSON, `npm view` + attestations, crates.io API, GHCR
    image inspect/pull, MCP registry search; check GHCR visibility and linked
    repository; check `qat-proof`, `@steadywrk/qat` and `qat-verify` installs.
12. [ ] Optional: generate `directory_packet=true`; review and submit manually
    per `packaging/aegis/directories/POLICY.md`. Do not automate PRs.
13. [ ] Record the release, any yanks/rollbacks and follow-ups in the release
    notes. Do not claim Marketplace or directory acceptance until it is real.

## Exact owner commands (quick reference)

```sh
# One-time checks (any host)
python packaging/aegis/scripts/sync-sdk.py --check
python packaging/aegis/scripts/check-versions.py --expected-version X.Y.Z
python packaging/aegis/scripts/check-workflow.py

# Dry run on GitHub (upstream, workflow on default branch)
gh workflow run aegis-publish.yml --repo Yousofalali/qat --ref main -f version=X.Y.Z

# Release with verification, no publish
gh workflow run aegis-publish.yml --repo Yousofalali/qat --ref main \
  -f version=X.Y.Z -f release_tag=vX.Y.Z

# Publish selected targets (environment approval required)
gh workflow run aegis-publish.yml --repo Yousofalali/qat --ref main \
  -f version=X.Y.Z -f publish=true \
  -f publish_pypi=true -f publish_npm=true -f publish_crates=true \
  -f publish_ghcr=true -f publish_mcp=true
```

There is no command in this repository that publishes without those explicit
flags, and this preparation task did not run any of them.
