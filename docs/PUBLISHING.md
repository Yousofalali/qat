# Packages and releases of QAT Aegis

How the thin clients under [`packaging/aegis`](../packaging/aegis/README.md) are built, checked and withdrawn. The canonical download is the [GitHub release](https://github.com/Yousofalali/qat/releases) with its checksums. The packages below are prepared and tested in this repository. Until a registry page exists for one of them, build it from source.

| Artifact | Coordinate | Source |
|---|---|---|
| Python client and command line | PyPI `qat-proof` (import `qat_proof`) | `packaging/aegis/python` |
| Node client and command line | npm `@steadywrk/qat` (bin `qat-aegis`) | `packaging/aegis/node` |
| Rust thin client | crates.io `qat-verify` | `packaging/aegis/crates/qat-verify` |
| Container | `ghcr.io/yousofalali/qat:aegis-<version>` | `packaging/aegis/docker` |
| MCP Registry entry | `io.github.Yousofalali/qat`, metadata for the local stdio server | root `server.json` |
| GitHub Action | `.github/actions/qat-aegis-verify` | in the tree; pin it to a commit |

The clients are **thin**. They build the arguments, start the `qat` binary, return its JSON and pass on its exit code. They do not verify anything themselves, and they neither contain nor download a `qat` binary. A missing binary fails closed.

## Build and check locally

[`packaging/aegis/README.md`](../packaging/aegis/README.md) has the layout and the commands, and [`packaging/aegis/VALIDATION.md`](../packaging/aegis/VALIDATION.md) has the recorded results. In short:

```sh
python packaging/aegis/scripts/check-versions.py
python packaging/aegis/scripts/sync-sdk.py --check
python packaging/aegis/scripts/check-workflow.py
```

The clients are at version 2.7.0. They have not been moved to 3.0.0 yet, and `check-versions.py` reports exactly that.

- The Python wheel and the npm tarball are built, their contents are validated, and their tests run against the real `qat` binary.
- The vendored SDK snapshots are compared by hash with `sdks/`, so a change there without a new sync fails.
- The crate runs its unit and integration tests and `cargo package`.
- The image runs as a non-root user and has an offline smoke test.

## Verify a release archive

```powershell
pwsh -NoProfile -File scripts/verify-release.ps1 `
  -ZipPath <zip> -SumsPath SHA256SUMS.txt
```

The script compares the archive with its checksum line, extracts it, verifies the allowed and the blocked sample bundle, composes them and runs the demo, all without a network. It expects the flat layout with `qat.exe` and `examples/` at the root of the archive.

## Check what is live

```sh
curl -fsS https://pypi.org/pypi/qat-proof/X.Y.Z/json
npm view @steadywrk/qat@X.Y.Z version dist.integrity dist.attestations
docker buildx imagetools inspect ghcr.io/yousofalali/qat:aegis-X.Y.Z
curl -fsS 'https://registry.modelcontextprotocol.io/v0/servers?search=io.github.Yousofalali/qat'
```

## The publishing workflow

[`packaging/aegis/workflows/aegis-publish.yml`](../packaging/aegis/workflows/aegis-publish.yml) is a template with a manual trigger only.

- Without `publish=true` it only builds and validates.
- Publishing also needs a flag per registry, an existing release with the same version, and an approval in a protected environment.
- Every action is pinned to a commit. Build jobs get no publishing credentials.
- Where a registry supports it, the workflow uses short-lived OIDC tokens instead of stored ones.
- An attestation from the build platform says how an artifact was built. It does not say that the code is correct or that a recorder was honest.

## Withdraw a version

A published version is close to permanent. Prefer a patch release.

| Registry | What can be done |
|---|---|
| PyPI | Yank the release and publish a patch. An exact pin still installs a yanked version |
| npm | `npm deprecate`, then a patch. Unpublishing breaks others and may be refused |
| crates.io | `cargo yank`, then a patch. A version cannot be deleted |
| GHCR | Push a fixed image under a new tag and move `:aegis` to a known digest |
| MCP Registry | Publish corrected metadata under a new version |
