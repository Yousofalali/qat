# QAT Aegis verifier/demo container

An offline verifier image around the signed `qat` binary, bundled with the
tracked example bundles and a smoke script. It is a thin runtime: it does not
re-implement verification, is not a sandbox, and does not claim a recorder was
honest.

- Image: `ghcr.io/yousofalali/qat` (tags `aegis-<version>` and `aegis`; **no
  `latest`** tag is moved by the Aegis workflow, so a CLI image can coexist
  under other tags).
- Platform: `linux/amd64` (the binary is the Linux x64 `qat` build).
- Runtime: `ubuntu:24.04`, non-root UID/GID `10001`, no package installs, no
  network needed; entrypoint `/usr/local/bin/qat`, default command verifies the
  bundled `allowed.aegis.json`.
- Bundled: `examples/{allowed,blocked}.aegis.json`,
  `examples/{allowed,blocked}.qat-proof`, `examples/tampered.aegis.json` (the
  tracked tampered Lens sample), `LICENSE`, `NOTICE`, and
  `/usr/local/bin/qat-aegis-smoke`.

## Build locally (Linux)

The default Dockerfile consumes a **Linux** `qat` binary staged into a small
context (the binary is not committed):

```sh
python packaging/aegis/scripts/stage-docker-context.py --qat-bin target/release/qat
docker build -f packaging/aegis/docker/Dockerfile \
  --build-arg VERSION=2.6.0 \
  --build-arg REVISION="$(git rev-parse HEAD)" \
  -t ghcr.io/yousofalali/qat:aegis-2.6.0 \
  packaging/aegis/dist/docker-context
```

`Dockerfile.source` builds `qat-cli` from source instead
(`docker build -f packaging/aegis/docker/Dockerfile.source .` from the repo
root); it is slower, optional, and only built by CI when
`build_source_image=true`.

## Run

```sh
# Default: verify the bundled allowed bundle and print its JSON report.
docker run --rm ghcr.io/yousofalali/qat:aegis-2.6.0

# Verify your own bundle (mounted read-only).
docker run --rm -v "$PWD/evidence:/evidence:ro" ghcr.io/yousofalali/qat:aegis-2.6.0 \
  aegis verify --json --public-key <64-hex> /evidence/release.aegis.json

# Full offline smoke test (allowed/blocked/tampered/compose/proof).
docker run --rm --entrypoint /usr/local/bin/qat-aegis-smoke ghcr.io/yousofalali/qat:aegis-2.6.0
```

The demo (`qat aegis demo`) is not the default command because its blocked
transaction depends on OS confinement inside the container. If your runtime
supports it, run `docker run --rm ghcr.io/yousofalali/qat:aegis-2.6.0 aegis demo`.

## CI and publishing

The Aegis publish workflow builds the image from the Linux x64 binary produced
by its own `linux-cli` job and runs the smoke checks. Pushing is gated on
`publish=true`, `publish_ghcr=true`, repository `Yousofalali/qat`, and the
`aegis-publish` environment. GHCR packages created by `GITHUB_TOKEN` default to
private: the owner must set the package visibility to public (and link it to
the repository) before external users can pull without authenticating. On the
fork, GHCR pushes are refused by design; only build/smoke runs.

Local Docker was unavailable on the authoring host at validation time, so the
image build itself is validated only in CI; static Dockerfile/context checks
run locally (see `packaging/aegis/VALIDATION.md`).
