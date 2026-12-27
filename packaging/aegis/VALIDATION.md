# Aegis packaging - local validation record

> **Historical record (2.5.1 preview packaging).** These results were captured on 2026-12-26 for the preview branch and the 2.5.1 manifests. v2.6.0 is now released from `main`; the Aegis wrapper packages remain unpublished. The version numbers, digests and artifact counts below describe that earlier packaging run and were not edited.

Date: 2026-12-26 (America/Chicago). Host: Windows x64. Branch:
`feat/aegis-omega`. **No git commit/push, no registry publish, no GHCR push, no
MCP sync, no PR/issue, no Marketplace submission, no secret access.**

## Environment

| Tool | Version / state |
| --- | --- |
| Python | 3.12.10 |
| build / twine / hatchling | 1.6.1 / 7.0.0 / 1.33.0 (temp venv `%TEMP%\qat-aegis-build-venv`; hatchling fetched by build isolation; no system packages installed) |
| PyYAML | 6.0.5 |
| Node / npm | v26.15.1 / 11.21.3 |
| cargo / rustc | 1.101.0 / 1.101.0 |
| PowerShell | 7.7.1 |
| gh CLI | 2.108.0, authenticated with a separate read-only account |
| Docker | **not installed / no daemon** (`docker --version` produced no output) |
| `qat` binary used for tests | `target/release/qat.exe`, reports `qat 2.5.0` (preview build) |
| Package version validated | **2.5.1** (workspace, `server.json`, manifests and workflow were aligned to 2.5.1 during release preparation) |

Version note: the workspace version was bumped to `2.5.1` concurrently while
this packaging work was in progress. The Aegis manifests, crate `Cargo.lock`,
README/runbook commands and workflow default were realigned to `2.5.1` and all
artifacts were rebuilt/revalidated. The locally built `qat.exe` still reports
`qat 2.5.0`; package tests are version-agnostic and exercised the real preview
binary. The workflow's `linux-cli` job builds from source and asserts
`qat 2.5.1`; the final `v2.5.1` release zip gate has not been run because no
stable upstream `v2.5.1` release exists yet.

## Commands and observed results

All commands were run from the repository root unless noted. `QAT_BIN` pointed
at `target/release/qat.exe`; `QAT_REQUIRE_INTEGRATION=1` turned a missing
binary into a failure; `QAT_TEST_DEMO=1` enabled the confinement-dependent
demo tests on this Windows host.

### Sync, versions, workflow, YAML, compile

```text
$ python packaging/aegis/scripts/sync-sdk.py --check
OK  python SDK snapshot matches sdks/python/qat_aegis.py
OK  node SDK snapshot matches sdks/node/qat-aegis.mjs
exit 0

$ python packaging/aegis/scripts/check-versions.py --expected-version 2.5.1
OK  all Aegis package coordinates agree on version 2.5.1
exit 0

$ python packaging/aegis/scripts/check-workflow.py
OK  workflow safety checks passed (177 checks)
exit 0

$ python -c "import yaml; w=yaml.safe_load(open('packaging/aegis/workflows/aegis-publish.yml',encoding='utf-8')); print('workflow jobs:',len(w['jobs'])); print('default version:', w[True]['workflow_dispatch']['inputs']['version']['default'])"
workflow jobs: 15
default version: 2.5.1

$ python -m compileall -q packaging/aegis/python/src packaging/aegis/scripts
exit 0
```

YAML parse of `.github/actions/qat-aegis-verify/action.yml` and
`packaging/aegis/action/marketplace/action.yml` both produced
`QAT Aegis Verify`. The action templates were parsed, not executed on GitHub.

### Python package (`qat-proof` 2.5.1)

```text
$ python -m build --outdir packaging/aegis/dist/python packaging/aegis/python
Successfully built qat_proof-2.5.1.tar.gz and qat_proof-2.5.1-py3-none-any.whl
exit 0

$ python -m twine check packaging/aegis/dist/python/*
...qat_proof-2.5.1-py3-none-any.whl: PASSED
...qat_proof-2.5.1.tar.gz: PASSED
exit 0

$ python packaging/aegis/scripts/validate-artifacts.py --version 2.5.1 \
    --python-dist packaging/aegis/dist/python \
    --npm-tarball packaging/aegis/dist/npm/steadywrk-qat-2.5.1.tgz \
    --crate packaging/aegis/dist/crate/qat-verify-2.5.1.crate
OK  crate: README states it is a thin wrapper, not an independent verifier
OK: 44 checks passed, 0 failed
exit 0

$ <temp venv>/python -m pip install --no-deps --force-reinstall packaging/aegis/dist/python/qat_proof-2.5.1-py3-none-any.whl
$ <temp venv>/python -m unittest discover -s packaging/aegis/python/tests -v
Ran 19 tests in 2.181s
OK
exit 0
```

The 19 tests include package surface/version metadata, binary lookup,
vendored-SDK hash sync, CLI help/version, missing-binary failure, verify
allowed/blocked/tampered, compose allow/block and CLI exit codes 0/2, proof
accept/wrong-key and CLI exit codes, `--report-out`, `doctor`, and the demo
(allowed + blocked bundles produced under OS confinement). The wheel is
`qat_proof-2.5.1-py3-none-any.whl`; the sdist includes tests.

### Node package (`@steadywrk/qat` 2.5.1)

```text
$ QAT_BIN=target/release/qat.exe node --test packaging/aegis/node/test/
ℹ tests 11
ℹ pass 11
ℹ fail 0
ℹ skipped 0
exit 0

$ (cd packaging/aegis/node && npm pack --json --pack-destination ../dist/npm)
packaging/aegis/dist/npm/steadywrk-qat-2.5.1.tgz   (18,804 bytes; 9 entries; exit 0)

$ node --test sdks/node/test_qat_aegis.mjs      # upstream Node SDK, final snapshot
ℹ tests 8
ℹ pass 8
ℹ fail 0
exit 0
```

Package tests cover exports, zero dependencies, bin/shebang, `--version`/help,
`findQat` with explicit env and missing `QAT_BIN`, CLI fail-closed on missing
binary, vendored SDK byte equality, verify/compose/proof API + CLI exit codes,
`--report-out`, doctor and the demo. The tarball allowlist, metadata, shebang,
and absence of `node_modules`/tests were validated by `validate-artifacts.py`
(part of the 44 checks above). The tarball install + installed-bin smoke test
is implemented in the CI job; locally the package tests and tarball validation
passed.

### crates.io template (`qat-verify` 2.5.1, not published)

```text
$ CARGO_TARGET_DIR=packaging/aegis/dist/cargo-target QAT_BIN=target/release/qat.exe \
    cargo test --manifest-path packaging/aegis/crates/qat-verify/Cargo.toml
     Running unittests src\lib.rs
test result: ok. 7 passed; 0 failed; 0 ignored
     Running tests\cli.rs
test result: ok. 6 passed; 0 failed; 0 ignored
exit 0

$ cargo package --manifest-path packaging/aegis/crates/qat-verify/Cargo.toml --allow-dirty
   Packaging qat-verify v2.5.1
   Verifying qat-verify v2.5.1
exit 0

$ cargo publish --dry-run --manifest-path packaging/aegis/crates/qat-verify/Cargo.toml --allow-dirty
   Uploading qat-verify v2.5.1 (...)
warning: aborting upload due to dry run
exit 0
```

`cargo package --list` showed 10 files (including `Cargo.lock`,
`Cargo.toml.orig`, `.cargo_vcs_info.json`, README/LICENSE/NOTICE, sources and
tests). The template is its own Cargo workspace root (`[workspace]`), is not a
root workspace member, and has zero dependencies. `Cargo.lock` records
`version = "2.5.1"`.

### Local Docker availability and static validation

`docker --version` / `docker info` were unavailable. **No image was built,
run or pushed.**

```text
$ python packaging/aegis/scripts/stage-docker-context.py \
    --qat-bin target/release/qat.exe --version 2.5.1 --allow-non-linux
staged docker context: ...\packaging\aegis\dist\docker-context
  version=2.5.1 revision=unknown linux_elf=False files=10
WARNING: non-ELF binary staged with --allow-non-linux; do NOT run docker build with this context.

$ python packaging/aegis/scripts/check-dockerfile.py --context packaging/aegis/dist/docker-context
OK  Dockerfile static checks passed (62 checks)

$ python packaging/aegis/scripts/validate-artifacts.py --version 2.5.1 \
    --docker-context packaging/aegis/dist/docker-context --allow-non-linux-docker
OK: 6 checks passed, 0 failed
```

The staged context used the Windows preview binary **only** to exercise
structure and the static validators; `context.json` records
`linux_elf: false`. It is not a usable image context. `check-dockerfile.py`
also checks `Dockerfile.source` COPY sources against the repository and the
smoke script assertions/shell syntax; `bash -n` was skipped locally because
`bash` is not on PATH (CI's `ubuntu-24.04` runners have it). Actual `docker
build`, non-root smoke, and GHCR push are implemented in the workflow but have
**not been executed**.

### Release asset verification

The fork's public pre-release `v2.5.1-aegis-preview.2` was inspected via the
GitHub API: assets `qat-aegis-preview-win64.zip` (15,868,765 bytes),
`qat.exe`, `qat-probe.exe`, `qat-oracle.exe`, `SHA256SUMS.txt`. The downloaded
release `SHA256SUMS.txt` is byte-identical to local `dist/release/SHA256SUMS.txt`
and the downloaded zip SHA-256 is
`c55dcc66f997858b4fa8e782f0900f358ededf0455e54cfdb2664ba557e5d52e`.

```text
$ pwsh -NoProfile -File scripts/verify-release.ps1 \
    -ZipPath <temp>\qat-aegis-preview-win64.zip \
    -SumsPath <temp>\SHA256SUMS.remote.txt
...
OK  release package verified offline: qat-aegis-preview-win64.zip
exit 0
```

This verifies checksum, extracted allowed/blocked bundles, compose and demo.
The workflow additionally requires a stable, non-prerelease `v<version>` tag
and the Windows zip asset before publishing; the preview release does not
satisfy that gate.

### Existing Python SDK

```text
$ QAT_BIN=target/release/qat.exe python -m unittest sdks/python/test_qat_aegis.py -v
Ran 7 tests in 0.167s
OK
```

### Directory packet

```text
$ python packaging/aegis/scripts/directory-packet.py --version 2.5.1 \
    --out packaging/aegis/dist/directory-packet
wrote ...\packaging\aegis\dist\directory-packet\PACKET.md
wrote ...\packaging\aegis\dist\directory-packet\packet.json
STATUS: DRAFT only; no submissions were made.
```

The workflow step that runs this script never opens PRs/issues or contacts
anyone; `check-workflow.py` forbids PR/issue automation.

## Artifact SHA-256 (2.5.1, locally built)

```text
2dd346577e59c66663abe1831a4363aa03790f3ea46caa1f29cdc4689208c7fd  qat_proof-2.5.1-py3-none-any.whl
0e0ad2c043291aea9b836789d50c2fe2a7de1fbbf096e067b009c314510423c4  qat_proof-2.5.1.tar.gz
87464a962bd25cfd0d868aa9e7a071aa736e458dc3b162435131fa1fa0da4722  steadywrk-qat-2.5.1.tgz
fd6438b34fee0513e220a5a2a0baf28d6eac894985648fa19912b24344e7b629  qat-verify-2.5.1.crate
```

These are local build hashes only; CI rebuilds artifacts and hashes are not
published anywhere.

## Registry name checks (read-only, unauthenticated)

`HEAD` requests on 2026-12-26 returned HTTP 404 for: PyPI `qat-proof`,
`qat-aegis`, `qat-proxy`; npm `@steadywrk/qat`, `@yousofalali/qat`,
`@yousofalali/qat-proxy`, `qat-aegis`; crates.io `qat-verify`,
`qat-verify-wasm`, `qat-aegis`. A 404 does not reserve a name.

## Not executed

- No `docker build`, `docker run`, `docker push`, GHCR login or registry pull.
- No GitHub Actions dispatch of `aegis-publish.yml` (or any other workflow).
- No publish to PyPI, npm, crates.io, GitHub Packages or the Official MCP
  Registry; no Marketplace submission; no directory PR/issue/email.
- No git commit, tag, branch, push or PR. The working tree was left as found
  apart from new files under the task's exclusive write scope (plus generated
  ignored build outputs under `packaging/aegis/dist/`).
- No secrets were read, printed or written.

## Reproduce locally

Use the commands in the "Quick local dry run" section of
[`packaging/aegis/README.md`](README.md) and the release-asset commands in
[`docs/PUBLISHING.md`](../../docs/PUBLISHING.md). For the Python build/test
commands, install `build==1.6.1` and `twine==7.0.0` in a throwaway virtual
environment (as done here) rather than into the system interpreter.
