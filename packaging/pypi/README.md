# qat-proxy

**Status: source package only — NOT published to PyPI yet.** There is no release on PyPI, so `uvx qat-proxy` will fail to resolve the package until this source in `packaging/pypi/` is published. See [Local use from this checkout](#local-use-from-this-checkout).

A thin, zero-dependency `uvx` / `pipx`-style launcher for [QAT](https://github.com/Yousofalali/qat)'s `qat proxy --mcp` command.

It is **not** a reimplementation of QAT: the package carries no policy, ledger or MCP logic and only uses the Python standard library. It resolves an official `qat` binary (or downloads the latest release asset for the current platform), runs `qat proxy <your args>` with inherited stdio, and exits with the child's exit code. Console script: `qat-proxy = qat_proxy.cli:main`; `python -m qat_proxy` works too.

## Requirements

- Python **>= 3.9** (standard library only — no runtime dependencies).
- Windows x64 or Linux x64 for the automatic release download. On other platforms, set `QAT_BIN` to an existing `qat` binary (or put one on `PATH`).
- Network access to `api.github.com` and `github.com` on first use (or a pre-populated cache / `QAT_BIN`).

## Usage (once published)

```sh
uvx qat-proxy -- --mcp --auto-scope -- python ./my_mcp_server.py
```

The launcher strips the leading `--` and runs:

```sh
qat proxy --mcp --auto-scope -- python ./my_mcp_server.py
```

More examples:

```sh
# default-deny proxy with a read-only auto-scope bound to the current workspace
uvx qat-proxy -- --mcp --auto-scope --workspace . -- python ./my_mcp_server.py

# write a session proof
uvx qat-proxy -- --mcp --auto-scope --proof-out ./out.qat-proof -- python ./my_mcp_server.py

# qat proxy's own help (forwarded to the binary)
uvx qat-proxy -- --help

# wrapper help and wrapper version (handled by this package, no binary needed)
uvx qat-proxy --help
uvx qat-proxy --version
```

Everything after `--` is forwarded verbatim; the launcher only adds the leading `proxy` subcommand. If your runner removes the leading `--` itself, the same command works without it. `--help` / `-h` / `--version` / `-V` are handled by the wrapper only when they are the **first** argument — use `-- --help` to reach `qat proxy`'s help.

> **Version note:** this launcher is version **2.4.0**, matching the workspace version in `Cargo.toml`. The automatic download asks GitHub for release tag `v2.4.0` and refuses a different tag. `--session-proof` and `--summary-json` are not `qat proxy` flags. The proof flag is `--proof-out`.

## Local use from this checkout

```sh
# from the repository root; use any Python >= 3.9
python -m qat_proxy --help                     # after adding packaging/pypi to sys.path, see below
$env:QAT_BIN = "C:\path\to\qat\target\release\qat.exe"
```

Run `python -m qat_proxy` from inside `packaging/pypi/` (the package directory is on `sys.path` automatically), or install it:

```sh
cd packaging/pypi
python -m pip install .        # needs a build backend (hatchling) available to pip
qat-proxy --help
python -m qat_proxy --version
qat-proxy -- --help
```

With `uv`/`uvx` (development, from the repository root):

```sh
uvx --from .\packaging\pypi qat-proxy --help
uvx --from .\packaging\pypi qat-proxy -- --mcp --auto-scope -- python .\my_mcp_server.py
```

Passing `--help`, `--version`, or a leading `--` behaves the same as in the published usage above.

## How the `qat` binary is resolved

In order — the first hit wins:

1. **`QAT_BIN`** — full path to an existing `qat` / `qat.exe`. If set to a path that does not exist, the launcher exits 1 with an error (it does not silently fall through).
2. **`PATH`** — `qat.exe` on Windows, `qat` on Linux (resolved with `shutil.which`).
3. **Cache** — a previously downloaded release under the cache directory (see below). The cache is keyed by release tag; a `current` pointer file records the tag.
4. **Download** — GitHub release tag `v` plus this package version (`https://api.github.com/repos/Yousofalali/qat/releases/tags/v2.4.0`), choosing the asset ending in `-windows-x64.zip` (Windows) or `-linux-x64.tar.gz` (Linux). HTTPS only, except a loopback `QAT_RELEASE_BASE` used by the local fake-release tests. The archive SHA-256 must match `SHA256SUMS.txt` from the same release before extraction. The `qat/qat.exe` (or `qat/qat`) binary inside is then cached and run.

If all four fail, the launcher prints what it tried and how to fix it (set `QAT_BIN`, put `qat` on `PATH`, download a release manually) and exits **1**. It never pretends a proxy ran.

### Cache

| Platform | Default cache directory |
| --- | --- |
| Windows | `%LOCALAPPDATA%\qat-proxy` |
| Linux | `$XDG_CACHE_HOME/qat-proxy`, else `~/.cache/qat-proxy` |
| macOS | `~/Library/Caches/qat-proxy` (manual `QAT_BIN` only — no macOS release asset) |

Set `QAT_CACHE_DIR` to override the location. Downloaded releases live in `<cache>/<tag>/` (the full extracted portable tree — on Windows `qat.exe` needs its sibling DLLs/data) with the active tag in `<cache>/current`.

The cache is checked before the network and is **not refreshed automatically**. After a newer QAT release is published, delete the cache directory (or point `QAT_CACHE_DIR` at a fresh path) to make the launcher download the latest release again.

## What is downloaded, and trust

- The launcher downloads **the official release asset** from `github.com/Yousofalali/qat/releases` over HTTPS. It does not build QAT and does not ship a QAT binary.
- The release binary is the official artifact produced by the project's own release pipeline. The release publishes `SHA256SUMS.txt`; when the repository is public, the workflow also produces GitHub build attestations (`gh attestation verify <asset> --repo Yousofalali/qat`). See the release notes and `docs/RELEASE.md` for what each release actually carries: Windows Authenticode code signing is listed there as planned, not implemented, and attestation steps are skipped for private-repository runs.
- This launcher verifies the downloaded archive against the release `SHA256SUMS.txt` before extraction. A mismatch exits 1 and does not cache the binary. It does not verify GitHub attestations. Release signing has not landed: if a release publishes `SHA256SUMS.txt.sig` or `SHA256SUMS.txt.asc`, this launcher refuses to run that release until signature verification is implemented. If you need a binary you verified yourself, set `QAT_BIN` to it.
- No telemetry or analytics. The only network request is the GitHub release lookup/download when neither `QAT_BIN`, `PATH`, nor the cache provides a binary. Diagnostics go to **stderr**, never stdout, so the MCP JSON-RPC stream stays clean.
- On Windows the portable release zip is large (tens of MB: CLI + HUD + DLLs); only the `qat.exe` part is used by this launcher. On Linux the CLI tarball is extracted.

## WASM fallback is a separate path

QAT also offers a zero-install **browser WASM playground** — <https://yousofalali.github.io/qat/> (source: `docs/index.html`), which runs the `qat-brain` decision core compiled to WASM client-side. That is a **separate path**: this launcher does **not** run WASM, does not bundle it, and cannot provide `qat proxy` from it. Use the playground for a browser-side policy decision/forensic check; use this package to cold-start the release binary's `qat proxy --mcp` without a Rust toolchain.

## Scope and non-claims

- This is a distribution launcher only. It is not a sandbox and not a security boundary; QAT's own documentation describes exactly what `qat proxy` does and does not mediate.
- It does not modify `PATH`, install a system service, or edit shell profiles.
- Not published to PyPI yet. Publishing is a maintainer action in a release workflow, not part of this package's local use.

## Owner publish step

Do not run this from an agent session. After the matching GitHub release `v2.4.0` exists and `SHA256SUMS.txt` lists the Windows x64 zip and Linux x64 tarball:

```sh
python packaging/launcher-version.py
cd packaging/pypi
python -m unittest discover -s tests -v
python -m build
twine upload dist/*
```

macOS and Linux arm64 hosts still need `QAT_BIN` or `PATH` until those release assets exist.

## License

Apache-2.0. See [LICENSE](./LICENSE); the repository-level `LICENSE` and `NOTICE` also apply.
