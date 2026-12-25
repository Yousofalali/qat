# @yousofalali/qat-proxy

**Status: source package only — NOT published to npm yet.** There is no tarball on the npm registry, so `npx @yousofalali/qat-proxy` will fail with a 404 until this package is published from `packaging/npm/`. See [Local use from this checkout](#local-use-from-this-checkout).

A thin, zero-dependency `npx` launcher for [QAT](https://github.com/Yousofalali/qat)'s `qat proxy --mcp` command.

It is **not** a reimplementation of QAT: it carries no policy, ledger or MCP logic. It resolves an official `qat` binary (or downloads the latest release asset for the current platform), runs `qat proxy <your args>` with inherited stdio, and exits with the child's exit code.

## Requirements

- Node.js **>= 18** (uses only the Node standard library — no runtime dependencies).
- Windows x64 or Linux x64 for the automatic release download. On other platforms, set `QAT_BIN` to an existing `qat` binary (or put one on `PATH`).
- `tar` (Windows 10+ includes `tar.exe`; Linux uses `tar -xzf`). On Windows the zip extraction falls back to PowerShell `Expand-Archive`.
- Network access to `api.github.com` and `github.com` on first use (or a pre-populated cache / `QAT_BIN`).

## Usage (once published)

```sh
npx @yousofalali/qat-proxy -- --mcp --auto-scope -- python ./my_mcp_server.py
```

`npx` passes the `--` through to the launcher; the launcher strips the leading `--` and runs:

```sh
qat proxy --mcp --auto-scope -- python ./my_mcp_server.py
```

More examples:

```sh
# default-deny proxy with a read-only auto-scope bound to the current workspace
npx @yousofalali/qat-proxy -- --mcp --auto-scope --workspace . -- python ./my_mcp_server.py

# write a session proof
npx @yousofalali/qat-proxy -- --mcp --auto-scope --proof-out ./out.qat-proof -- python ./my_mcp_server.py

# qat proxy's own help (forwarded to the binary)
npx @yousofalali/qat-proxy -- --help

# wrapper help and wrapper version (handled by this package, no binary needed)
npx @yousofalali/qat-proxy --help
npx @yousofalali/qat-proxy --version
```

Everything after `--` is forwarded verbatim; the launcher only adds the leading `proxy` subcommand. If your runner removes the leading `--` itself, the same command works without it. `--help` / `-h` / `--version` / `-V` are handled by the wrapper only when they are the **first** argument — use `-- --help` to reach `qat proxy`'s help.

> **Version note:** this launcher is version **2.5.0**, matching the workspace version in `Cargo.toml`. The automatic download asks GitHub for release tag `v2.5.0` and refuses a different tag. `--session-proof` and `--summary-json` are not `qat proxy` flags. The proof flag is `--proof-out`.

## Local use from this checkout

```sh
# from the repository root (PowerShell)
node .\packaging\npm\bin\qat-proxy.js --help
node .\packaging\npm\bin\qat-proxy.js --version

$env:QAT_BIN = "C:\path\to\qat\target\release\qat.exe"
node .\packaging\npm\bin\qat-proxy.js -- --help
node .\packaging\npm\bin\qat-proxy.js -- --mcp --auto-scope -- python .\my_mcp_server.py
```

Build the package tarball and install it locally:

```sh
cd packaging/npm
npm pack                              # -> yousofalali-qat-proxy-2.5.0.tgz
npm install -g .\yousofalali-qat-proxy-2.5.0.tgz
qat-proxy --version
```

## How the `qat` binary is resolved

In order — the first hit wins:

1. **`QAT_BIN`** — full path to an existing `qat` / `qat.exe`. If set to a path that does not exist, the launcher exits 1 with an error (it does not silently fall through).
2. **`PATH`** — `qat.exe` on Windows, `qat` on Linux.
3. **Cache** — a previously downloaded release under the cache directory (see below). The cache is keyed by release tag; a `current` pointer file records the tag.
4. **Download** — GitHub release tag `v` plus this package version (`https://api.github.com/repos/Yousofalali/qat/releases/tags/v2.5.0`), choosing the asset ending in `-windows-x64.zip` (Windows) or `-linux-x64.tar.gz` (Linux). HTTPS only, except a loopback `QAT_RELEASE_BASE` used by the local fake-release tests. The archive SHA-256 must match `SHA256SUMS.txt` from the same release before extraction. The `qat/qat.exe` (or `qat/qat`) binary inside is then cached and run.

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
- Not published to npm yet. Publishing is a maintainer action in a release workflow, not part of this package's local use.

## Owner publish step

Do not run this from an agent session. After the matching GitHub release `v2.5.0` exists and `SHA256SUMS.txt` lists the Windows x64 zip and Linux x64 tarball:

```sh
python packaging/launcher-version.py
cd packaging/npm
npm test
npm publish --access public
```

macOS and Linux arm64 hosts still need `QAT_BIN` or `PATH` until those release assets exist.

## License

Apache-2.0. See [LICENSE](./LICENSE); the repository-level `LICENSE` and `NOTICE` also apply.
