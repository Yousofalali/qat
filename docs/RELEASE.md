# Release engineering — QAT 1.0.0

> **v2.7.0 note (2026-12-27):** This page records the **v1.0.0** release-engineering
> baseline (build host, hashes, sizes, pipeline). The current release is **v2.7.0**;
> its assets are published on the
> [v2.7.0 release](https://github.com/Yousofalali/qat/releases/tag/v2.7.0)
> (`qat-v2.7.0-windows-x64-setup.exe`, `qat-v2.7.0-windows-x64.zip`,
> `qat-v2.7.0-linux-x64.tar.gz`, `qat-v2.7.0-linux-x64.AppImage`,
> `qat_2.7.0_amd64.deb`, Linux arm64 and macOS tarballs, `qat-2.7.0.cdx.json`,
> `CHECKSUMS.txt`, `SHA256SUMS.txt`). Treat the v1.0.0 hashes and sizes below as
> that recorded build only, not as current downloads. The v2.7.0 release was built
> by `.github/workflows/release.yml` from the `v2.7.0` tag; verify the published
> `CHECKSUMS.txt` rather than the historical hashes in this file.

**Files:** [INSTALL.md](INSTALL.md) · [RELEASE.md](RELEASE.md) · [../THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) · [../LICENSE](../LICENSE)
**Last local validation:** 2026-12-20 (Windows host, Asia/Amman). Windows artifacts were built and
smoke-tested; Linux packaging/CI is configuration only on this host (no WSL2 — see
[Known gaps](#known-gaps-and-release-gates)).

## What ships

| Artifact | Where it comes from | Consumer |
| --- | --- | --- |
| `qat-v1.0.0-windows-x64.zip` | `scripts/package-release.ps1` | portable tree; `install.ps1 -LocalArchive`; manual extract |
| `qat-v1.0.0-windows-x64-setup.exe` | Inno Setup 6.7.4 compiling `installer/qat.iss` | per-user Windows installer |
| `qat-v1.0.0-linux-x64.tar.gz` | `scripts/package-linux.sh` (CI `linux-x64`) | `install.sh` |
| `qat_1.0.0_amd64.deb` | `dpkg-deb --root-owner-group` in `package-linux.sh` | Debian/Ubuntu `dpkg -i` / `apt install ./…` |
| `qat-v1.0.0-linux-x64.AppImage` | AppDir + appimagetool 1.9.1 (CI, optional) | direct execution; AppDir recipe is also kept |
| `qat-1.0.0.cdx.json` | `cargo-cyclonedx` + `scripts/merge-cyclonedx.py` (CI `audit`) | CycloneDX 1.5 workspace SBOM (Rust dependencies) |
| `SHA256SUMS.txt` | release job aggregates final asset hashes | humans, installers, `sha256sum -c` |

### `dist/qat/` (zip root is `qat/`)

```text
qat.exe                        CLI, 27,536,384 bytes (cargo build --release -p qat-cli --locked)
qat-hud.exe                    Flutter runner, copied from app/build/windows/x64/runner/Release/qat.exe
qat_core.dll                   Rust FFI/engine cdylib built by the Flutter/cargokit build
flutter_windows.dll            Flutter engine
data/                          app.so, icudtl.dat, flutter_assets/ (including shaders)
native_assets.json             emitted by the Flutter build (copied when present)
tools/zword.exe                zword 0.2.3, Apache-2.0, commit 1d2f55f… (43,342,336 bytes)
tools/zword.LICENSE            canonical Apache-2.0 text
tools/zword.BUILD_COMMIT.txt   full upstream commit 1d2f55fbc66bf86f6896452122d0f94e26955190
tools/zword.THIRD-PARTY-NOTICES.txt   zword's dependency notices (checked in; THIRD_PARTY_NOTICES.md §2)
licenses/                      licence texts from packaging/notices/ (Rust crates, ONNX Runtime)
LICENSE NOTICE CREDITS.md THIRD_PARTY_NOTICES.md README.md(if present)
SHA256SUMS.txt                 sha256sum -c compatible; covers every payload file incl. manifest.json
manifest.json                  qat.release-manifest.v1
```

Linux tree (`dist/linux/qat/`, tarball root `qat/`): the same docs, `qat` (no HUD), optional
`tools/zword` + licence/provenance/notices, `licenses/` (when supplied), `SHA256SUMS.txt`,
`manifest.json`. `.deb` additionally installs under `/usr/lib/qat/` with `/usr/bin/qat` →
`../lib/qat/qat` and docs in `/usr/share/doc/qat/`; the AppDir keeps the payload in
`usr/lib/qat/` and `AppRun` exports `QAT_ZWORD_BIN`.

**Not bundled:** `DirectML.dll` (Windows 10 1903+ / Windows 11 system component; proprietary,
and `THIRD_PARTY_NOTICES.md` §3 documents the notice work required before bundling it) and
VC++ runtime DLLs (Microsoft Visual C++ 2015–2022 x64 Redistributable is a prerequisite).
`qat.exe` statically links ONNX Runtime 1.31.0 and imports `DirectML.dll` at load time, so
supported client Windows is required (Windows Server GitHub runners may fail the CLI smoke
for that reason — the packager treats that smoke as advisory).

### Manifest and checksum contract

`manifest.json` (`qat.release-manifest.v1`) records: `version`, `platform`
(`windows-x64` / `linux-x64`), `target` (`x86_64-pc-windows-msvc` /
`x86_64-unknown-linux-gnu`), `artifact`, `entrypoints`, `built_utc`, `source_commit`,
`source_dirty`, `zword` provenance, `files[]` (`path`, `size`, exact lowercase `sha256` for
every payload file), `notice_gaps[]` and `notes[]`. `manifest.json` and `SHA256SUMS.txt` are
not listed inside `files`; `SHA256SUMS.txt` covers all payload files **including**
`manifest.json`.

Three verification layers:

1. **Release checksum** — `SHA256SUMS.txt` at the release root lists the final archives
   (zip, setup exe, tar.gz, .deb, AppImage, SBOM). `install.ps1` and `install.sh` require a
   matching entry (or an explicit `-Sha256`/`--sha256`) for the archive they install.
2. **Archive checksum** — the installers hash the downloaded archive before extracting it.
3. **Payload manifest** — after extraction, every `files[]` entry is re-hashed (Windows) or
   the in-archive `SHA256SUMS.txt` is verified (Linux) before the existing installation is
   replaced.

The local `dist/SHA256SUMS.txt` written by the packagers merges platform entries (Windows
zip/setup, Linux tar/deb/AppImage), while `SHA256SUMS-windows-x64.txt` /
`SHA256SUMS-linux-x64.txt` list one platform each. The CI release job recomputes the final
`SHA256SUMS.txt` from the downloaded assets and verifies it.

## Release workflow (`.github/workflows/release.yml`)

Triggers: push of a `v*` tag (publishes a GitHub Release) or `workflow_dispatch` with a
`version` input (build-only; no Release). The metadata job rejects a version that does not
match `[workspace.package] version` in `Cargo.toml` or a non-semver tag. **`permissions: {}`
at the top; each job grants only what it needs; no repository secrets are referenced** (only
the scoped `GITHUB_TOKEN`).

| Job | Runner | What it does | Permissions |
| --- | --- | --- | --- |
| `meta` | `ubuntu-latest` | validates version/tag, outputs `version`, `tag`, `publish` | `contents: read` |
| `audit` | `ubuntu-22.04` | `cargo audit` (advisory report), `cargo-cyclonedx` per-crate SBOMs, merge to workspace SBOM, upload `sbom` + `audit-report` artifacts | `contents: read` |
| `windows-x64` | `windows-2022` | builds CLI + Flutter HUD, installs pinned Inno Setup 6.7.4, runs `package-release.ps1 -SkipCliBuild -SkipFlutterBuild -BuildInstaller`, downloads SBOM, attests, uploads zip + setup + checksums | `contents: read`, `id-token: write`, `attestations: write` |
| `linux-x64` | `ubuntu-24.04` | builds CLI, smoke-tests `--version`/`doctor`, fetches pinned zword v0.2.3 (optional), downloads pinned appimagetool 1.9.1 (optional), runs `package-linux.sh`, downloads SBOM, attests, uploads tar.gz + deb + (optional) AppImage + checksums. ONNX Runtime is not linked but opened at run time, and only when a local model is present; what the binary needs above glibc 2.34 are two weak symbols, so it also starts on Ubuntu 22.04 and Debian 12, where the loader prints one line about them. | `contents: read`, `id-token: write`, `attestations: write` |
| `release` (tag only) | `ubuntu-latest` | downloads all artifacts, assembles flat `release/`, recomputes and verifies `SHA256SUMS.txt`, writes release notes, creates or updates the GitHub Release | `contents: write` |

Pinned tooling and downloads (update deliberately; verify hashes before bumping):

| Input | Pin | Verification in CI |
| --- | --- | --- |
| Rust | `1.100.1` (workspace floor 1.92; zword's own floor 1.98 is not used — Linux zword is a prebuilt asset) | `dtolnay/rust-toolchain@stable` with `toolchain: 1.100.1`, `targets: wasm32-wasip2` |
| Flutter | `3.50.3` (stable) | `subosito/flutter-action@v2.24.0` with `cache: true` |
| Inno Setup | `6.7.4` from `jrsoftware/issrc` tag `is-6_7_4` | SHA-256 `a549929319f9120716677c685535ca4671e4b937b5fdc87e2585f32d8eb30e8c` (matches the GitHub release digest), installed `/VERYSILENT /CURRENTUSER`, ISCC path verified |
| appimagetool | `1.9.1` from `AppImage/appimagetool` | SHA-256 `ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0` (matches the GitHub release digest) |
| zword Linux asset | upstream `v0.2.3` release `zword-v0.2.3-x86_64-unknown-linux-gnu.tar.gz` | SHA-256 `419effa4964b2a648c0f70a2cd482e81a6e8d3f6d02049f9c001f8698540ecb3` (matches upstream `SHA256SUMS`); optional — a failure is reported and packaging continues without zword |
| cargo-audit / cargo-cyclonedx | `0.23.0` / `0.5.10` | `cargo install --locked --version …` |

Action pins are exact release tags (not floating majors): `actions/checkout@v7.0.1`,
`actions/upload-artifact@v7.0.2`, `actions/download-artifact@v8.0.2`,
`actions/attest-build-provenance@v4.2.2`, `actions/attest-sbom@v4.1.0`,
`Swatinem/rust-cache@v2.9.3`, `subosito/flutter-action@v2.24.0`; the toolchain action is
`dtolnay/rust-toolchain@stable` (branch action, version pinned by its `toolchain` input).
For maximum supply-chain hardening, replace these tags with commit SHAs after review; they
are kept as exact tags here so the workflow is readable and matches the action versions
verified on 2026-12-20. Dependabot/Renovate is not configured yet.

### Inno Setup in CI (and alternatives)

The workflow uses the **direct pinned download** (`INNO_URL` + `INNO_SHA256`) rather than a
package manager, so the exact installer binary is checksum-verified in the job. If you prefer
a package manager, pin both version and let the manager verify its package checksum, e.g.
`choco install innosetup --version=6.7.4 --no-progress -y` (Chocolatey's `innosetup` package
pins checksums internally) or `winget install --id JRSoftware.InnoSetup --version 6.7.4
--exact --silent --accept-package-agreements --accept-source-agreements`; neither was used
here. Local builds: install Inno Setup 6.3+ (tested with 6.7.4) — `scripts/package-release.ps1`
auto-detects ISCC in PATH or `%LOCALAPPDATA%\Programs\Inno Setup 6\` and skips the installer
with a note when absent unless `-BuildInstaller` is passed.

### Linux zword: override variables

zword's Linux prebuilt is the upstream **v0.2.3 release asset** (tag commit
`41a9c7fbc4d738779546a662b7bb1fbc5971f9d8`); the Windows `tools/zword.exe` was built from raw
checkout `1d2f55fbc66bf86f6896452122d0f94e26955190` (also 0.2.3). Manifests record each
provenance separately. If the upstream asset becomes unavailable, set repository variables:

- `QAT_ZWORD_LINUX_URL` — direct https URL to a `.tar.gz` containing `zword`, `LICENSE` and
  `THIRD-PARTY-NOTICES.txt`;
- `QAT_ZWORD_LINUX_SHA256` — its 64-hex SHA-256 (required when the URL is set).

`scripts/fetch-zword-linux.sh` verifies the SHA-256; `continue-on-error` on the fetch step
means a missing/broken asset does **not** fail the job. Instead the packaging scripts emit a
`notice_gaps` entry, print a warning and the job summary states zword was not bundled. The
tar/.deb then ship without `tools/zword` (decompilation remains available after installing
zword separately or pointing `QAT_ZWORD_BIN` at it). No silent pass is possible: the manifest
says `"zword": {"bundled": false, "reason": …}`.

## Local reproduction

All commands assume a checkout at the repository root with Rust, Flutter (`C:\flutter\bin` or
PATH) and Visual Studio Build Tools 2022. The **tested** local sequence on this Windows host:

```powershell
# 1. CLI release (finished in 30.87 s incremental; warning only: unused variable `binaries`)
cargo build --release -p qat-cli --locked
target\release\qat.exe --version          # qat 1.0.0

# 2. Final Flutter HUD (owned by the UI agent; not run by this packaging pass)
#    app/build/windows/x64/runner/Release/{qat.exe,qat_core.dll,flutter_windows.dll,data}
#    final hashes used in dist: qat_core.dll 1b92b7ea…, data/app.so 7bada438…, qat.exe a501738e…

# 3. Stage + zip + checksums + installer (Inno Setup 6.7.4 installed per-user and auto-detected)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\package-release.ps1 `
  -Version 1.0.0 -SkipCliBuild -SkipFlutterBuild -BuildInstaller

# 4. Install the produced zip into a scratch directory without touching PATH
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 `
  -LocalArchive .\dist\qat-v1.0.0-windows-x64.zip `
  -InstallDir "$env:TEMP\QAT-test" -NoPath -RequireDoctor
```

`package-release.ps1` flags: `-Version`, `-DistDir`, `-SkipCliBuild` (reuse
`target\release\qat.exe`), `-SkipFlutterBuild` (reuse the Flutter bundle), `-SkipCliSmoke`,
`-BuildInstaller` (require ISCC), `-SkipInstaller`, `-IsccPath`, `-FlutterExe`. By default it
builds the CLI **and** the Flutter HUD (unless a `-Skip…Build` switch is given). It never
deletes an unrecognised `dist\qat` (it requires the previous `qat.release-manifest.v1` marker
or an empty directory) and writes the zip itself (deterministic forward-slash entry names,
single `qat/` root) rather than relying on `Compress-Archive` path separators.

Linux (on a Linux host; not executed on this Windows host):

```bash
cargo build --release -p qat-cli --locked
bash scripts/fetch-zword-linux.sh --out-dir build/zword-linux   # optional, SHA-256 pinned
bash scripts/package-linux.sh --version 1.0.0 --binary target/release/qat \
     --zword-dir build/zword-linux --appimage-tool /path/to/appimagetool
bash install.sh --local-archive dist/qat-v1.0.0-linux-x64.tar.gz
```

`package-linux.sh` requires `dpkg-deb` for the .deb (warns and skips when missing), builds the
AppDir always when AppImage is enabled and builds the AppImage only if appimagetool is
supplied/found. It refuses to delete a non-QAT `dist/linux/qat` or a non-marked AppDir.

### SBOM + audit

```bash
cargo install --locked cargo-audit --version 0.23.0
cargo install --locked cargo-cyclonedx --version 0.5.10
cargo audit --file Cargo.lock
cargo cyclonedx --format json --spec-version 1.5 --target all
# per-crate files land in crates/<crate>/<crate>.cdx.json
mkdir -p sbom/crates && find crates -maxdepth 3 -name '*.cdx.json' -exec cp {} sbom/crates/ \;
python3 scripts/merge-cyclonedx.py --input-dir sbom/crates \
  --output sbom/qat-1.0.0.cdx.json --version 1.0.0
```

`merge-cyclonedx.py` unions the 15 per-crate SBOMs into one CycloneDX 1.5 document: the `qat`
application root depends on all 15 workspace roots, duplicates are removed by `bom-ref`, and
the final merged SBOM **`sbom/qat-1.0.0.cdx.json`** contains **395 components** (15 workspace
roots + 380 crates.io components; 396 dependency entries; `sbom/SHA256SUMS.txt` hashes the
merged file and the 15 per-crate files). The SBOM covers **Rust crates only** — Flutter/Dart
packages, zword and ONNX Runtime binaries are covered by
`THIRD_PARTY_NOTICES.md`/`CREDITS.md`, not by `cargo-cyclonedx`.

**Audit status — resolved before final staging (2026-12-20):** an earlier snapshot had 23
vulnerabilities (21 × wasmtime 36.0.8, curve25519-dalek 4.1.3, libsqlite3-sys 0.35.0) plus an
unmaintained chrono warning. The workspace was upgraded to **wasmtime 36.0.25**,
**ed25519-dalek 3.0.0 / curve25519-dalek 5.1.0**, and **rusqlite 0.44.0 / libsqlite3-sys 0.41.0**
(plus ed25519 key generation moved to OS-filled 32-byte seeds). Final `cargo audit --file
Cargo.lock` in `.state/evidence/cargo-audit.log` **exits 0** with only the `chrono 0.4.46`
unmaintained advisory warning (no fixed release; no vulnerability assigned). The workflow
`cargo audit` step is now **blocking**, not advisory. CLI and HUD were rebuilt from the upgraded
lockfile before restaging; verify the hashes in `dist/qat/manifest.json`, not the historical
17:39 snapshot noted earlier in this document.

## Signing, SBOM and attestation plan

**Implemented now**

- Release checksums + in-archive manifest (three verification layers above).
- **GitHub artifact attestations** via `actions/attest-build-provenance@v4.2.2` (SLSA v1
  build-provenance predicate; GitHub-hosted signer) for the Windows zip + setup exe and Linux
  tar.gz/.deb/AppImage, and `actions/attest-sbom@v4.1.0` for the merged CycloneDX SBOM
  against the same artifacts. Verify with
  `gh attestation verify <asset> --repo Yousofalali/qat`. That API lookup exits 4 when
  `gh` is not logged in, and so does `gh attestation download`. The bundles are public:
  `GET https://api.github.com/repos/Yousofalali/qat/attestations/sha256:<digest>` returns
  them, and `gh attestation verify <asset> --repo Yousofalali/qat --bundle <file.jsonl>`
  checks a JSONL file of those `bundle` objects with no login. The exact commands are in
  [INSTALL.md](INSTALL.md#verify-a-download-by-hand). Attestations live in GitHub's
  attestation store; they are not attached as release files.
- **Private repository caveat:** GitHub artifact attestations are only available for public
  repositories (or GitHub Enterprise). The workflow skips the attestation steps when
  `github.event.repository.private` is true and writes a job-summary note; checksums and the
  SBOM are still produced. This repository is public, so the attestation steps run; the
  caveat applies to a private fork or mirror.
- CycloneDX 1.5 SBOM generation and upload (`sbom` artifact, `qat-1.0.0.cdx.json` is attached
  to the GitHub Release).

**Planned / not yet implemented**

- **Authenticode code signing** of `qat.exe`, `qat-hud.exe`, `qat_core.dll` and the setup exe
  (Azure Trusted Signing or an OV/EV certificate + timestamp). No certificate is configured;
  Windows SmartScreen will warn on the unsigned installer. Sign PE files **before** zipping
  and before compiling the installer so hashes/attestations cover signed binaries.
- **Linux signatures**: keyless Sigstore/cosign for tar.gz/.deb/AppImage in addition to
  GitHub attestations, and/or `.asc` signatures on `SHA256SUMS.txt`.
- **SLSA**: `actions/attest-build-provenance` gives provenance (SLSA v1 predicate) but this
  is **not** a certified SLSA Build L3 setup (single workflow, tag-pinned actions rather than
  commit SHAs, no hardened reusable builder, no reproducibility check). Full L3 would need
  SHA-pinned actions, a dedicated SLSA generator/reusable workflow, and a reproducible-build
  verification (e.g. `SOURCE_DATE_EPOCH`, deterministic zip) before claiming it.
- **Dependency review / Dependabot / `cargo deny`** policy; sign/verify release notes; SBOM
  enrichment for Flutter/Dart, zword and ONNX Runtime (currently documented in
  `THIRD_PARTY_NOTICES.md`).
- **Reproducible builds**: `built_utc`, `source_dirty` and installer timestamps make current
  outputs non-reproducible by design.

## Known gaps and release gates

Treat these as **blocking checklist items** before flipping the repo public / publishing
`v1.0.0`, in addition to the project's other gates (`THIRD_PARTY_NOTICES.md`,
`docs/LICENSE_COMPLIANCE.md`, README, tests):

1. **Third-party notice bundle is incomplete.** `manifest.json` currently records
   `notice_gaps`:
   - zword's Windows dependency notice is now checked in at
     `tools/zword.THIRD-PARTY-NOTICES.txt` (generated from the pinned zword source, see
     `THIRD_PARTY_NOTICES.md` §2), so the packager bundles it. Archives built from commits
     that predate the file (every tag up to and including v2.4.0) do not contain it;
   - ONNX Runtime 1.31.0 `ThirdPartyNotices.txt` is not bundled — put it at
     `packaging/notices/onnxruntime-ThirdPartyNotices.txt` (auto-copied to `licenses/` and
     recorded in the manifest). See `packaging/notices/README.md`.
   DirectML is **not** bundled (system component); if that changes, its licence terms must be
   added too. Re-run the packager after adding notices to clear the manifest gaps.
2. **Dependency audit.** Snapshot has 23 advisories (above); the dep bump landed after this
   staging. Rebuild + re-audit and decide whether the audit step becomes blocking before
   release. This package's `dist/` binaries predate the bump.
3. **No code signing** (Authenticode/cosign). Attestations are skipped while the repo is
   private. Decide the signing identity and make attestations active (public repo) before
   advertising them.
4. **Linux CI has never run from this host.** No WSL2; the Linux job, `package-linux.sh`,
   `install.sh`, `.deb`/AppImage builds and any Linux compile/runtime claim are unverified
   locally. They must pass on a Linux runner before Linux is advertised as supported. No
   Linux HUD is built; no eBPF/Ring-0 execution exists in CI (status UNVERIFIED).
5. **DirectML.dll not bundled / Windows Server CI smoke is advisory.** Supported client
   Windows 10 1903+/11 has the system DirectML component; GitHub `windows-2022` may not, so
   `qat.exe --version` can fail there (the packager warns, not fails). If an offline-safe
   Windows Server install is required, bundle DirectML.dll **with** its licence/notice (open
   `THIRD_PARTY_NOTICES.md` item) or rebuild without the `directml` feature.
6. **Staged HUD is the UI agent's final build only as of 17:38.** If the UI changes again,
   re-run `package-release.ps1` (the manifest records `built_utc`/`source_commit`; `source_dirty`
   is true for local staging because the worktree had uncommitted changes). CI builds from a
   clean tag checkout, but the Flutter Windows build regenerates
   `app/windows/flutter/generated_plugin_registrant.cc`, `generated_plugin_registrant.h` and
   `generated_plugins.cmake` in the checkout. The v2.6.0 Windows manifest therefore records
   `source_dirty: true` with exactly those three files in `source_changes`; the recorded
   `source_commit` is the tag commit (`0839ff8`) and the shipped `qat.exe` reports `qat 2.6.0`.
   The v2.7.0 Windows manifest likewise records `source_dirty: true`, with two regenerated
   files in `source_changes` (`app/windows/flutter/generated_plugin_registrant.cc` and
   `app/windows/flutter/generated_plugins.cmake`; the `.h` was unchanged in that build),
   `source_commit` `6e86edc24268432025fe23c52eef6faa43a71563`, and the shipped `qat.exe`
   reports `qat 2.7.0`.
7. **Untested installer execution.** `qat.iss` compiled with ISCC 6.7.4 (0 errors) but was not
   executed silently on this host because its `[Code]` writes the real user PATH; the PATH
   add/remove logic is compile-checked only. `install.ps1` was executed end-to-end in a temp
   directory with `-NoPath` (see below); a clean-VM run of the setup exe is still needed.
8. **Linux job risks to watch on first run:** `--locked` builds with the ORT DirectML feature
   on Linux, `dpkg-deb` dependency metadata (`libc6 >= 2.35`, `libgcc-s1`, `libstdc++6`),
   appimagetool extraction (`APPIMAGE_EXTRACT_AND_RUN=1`), and the `doctor` informational
   step. Fix-forward, then record the first green run here.
9. **`install.sh`/`package-linux.sh` runtime not executed** (syntax `bash -n` clean, and
   `fetch-zword-linux.sh` was exercised under Git Bash on Windows — download + SHA-256 +
   extraction succeeded). Linux install must be tested on a Linux host.
10. **Repo is private.** `install.ps1`/`install.sh` "latest" resolution uses the public
    GitHub API; a private repo returns 404. Pass `-Version` / `--version` or use
    `-LocalArchive` / `--local-archive` until the repo is public.

## Validation performed (2026-12-20, this Windows host)

Evidence logs are under `packaging/evidence/` (mostly `*.log`, git-ignored; see the summary
file there). Exact commands/results:

- PowerShell parse (`[System.Management.Automation.Language.Parser]::ParseFile`):
  `install.ps1` 0 errors, `scripts/package-release.ps1` 0 errors.
- `bash -n` (Git Bash 5.3): `install.sh`, `scripts/package-linux.sh`,
  `scripts/fetch-zword-linux.sh` → exit 0 each.
- `actionlint 1.7.12 -no-color .github/workflows/release.yml` → 0 errors (shellcheck/pyflakes
  rules disabled because those tools are not installed here). PyYAML parse → 5 jobs, 44 steps.
- `cargo build --release -p qat-cli --locked` → success, 30.87 s incremental, one warning
  (`unused variable: binaries` in `crates/qat-cli/src/lib.rs`); `target/release/qat.exe`
  27,536,384 bytes, `qat --version` → `qat 1.0.0`.
- `scripts/package-release.ps1 -Version 1.0.0 -SkipCliBuild -SkipFlutterBuild -BuildInstaller`
  (Windows PowerShell 5.1) → exit 0. Staged 22 payload files + manifest + SHA256SUMS; zip
  entries use forward slashes and a single `qat/` root; Inno Setup 6.7.4 compiled the
  installer in 33.9 s.
- Inno Setup 6.7.4 installed per-user from the pinned URL after SHA-256 verification
  (`a5499293…`, matching the release page digest); ISCC at
  `%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe`; `installer/qat.iss` parsed and compiled
  (`Successful compile`), 36,845,104-byte setup exe.
- `scripts/fetch-zword-linux.sh --out-dir <temp>` (Git Bash) → exit 0; archive SHA-256
  `419effa4964b2a648c0f70a2cd482e81a6e8d3f6d02049f9c001f8698540ecb3` verified; outputs:
  `zword` 33,235,456 bytes, LICENSE 11,358 B, `THIRD-PARTY-NOTICES.txt` 2,021,090 B,
  provenance + `zword.sha256`. (This validates the downloader, not the Linux package build.)
- `scripts/merge-cyclonedx.py`: merged 15 generated per-crate SBOMs → 392 components, 393
  dependency entries, spec 1.5, 15 workspace roots; valid JSON. `cargo audit` snapshot: 23
  vulnerabilities + chrono unmaintained (above).
- `install.ps1 -LocalArchive dist\qat-v1.0.0-windows-x64.zip -InstallDir <temp> -NoPath
  -RequireDoctor` (QAT_HOME pointed at a temp dir) → exit 0; SHA-256 matched, manifest
  verified 22 files, installed, `qat doctor` passed its required checks (wsl2 warning
  expected); installed HUD and zword found in the install dir.
- Re-running the same install (upgrade path) → exit 0.
- Tampered zip copy (same `SHA256SUMS.txt`) → exit 1, `SHA-256 mismatch`, install dir not
  created, existing installation untouched.
- Local archive with no checksum source → exit 1, "No checksum source found … Refusing to
  install an unverified archive", install dir not created.
- Checksums: both files in `dist/SHA256SUMS.txt` recomputed and matched; zip entries listed
  and inspected via Python `zipfile` (24 entries: 22 payload files + `manifest.json` +
  `SHA256SUMS.txt`; 0 backslash names; single top-level `qat/` root).

### Final local artifacts (2026-12-20 17:39 Asia/Amman)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `dist/qat-v1.0.0-windows-x64.zip` | 51,862,001 | `363f66ddfe06b1f9b37f72c98d5c84459a222fb3e38e923ae0766a41b6258b67` |
| `dist/qat-v1.0.0-windows-x64-setup.exe` | 36,845,104 | `742248839e24fdabdf6c7befd55c0cb4bf04135531c4f8ec4fb413a524d881a3` |

`dist/qat/manifest.json`: `built_utc=2026-12-20T14:39:00Z`, `source_commit=e742e3f2a065c081327a152ecf8d838c7ecab6b3`,
`source_dirty=true`, 22 payload files. It was staged from the **final** Flutter bundle (lead-confirmed:
`qat.exe` 17:37:54, `qat_core.dll` 17:37:48, `data/app.so` 17:38:09):
staged `qat-hud.exe` SHA-256 `a501738e…a01a558`, `qat_core.dll`
`1b92b7eaff37cd3d06af1d84bb967bb4ec6b4563a575cacb352e196edbaba2a6`, `data/app.so`
`7bada4388a1c40cd42055c4c63460e897be3d9647c5778ca1c1a09f48b7688c7` — all match the source
build. `dist/` is ignored by git via `dist/.gitignore` (binaries are **not** committed or
pushed). The CLI/HUD in the final zip are rebuilt after the security dependency bump; the
authoritative hashes are in `dist/qat/manifest.json`, `dist/SHA256SUMS.txt` and the final
build manifest under `.state/`.

## Release checklist

- [ ] Version bumped in `Cargo.toml` (and lockfile consistent); `cargo test --workspace` /
      HUD gate green; working tree clean.
- [x] Audit findings resolved (wasmtime 36.0.25 / curve25519-dalek 5.1.0 / libsqlite3-sys
      0.41.0); CLI + HUD rebuilt; `cargo audit` exit 0 (chrono unmaintained warning only);
      workflow `audit` step is blocking.
- [ ] Complete notice bundle (`python scripts/third_party_notices.py --check` is quiet about stale files;
      `licenses/rust-crates.txt`, `licenses/onnxruntime-ThirdPartyNotices.txt`,
      `tools/zword.THIRD-PARTY-NOTICES.txt` or `packaging/zword/…`); re-stage so
      `manifest.json.notice_gaps` is `[]`; update `THIRD_PARTY_NOTICES.md` hashes.
- [ ] Final HUD build staged and hashes reviewed; review `source_dirty`/`source_changes` in the
      Windows manifest (the Flutter build regenerates three plugin-registrant files; v2.6.0
      recorded `source_dirty=true` with those files listed).
- [ ] Linux job green on a Linux runner (tar/deb/AppImage); Linux `install.sh` tested there;
      document first-run evidence and fix any `Depends`/appimagetool issues.
- [ ] Clean Windows 10 1903+/11 VM: setup exe install → HUD launch → CLI doctor → uninstall →
      PATH entry removed; zip `install.ps1` path likewise.
- [ ] Decide public/private: attestations only on public (or Enterprise); flip repo public
      before the release that should carry them; verify `gh attestation verify` on each asset.
- [ ] Code signing (if available) applied before zipping/installer; re-hash; re-attest.
- [ ] Push tag `v1.0.0` (or run `workflow_dispatch` build-only first); inspect the release
      job, `SHA256SUMS.txt`, SBOM and release notes; download assets and verify checksums.
- [ ] Right after publishing: `python3 packaging/test_install_manifests.py --write` moves the Docker,
      Homebrew, Scoop and winget files to the new release and its digests; merge the result. Until then
      those files install the previous release and CI on `main` fails.
- [ ] No `git push` by packaging automation agents; the human/lead pushes the tag.
