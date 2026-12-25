# Install QAT

**Release:** 2.5.0 · **Platforms:** Windows 10 (1903+) / Windows 11 x64, Linux x86-64 CLI
**Canonical site:** [https://qat.steadywrk.app](https://qat.steadywrk.app)
**Files:** [RELEASE.md](RELEASE.md) (pipeline, layout, signing/SBOM plan) · [INSTALL.md](INSTALL.md)

> **v2.5.0 note (2026-12-25):** The current published release is **v2.5.0**. Its assets are
> `qat-v2.5.0-windows-x64-setup.exe`, `qat-v2.5.0-windows-x64.zip`,
> `qat-v2.5.0-linux-x64.tar.gz`, `qat-v2.5.0-linux-x64.AppImage`,
> `qat_2.5.0_amd64.deb`, CLI tarballs for Linux arm64 and macOS, `qat-2.5.0.cdx.json`
> and `SHA256SUMS.txt` (the same list as `CHECKSUMS.txt`) on the
> [v2.5.0 release](https://github.com/Yousofalali/qat/releases/tag/v2.5.0). Take
> digests from that release's `SHA256SUMS.txt`.

QAT ships as a **Windows x64 desktop bundle** (CLI + Flutter HUD) and a **Linux x64 CLI**.
Linux artifacts are CLI-only: there is no Linux HUD build and no Linux eBPF/Ring-0 execution
is claimed. Everything below installs **per user** unless noted; none of the installers asks
for administrator rights or edits the machine-wide PATH.

## One-line install

Inspect the script first if you want the high-assurance path. The one-liners download the
installer from `main` and run it.

```bash
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/Yousofalali/qat/main/install.sh | bash
```

```powershell
# Windows
irm https://raw.githubusercontent.com/Yousofalali/qat/main/install.ps1 | iex
```

```bash
# Docker (CLI image, non-root)
docker build -t qat:2.5.0 https://github.com/Yousofalali/qat.git
docker run --rm qat:2.5.0 --version
```

```yaml
# GitHub Actions
- uses: Yousofalali/qat@v2.5.0
  with:
    proof: dist/session.qat-proof
    receipt-out: dist/qat-verify-receipt.json
```

## 30-second install

### Windows — Inno Setup installer (recommended)

1. Download `qat-v2.5.0-windows-x64-setup.exe` and `SHA256SUMS.txt` from
   [Releases](https://github.com/Yousofalali/qat/releases/latest).
2. Verify the checksum (PowerShell):

   ```powershell
   (Get-FileHash .\qat-v2.5.0-windows-x64-setup.exe -Algorithm SHA256).Hash.ToLower()
   Select-String -Path .\SHA256SUMS.txt -Pattern 'windows-x64-setup\.exe$'
   ```

   Both values must match. Optional provenance check:

   ```powershell
   gh attestation verify .\qat-v2.5.0-windows-x64-setup.exe --repo Yousofalali/qat
   ```

   That command asks the GitHub API for the attestation and exits 4 when `gh` is not logged in. The public bundle verifies without a login; see [Verify a download by hand](#verify-a-download-by-hand).

3. Run the installer. It installs to `%LOCALAPPDATA%\QAT`, adds that directory to your **user**
   PATH, creates Start Menu shortcuts (`QAT HUD`, `QAT CLI`, `Uninstall QAT`) and registers an
   uninstall entry under Settings → Apps. `QAT CLI` opens a command prompt in the install
   directory (where `qat.exe` works even before PATH is refreshed).
4. Open a **new** terminal and verify:

   ```powershell
   qat --version
   qat doctor
   qat            # launches the HUD
   ```

### Windows — PowerShell installer (no admin, script-based)

The script downloads the portable zip (or uses `-LocalArchive`), verifies the SHA-256 against
the published `SHA256SUMS.txt`, verifies every file against the in-archive `manifest.json`,
atomically replaces `%LOCALAPPDATA%\QAT`, updates the user PATH, and runs `qat doctor`.

```powershell
# Download the installer script, inspect it, then run it — never pipe the web into a shell.
Invoke-WebRequest -UseBasicParsing `
  https://raw.githubusercontent.com/Yousofalali/qat/main/install.ps1 -OutFile .\install.ps1
notepad .\install.ps1        # optional review
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Version 2.5.0
```

To pin the script itself, compare its SHA-256 with the value published in the release notes.

### Linux — `install.sh` (x64)

```bash
# Download, review, then run. The script does not pipe downloaded content into a shell.
curl -fsSLO https://raw.githubusercontent.com/Yousofalali/qat/main/install.sh
less install.sh
bash install.sh --version 2.5.0
```

What it does: downloads `qat-v2.5.0-linux-x64.tar.gz` and `CHECKSUMS.txt` or `SHA256SUMS.txt`, verifies the
archive SHA-256 and the in-archive `SHA256SUMS.txt`, installs to `~/.local/qat`, links
`~/.local/bin/qat`, prints PATH guidance if `~/.local/bin` is not on PATH, and runs
`qat doctor`. Pass `--add-path` to append a managed block to `~/.profile`, or `--prefix /opt/qat`
(run with `sudo`) for a system-wide install (links `/usr/local/bin/qat`).

Before the first `qat doctor` on Linux, note that `wasm32-wasip2` is reported and is
not required for the installed CLI (see [Doctor expectations](#doctor-expectations)).

## What gets installed

### Windows layout (`%LOCALAPPDATA%\QAT`, also the root of `qat-v1.0.0-windows-x64.zip`)

```text
qat.exe                  CLI (doctor, scope, replay, mesh, ledger, proof, ui)
qat-hud.exe              Flutter Windows release runner, renamed from qat.exe
qat_core.dll             Rust FFI/engine library used by the HUD
flutter_windows.dll      Flutter engine
data\                    Flutter assets (app.so, icudtl.dat, flutter_assets\, ...)
tools\zword.exe          zword 0.2.3 (Apache-2.0) binary — invoked as a separate process
tools\zword.LICENSE      canonical Apache-2.0 text for zword
tools\zword.BUILD_COMMIT.txt
mcp\qat_mcp_server.py    stdio MCP server; initialize reports the package version
mcp\README.md
mcp\configure.py         prints a local MCP client snippet; does not edit global config
LICENSE, NOTICE, CREDITS.md, THIRD_PARTY_NOTICES.md
README.md                (included when the repository has one at package time)
SHA256SUMS.txt           SHA-256 of every payload file, including manifest.json
manifest.json            qat.release-manifest.v1: version, platform, exact file hashes/sizes
```

The CLI's `find_hud()` looks for `qat-hud.exe` (then a non-self `qat.exe`) next to itself, so
the rename is required for `qat` / `qat ui` to launch the HUD. Do not rename `qat-hud.exe`
back over `qat.exe`.

**Not bundled (Windows):** `DirectML.dll` is a Windows 10 1903+ / Windows 11 system component
(also required by `qat.exe` and `qat_core.dll`); the Microsoft Visual C++ 2015–2022 x64
Redistributable is required as well. GitHub-hosted Windows **Server** runners often lack
`DirectML.dll`, so running `qat.exe` inside CI may fail there even though supported client
Windows installations work.

### Linux layout (`~/.local/qat`, or the root of the tarball `qat/`)

```text
qat                      CLI (no HUD on Linux)
tools/zword              upstream Linux x64 zword 0.2.3 release asset, when CI could fetch it
tools/zword.LICENSE, tools/zword.THIRD-PARTY-NOTICES.txt, tools/zword.PROVENANCE.txt
LICENSE, NOTICE, CREDITS.md, THIRD_PARTY_NOTICES.md, README.md (if present)
SHA256SUMS.txt, manifest.json
```

The `.deb` installs the payload under `/usr/lib/qat/`, links `/usr/bin/qat`, and puts the
licences in `/usr/share/doc/qat/`. The AppImage uses the same layout inside its AppDir with
`AppRun` pointing `QAT_ZWORD_BIN` at the bundled zword.

## Installer reference

### `install.ps1`

| Parameter | Meaning |
| --- | --- |
| `-Version <x.y.z>` | Release to install (default: latest published release; resolves through the GitHub API). |
| `-LocalArchive <zip>` | Install a local release zip instead of downloading. Version is read from its manifest. |
| `-ChecksumFile <path>` | `SHA256SUMS.txt` covering the archive. Default for `-LocalArchive`: sibling `SHA256SUMS.txt`, then `SHA256SUMS-windows-x64.txt`. |
| `-Sha256 <64 hex>` | Out-of-band expected digest of the archive (overrides checksum files). |
| `-InstallDir <dir>` | Install directory (default: `%LOCALAPPDATA%\QAT`). |
| `-NoPath` | Do not touch the user PATH (no registry write); run `qat.exe` by full path. |
| `-NoDoctor` | Skip the post-install `qat doctor`. |
| `-RequireDoctor` | Fail the install if `qat doctor` returns non-zero. |

The installer **aborts before changing anything** if the archive digest, manifest schema/
platform/version, per-file size or per-file SHA-256 does not match, or a required payload
item is missing. The previous installation is moved aside and restored if the swap fails.
Re-running performs an in-place upgrade; an old tree that cannot be deleted (for example
because the HUD is running) is reported and left for manual cleanup.

Local build install (no network):

```powershell
.\install.ps1 -LocalArchive .\dist\qat-v1.0.0-windows-x64.zip `
  -ChecksumFile .\dist\SHA256SUMS.txt
```

Sandboxed / test install (no PATH change, custom directory):

```powershell
.\install.ps1 -LocalArchive .\dist\qat-v1.0.0-windows-x64.zip `
  -ChecksumFile .\dist\SHA256SUMS.txt -InstallDir "$env:TEMP\QAT-test" -NoPath -NoDoctor
```

### `install.sh`

| Option | Meaning |
| --- | --- |
| `--version <x.y.z>` | Release to install (default: latest published release via the GitHub API). |
| `--local-archive <tar.gz>` | Install a local release tarball; version is read from its manifest. |
| `--checksum-file <path>` | `SHA256SUMS.txt` covering the archive. Default: sibling `SHA256SUMS.txt`, then `SHA256SUMS-linux-x64.txt`. |
| `--sha256 <64 hex>` | Out-of-band expected digest of the archive. |
| `--prefix <dir>` | Install directory (default `~/.local/qat`; `/opt/qat` generally needs root). |
| `--bin-dir <dir>` | Where to create the `qat` symlink (default `~/.local/bin`, or `/usr/local/bin` for `/opt/qat`). |
| `--no-path` | Do not create the symlink or print PATH guidance. |
| `--add-path` | Append a managed `~/.profile` block when `~/.local/bin` is not on PATH. |
| `--no-doctor` / `--require-doctor` | Skip `qat doctor`, or make a non-zero doctor exit fail the install. |

The script aborts on any checksum/manifest failure before touching the existing installation,
backs up the old prefix during the swap, and refuses to overwrite a non-symlink at `~/.local/bin/qat`.

### Inno Setup installer (`installer/qat.iss`)

- Per-user install: `PrivilegesRequired=lowest`, `DefaultDirName={localappdata}\QAT`; no elevation.
- Start Menu: `QAT\QAT HUD`, `QAT\QAT CLI`, `QAT\Uninstall QAT`; optional desktop icon (unchecked by default).
- Adds `{app}` to `HKCU\Environment\Path` once; the uninstaller removes only that entry.
- Uninstall entry and `UninstallDisplayIcon`; uninstall leaves user data in `%USERPROFILE%\.qat` alone, on purpose, because the ledger and signing keys live there. A non-silent uninstall says that the folder was kept. Silent uninstall (`/VERYSILENT`) keeps the folder and shows no message.
- `MinVersion=10.0.18362` (Windows 10 1903+, the DirectML system-component floor); `x64compatible` only.
- Requires Inno Setup **6.3+** (validated with 6.7.4). If ISCC is unavailable, the repo still
  builds the portable zip; the installer is optional locally and is built in CI from a pinned,
  SHA-256-verified Inno Setup 6.7.4 download.

## Verify a download by hand

Release-level files (Windows zip, setup exe, Linux tar.gz, .deb, AppImage, SBOM) are listed in
`SHA256SUMS.txt` at the release root. Each platform also ships its own checksum file in CI.

```powershell
# Windows: extract only the lines you need, then compare with Get-FileHash
(Get-FileHash .\qat-v1.0.0-windows-x64.zip -Algorithm SHA256).Hash.ToLower()
(Select-String -Path .\SHA256SUMS.txt -Pattern 'windows-x64\.zip$').Line
```

```bash
# Linux
sha256sum -c SHA256SUMS.txt
gh attestation verify qat-v1.0.0-linux-x64.tar.gz --repo Yousofalali/qat
```

`gh attestation verify <asset> --repo Yousofalali/qat` and `gh attestation download` both call the GitHub API. With no GitHub login they exit 4 (`please run: gh auth login`). The attestation bundles themselves are public. Fetch them by digest, write each `bundle` object as one JSON line, and verify that file:

```bash
asset=qat-v2.5.0-windows-x64.zip
digest=$(sha256sum "$asset" | awk '{print $1}')
curl -fsSL "https://api.github.com/repos/Yousofalali/qat/attestations/sha256:${digest}" \
  | python3 -c 'import json,sys; [print(json.dumps(a["bundle"], separators=(",", ":"))) for a in json.load(sys.stdin)["attestations"]]' \
  > "sha256-${digest}.jsonl"
gh attestation verify "$asset" --repo Yousofalali/qat --bundle "sha256-${digest}.jsonl"
```

```powershell
$asset = '.\qat-v2.5.0-windows-x64.zip'
$digest = (Get-FileHash $asset -Algorithm SHA256).Hash.ToLowerInvariant()
curl.exe -fsSL "https://api.github.com/repos/Yousofalali/qat/attestations/sha256:$digest" -o attestations.json
python -c "import json; doc=json.load(open('attestations.json', encoding='utf-8')); open(r'sha256-$digest.jsonl','w', encoding='utf-8', newline='\n').write(''.join(json.dumps(item['bundle'], separators=(',', ':')) + chr(10) for item in doc['attestations']))"
gh attestation verify $asset --repo Yousofalali/qat --bundle "sha256-$digest.jsonl"
```

The public API returns one bundle per attestation (build provenance and SBOM). `--bundle` checks the file on disk, so this path does not need `gh auth login`. Substitute the asset name and use the digest of the file you downloaded.

Inside the extracted tree, `SHA256SUMS.txt` covers every payload file (including
`manifest.json`), and `manifest.json` lists the exact size and SHA-256 of every payload file.
The installers check both layers: archive digest against the published checksum, then the
in-archive manifest/SHA256SUMS before replacing anything.

`gh attestation verify` checks GitHub's Sigstore-backed build-provenance / SBOM attestations
created by the release workflow. It is independent of `SHA256SUMS.txt` and is recommended for
high-assurance installs. Without a GitHub login, use the public-bundle commands above. Code-signing certificates are not yet available for the PE binaries
(see [RELEASE.md](RELEASE.md#signing-sbom-and-attestation-plan)); Windows SmartScreen may warn
about an unsigned installer.

## Doctor expectations

`qat doctor` reports required and optional checks. Its exit code is non-zero when a **required**
check fails: the signed ledger must verify. The Rust `wasm32-wasip2` target is reported and
is not required to run the installed CLI. Typical output on a clean machine:

- `ledger_integrity` — required; passes (an empty, signed ledger is valid).
- `wasm32_wasip2` — optional; warns if Rust/rustup or the target is missing. The preview Wasm
  tool builder needs it. Install with `rustup target add wasm32-wasip2` (or `qat doctor --fix`).
- `flutter_toolchain`, `hud_release`, `zword` — optional warnings if absent.
- `wsl2` — optional warning when WSL is not installed. `wsl --status` counts as available only
  when it exits 0 and a status line ends with default version `1` or `2`. The version digit is
  the same when Windows localizes the label. A missing install, a disabled optional component,
  or a stub that does not confirm WSL is reported unavailable.
- `linux_ring0` — always `UNVERIFIED` here; Linux eBPF enforcement is not exercised by the
  doctor or by CI.

The installers run `qat doctor` for information and **do not fail** the install when it returns
non-zero (pass `-RequireDoctor` / `--require-doctor` to enforce it, e.g. in a controlled CI
image). On Linux, install Rust first if you want a green doctor; the CLI itself works without it.

## Uninstall

If you ran `qat wrap`, run `qat wrap --undo` **first**: the wrapped servers start through
the `qat` program and stop working when it is gone.

- **Windows (`install.ps1`)**: `install.ps1` has no uninstall command. Delete
  `%LOCALAPPDATA%\QAT` and remove that directory from the user PATH. Then delete
  `%USERPROFILE%\.qat` if you also want to remove the ledger, keys and capability tokens.
  The separate setup executable, when used, is uninstalled from Windows Settings → Apps.
  For a manual install: delete `%LOCALAPPDATA%\QAT`, remove it from your user PATH, and remove
  `%USERPROFILE%\.qat` (optional).
- **Linux**: `rm -rf ~/.local/qat ~/.local/bin/qat` (or `sudo dpkg -r qat` / `sudo apt remove qat`
  for the .deb; delete the AppImage file for the AppImage). User state lives in `~/.qat` and
  is intentionally not removed by the installers.

## Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `SHA-256 mismatch ... nothing was changed` | Use the `SHA256SUMS.txt` from the **same** release; do not mix assets between versions. |
| `Could not resolve the latest QAT release` | The repository may be private or GitHub API unreachable/rate-limited. Pass `-Version 1.0.0` / `--version 1.0.0`, or use `-LocalArchive` / `--local-archive`. |
| `qat` is not recognised after install | Open a new terminal (or sign out/in). The installer writes `HKCU\Environment\Path`; existing shells keep their old PATH. Or run the full path: `%LOCALAPPDATA%\QAT\qat.exe`. |
| `qat.exe` fails to start with a missing `DirectML.dll` | Windows older than 10 1903 / Server images without the DirectML system component. Use a supported Windows 10 1903+ or Windows 11 client. `DirectML.dll` is not redistributed in this package. |
| Missing `VCRUNTIME140.dll` / `MSVCP140.dll` | Install the Microsoft Visual C++ 2015–2022 x64 Redistributable. |
| Older version left at `%LOCALAPPDATA%\.qat-old-*` | The HUD or CLI was running during upgrade. Close it and delete that folder. |
| `install.ps1` blocked by execution policy | Run with `powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 ...` after reviewing the script. |
| `qat doctor` warns `wasm32_wasip2` | Install Rust and run `rustup target add wasm32-wasip2` if you need the preview Wasm tool builder. The installed CLI does not require it. |
| `install.sh`: `~/.local/bin/qat exists and is not a symlink` | Move/remove that file, or pass `--no-path` / `--bin-dir <dir>`. The script will not overwrite a regular file. |
| Linux: `version 'GLIBC_2.38' not found` | Versions up to 2.4.0 start only on systems as new as Ubuntu 24.04. Update: on x64 later versions start on Ubuntu 22.04, Debian 12 and newer. |
| Linux x64: `weak version 'GLIBC_2.39' not found`, and `qat` runs | Expected on Ubuntu 22.04 and Debian 12. The system says that two optional functions are missing; `qat` does without them. |
| Linux arm64: `version 'GLIBC_2.39' not found` | The arm64 file needs Ubuntu 24.04, Debian 13 or newer. On an older system build it from source. |
| Linux / macOS: a local ONNX model is reported as failed | Install ONNX Runtime 1.31 or newer, or set `ORT_DYLIB_PATH` to its `libonnxruntime.so` (Linux) / `libonnxruntime.dylib` (macOS). Only local models need it. |
| `zword` warning on Linux | The pinned upstream asset was unavailable when the artifact was built; install zword separately or set `QAT_ZWORD_BIN` to a binary. The release manifest records whether zword was bundled. |

## Build and install locally

See [RELEASE.md](RELEASE.md#local-reproduction) for the full build/package commands. Short form:

```powershell
cargo build --release -p qat-cli --locked
cd app; flutter build windows --release; cd ..
.\scripts\package-release.ps1 -SkipCliBuild -SkipFlutterBuild   # add -BuildInstaller to require Inno Setup
.\install.ps1 -LocalArchive .\dist\qat-v1.0.0-windows-x64.zip -ChecksumFile .\dist\SHA256SUMS.txt -NoPath
```

```bash
cargo build --release -p qat-cli --locked          # on a Linux host
bash scripts/fetch-zword-linux.sh --out-dir build/zword-linux
bash scripts/package-linux.sh --version 1.0.0 --binary target/release/qat --zword-dir build/zword-linux
bash install.sh --version 1.0.0 --local-archive dist/qat-v1.0.0-linux-x64.tar.gz
```

## Known limitations

- **Linux is CLI-only.** No Linux Flutter HUD is built or shipped in 1.0.0.
- **Linux CI has not been executed from this Windows host.** The Linux job and packaging
  scripts are config-level deliverables; no WSL2 is installed. Do not treat Linux build or
  eBPF/Ring-0 claims as verified until the `linux-x64` job has run on a Linux runner.
- **No code signing yet** (Authenticode / cosign). Checksums + GitHub artifact attestations
  are available; see [RELEASE.md](RELEASE.md).
- **Windows 10 1903+ / Windows 11 x64 only**, with DirectML system component and VC++ 2015–2022
  x64 runtime. Windows Server / Windows Sandbox images may lack `DirectML.dll`.
- **First-run doctor requires Rust `wasm32-wasip2`** for a fully green result; installers only
  warn on this.
- Release assets are **unsigned and not reproducible-build attested**; see the SBOM/notice gaps
  in [RELEASE.md](RELEASE.md#known-gaps-and-release-gates).
