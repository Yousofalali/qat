# Release packaging validation — 2026-12-20

Local evidence for the Windows packaging pass (Asia/Amman). Raw command logs sit beside this
file as `*.log` (git-ignored); `VALIDATION.md` is the tracked summary. See `docs/RELEASE.md`
for the full narrative and release gates.

## Artifacts built

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `dist/qat-v1.0.0-windows-x64.zip` | 51,862,001 | `363f66ddfe06b1f9b37f72c98d5c84459a222fb3e38e923ae0766a41b6258b67` |
| `dist/qat-v1.0.0-windows-x64-setup.exe` | 36,845,104 | `742248839e24fdabdf6c7befd55c0cb4bf04135531c4f8ec4fb413a524d881a3` |

- Staged tree: `dist/qat/` — 22 payload files + `manifest.json` + `SHA256SUMS.txt`; 24 zip
  entries, forward-slash names, single `qat/` root.
- `manifest.json`: 22 files hashed; `built_utc=2026-12-20T14:39:00Z`;
  `source_commit=e742e3f2a065c081327a152ecf8d838c7ecab6b3`; `source_dirty=true`;
  `notice_gaps` has 2 entries (zword Windows notices, ONNX Runtime ThirdPartyNotices).
- HUD staged from the lead-confirmed final Flutter build:
  `qat-hud.exe` `a501738e568b2641baba0564204f5fa5f017c422d11c8978772bb3514a01a558`,
  `qat_core.dll` `1b92b7eaff37cd3d06af1d84bb967bb4ec6b4563a575cacb352e196edbaba2a6`,
  `data/app.so` `7bada4388a1c40cd42055c4c63460e897be3d9647c5778ca1c1a09f48b7688c7`.
- CLI `qat.exe` `29efa26d296edb3abc536c16c9bad3babcbf50c2feb644328d99549ac5696af0`
  (27,536,384 bytes, built 17:20 before the 17:40 dependency bump — see RELEASE.md gate 2).

## Commands and results

| Check | Command | Result |
| --- | --- | --- |
| PowerShell parse | `Parser::ParseFile` on `install.ps1`, `scripts/package-release.ps1` | 0 errors each |
| Bash syntax | `bash -n install.sh scripts/package-linux.sh scripts/fetch-zword-linux.sh` (Git Bash 5.3) | exit 0 each |
| Workflow lint | `actionlint 1.7.12 -no-color .github/workflows/release.yml` | 0 errors (shellcheck/pyflakes disabled: not installed) |
| YAML structure | PyYAML `safe_load` | 5 jobs, 44 steps, top-level `permissions: {}` |
| CLI build | `cargo build --release -p qat-cli --locked` | success 30.87 s; 1 warning (unused `binaries`); `qat --version` → `qat 1.0.0` |
| Package (test) | `package-release.ps1 -SkipCliBuild -SkipFlutterBuild -DistDir <temp>` (Windows PowerShell 5.1) | exit 0; 21 payload files at that time |
| Package (final) | `package-release.ps1 -Version 1.0.0 -SkipCliBuild -SkipFlutterBuild -BuildInstaller` | exit 0; 22 payload files, zip + Inno setup exe |
| Inno Setup | pinned 6.7.4 download SHA-256 `a5499293…e8c` verified; `/VERYSILENT /CURRENTUSER`; ISCC compile | installed at `%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe`; `Successful compile (33.891 sec)` |
| install.ps1 (fresh) | `install.ps1 -LocalArchive dist\qat-v1.0.0-windows-x64.zip -InstallDir <temp> -NoPath -RequireDoctor` (QAT_HOME temp) | exit 0; archive SHA-256 matched; manifest 22 files; `qat doctor` passed; HUD + zword found in install dir |
| install.ps1 (upgrade) | same command again | exit 0 |
| install.ps1 tampered zip | copy with 1 appended byte, original `SHA256SUMS.txt` | exit 1, SHA-256 mismatch, target dir not created |
| install.ps1 no checksum | zip copied without `SHA256SUMS.txt` | exit 1, "No checksum source found", target dir not created |
| zword fetch | `bash scripts/fetch-zword-linux.sh --out-dir <temp>` (Git Bash) | exit 0; archive SHA-256 `419effa4…ecb3` verified; zword 33,235,456 B + LICENSE + 2,021,090 B notices + provenance |
| SBOM merge | `python scripts/merge-cyclonedx.py --input-dir <15 files> --version 1.0.0` | 392 components, 393 dependency entries, spec 1.5, valid JSON |
| cargo audit | `cargo-audit 0.23.0 audit --file Cargo.lock` | exit 1; 23 vulnerabilities (21 wasmtime 36.0.8, curve25519-dalek 4.1.3, libsqlite3-sys 0.35.0) + chrono unmaintained; see RELEASE.md |
| Checksums | recompute sha256 of zip + setup against `dist/SHA256SUMS.txt` | match |
| Zip inspection | Python `zipfile` | 24 entries, 0 backslashes, top-level `qat`, manifest 22 files, 2 notice gaps |

## Evidence logs in this directory

- `release-cli-build.log.err` — cargo release build output (the `.log` file is empty)
- `tool-install.log` — cargo install of cargo-audit 0.23.0 / cargo-cyclonedx 0.5.10 into a temp root
- `package-release-test1.log`, `inno-compile-test.log` — first temp-dist packaging / ISCC test
- `package-release-windows.log` — final staging + zip + Inno compile
- `install-local-test.log`, `install-local-final.log`, `install-local-upgrade.log`,
  `install-local-tampered.log`, `install-local-nosum.log` — install.ps1 runs

## Notes / not done here

- The Inno setup exe was compiled but **not executed** (its `[Code]` modifies the real user
  PATH); the PATH add/remove code is compile-checked only.
- No Linux build/install was run (no WSL2, no Linux host). `install.sh` and
  `package-linux.sh` are `bash -n`-clean only; the Linux CI job is untested config.
- `dist/` is ignored via `dist/.gitignore`; nothing here was pushed.
- Another agent bumped `Cargo.toml`/`Cargo.lock` (ed25519-dalek 3.0, rusqlite 0.44, wasmtime
  36.0.25) at ~17:40, after this staging. Rebuild CLI + HUD and restage before tagging.
