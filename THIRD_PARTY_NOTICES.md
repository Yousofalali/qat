# QAT Third-Party Notices

**Snapshot:** 2026-12-24 for the Rust crates (section 4, appendices A and B),
2026-12-20 for the rest. **Derived from:** `Cargo.lock` +
`cargo metadata --locked --format-version 1` (after `cargo fetch --locked`),
`app/pubspec.lock` +
the local pub cache, `tools/zword.exe --version` and hashes, and the
workspace's `ort` feature configuration.

This file summarises the third-party components that QAT links, bundles or
downloads at build time. The licence texts themselves travel in the `licenses/`
folder of every package: `rust-crates.txt` and
`onnxruntime-ThirdPartyNotices.txt`, kept in `packaging/notices/`. Section 8
says how to make them again. Counts and licence fields
here are copied from the actual lockfiles and package metadata at the
snapshot; no licence was guessed and no third-party package was omitted from
the inventories in the appendices.

QAT's original code is Apache-2.0 (`LICENSE`), except the GPL-2.0-only
eBPF carve-out (see `NOTICE` and `docs/LICENSE_COMPLIANCE.md`). Upstream
reference repositories are credited in `CREDITS.md`; no source from them is
vendored, and their licences are not part of the dependency graph below.

## 1. Summary of third-party components

| Component | Pin / version | Licence | How it reaches the user | Bundled or linked now? |
| --- | --- | --- | --- | --- |
| zword executable | 0.2.3, commit `1d2f55fbc66b` | Apache-2.0 | Separate process, `tools/zword.exe` | Yes — bundled; licence at `tools/zword.LICENSE` |
| Rust crates (third party) | 435 packages from `Cargo.lock` | Per-package (section 4) | Statically linked into QAT Rust binaries | Yes, via the build |
| QAT workspace Rust crates | 32 packages, version 2.6.0 | Apache-2.0 (BPF C carved out as GPL-2.0-only, plus the documented third-party licence texts below) | Source; compiled into QAT | Yes — first party |
| Flutter SDK / engine | Flutter 3.50.3, Dart 3.14.3 | BSD-3-Clause | Flutter Windows engine DLL + app framework | Yes, in the Flutter app build |
| Dart packages | 43 lock entries (36 hosted, 6 SDK, 1 path) | Per-package (section 5) | Dart code compiled into the app | Yes, in the Flutter app build |
| ONNX Runtime | 1.31.0, via `ort` 2.0.0-rc.15 | MIT | Static library linked when `ort` is enabled | Build-time download; linked into `qat-router` consumers |
| DirectML | shipped in the `x86_64-pc-windows-msvc+directml` ORT archive | Microsoft DirectML licence (proprietary; not open source) | `DirectML.dll` next to build output | Conditional; must be packaged and noticed if DirectML is shipped |
| Optional external tools | Frida, Rizin, Ghidra, WinDbg/cdb, x64dbg, objdump, compilers | Their own licences | User installs them; not redistributed | No |
| ONNX model files | User-supplied (`<QAT_HOME>/models`) | User's responsibility | Loaded at runtime if present | No models are bundled |

Other first-party and build-time facts:

- Only one third-party executable is bundled: `tools/zword.exe`.
- `Cargo.lock` has **464** package entries: **29** workspace members and
  **435** third-party packages, all sourced from crates.io. None is missing a `license` field;
  there are no git dependencies and no third-party path dependencies.
- The 29 workspace crates all declare `license = "Apache-2.0"`. Section 7
  records the BPF carve-out.
- No ONNX model files, fonts, upstream images or logos are tracked in the
  repository.
- User-supplied QAT brand artwork is tracked under `assets/brand/` (logo,
  banner, OG image, mark, concept image) and is not a third-party
  dependency: Copyright 2026 Yousof Almalkawi / QAT, not licensed under
  Apache-2.0. See `NOTICE` and `assets/brand/BRAND_NOTES.md`.

## 2. Bundled executable — zword v0.2.3 (Apache-2.0)

| Field | Value |
| --- | --- |
| Component | zword — reverse-engineering engine (CLI; upstream also ships an MCP server, which QAT does not bundle) |
| Version | 0.2.3 (Windows file version and product version) |
| Upstream source | https://github.com/sai2fast/zword |
| Source commit | `1d2f55fbc66bf86f6896452122d0f94e26955190` |
| Binary | `tools/zword.exe` — 43,342,336 bytes |
| Binary SHA-256 | `B6B1582389E1E6FB6904D81368EBAAEB475288F20E1CC71DF843B603D30854E0` |
| Licence | Apache License 2.0 — full text at `tools/zword.LICENSE` (SHA-256 `CFC7749B96F63BD31C3C42B5C471BF756814053E847C10F3EB003417BC523D30`) |
| Commit record | `tools/zword.BUILD_COMMIT.txt` — `1d2f55fbc66bf86f6896452122d0f94e26955190` |
| Build record | the local build cache (`.state/build/zword-target/release/zword.exe`, ignored and not tracked) has the same SHA-256 as the bundled binary |

**Version evidence.** `tools/zword.exe --version` prints
`zword 0.2.3 (commit 1d2f55fbc66b, x86_64-pc-windows-msvc)`. That
12-character commit prefix matches the full commit in
`tools/zword.BUILD_COMMIT.txt` and the raw upstream checkout's `HEAD`
(`raw/zword`, `git rev-parse HEAD`). The upstream `build.rs` chooses the
build commit from `ZWORD_BUILD_COMMIT`, then the git checkout, then
`build-commit.txt`; the binary's embedded value is therefore direct evidence
of the source revision that QAT used. The earlier audit snapshot of
`tools/zword.BUILD_COMMIT.txt` contained the unexpanded archive token
`$Format:%H$`; it has since been replaced with the full commit above.

**Licence verification.** `tools/zword.LICENSE` is byte-identical to
`raw/zword/LICENSE` (SHA-256 above). Its body, after removing the QAT
preamble in `LICENSE`, is the canonical Apache-2.0 text published at
<https://www.apache.org/licenses/LICENSE-2.0.txt> under whitespace
normalisation (verified 2026-12-20). The upstream checkout has no root
`NOTICE` file, so Apache-2.0 section 4(d) does not add an upstream NOTICE to
reproduce; QAT's `NOTICE` provides the attribution.

**Use.** QAT invokes zword as an external process with an explicit argument
vector and a writable store (see `crates/qat-re/src/zword.rs`). No zword
code is linked into QAT. zword is distributed unmodified; the copy was built
from the pinned upstream checkout. An independent reproducible-build
comparison was not performed.

**zword's own third-party notice.** `tools/zword.THIRD-PARTY-NOTICES.txt`
(2,030,858 bytes, SHA-256
`98F94B256B9E527CC02CDAE5619DA0607FC990743C104A85A0AFEE6FF4D5A8FC`) carries
the licence and notice texts for zword's 214 locked Cargo dependencies, its
embedded prototype data and the Rust standard library. It was generated on
2026-12-20 by zword's own `scripts/generate-third-party-notices.py`, unmodified,
from the pinned source, for the configuration `tools/zword.exe` was built with:

| Input | Value | How it was established |
| --- | --- | --- |
| Source | commit `1d2f55fbc66bf86f6896452122d0f94e26955190` | Upstream tag `v0.2.3` (`41a9c7fbc4d738779546a662b7bb1fbc5971f9d8`) plus one commit that changes one line of `README.md`; `Cargo.lock`, `Cargo.toml`, `src/`, `licenses/` and the generator are identical at both commits |
| `Cargo.lock` | SHA-256 `FFEA6BB1834F28F8918E23A882C91C53B444CC5326399D7D1F52E92D7FB5AF6A` (LF) | Recorded in the notice header; the same value is in the notices of upstream's v0.2.3 release archives |
| Target | `x86_64-pc-windows-msvc` | `tools/zword.exe --version` |
| Cargo features | default | The binary contains no `mimalloc` and no `ZWORD_BENCH_` strings (zword's two optional features) |
| Rust toolchain | rustc 1.100.1 (`20ddd0171 2026-11-25`) | The binary embeds `/rustc/20ddd01716a87c0fcf06ae4752d85a4abc15bcdf` source paths |

The file is byte-identical to the `THIRD-PARTY-NOTICES.txt` in upstream's
`zword-v0.2.3-x86_64-pc-windows-msvc.zip` (SHA-256
`ADBA8A6A1FE73BC2C37092E14F0B4D012FC9A79ABA7F87133E262915549AA383`) up to the
`Rust standard library` heading. The rest differs because upstream builds its
release with Rust 1.98.1 and `tools/zword.exe` was built with Rust 1.100.1, so
this file reproduces the standard-library notices of 1.100.1. All 50 crate
directories named in the binary's embedded source paths are among the 214
packages listed.

The Windows packager (`scripts/package-release.ps1`) stages the file as
`tools/zword.THIRD-PARTY-NOTICES.txt` and stops recording the zword entry in
`notice_gaps`. Windows archives built from commits that predate this file (every
tag up to and including v2.4.0) do not contain it.

To regenerate, on Windows, in a checkout of the pinned zword commit:

```powershell
$env:RUSTUP_TOOLCHAIN = '1.100.1'   # the toolchain that built tools\zword.exe
python scripts/generate-third-party-notices.py `
  --target x86_64-pc-windows-msvc `
  --output zword.THIRD-PARTY-NOTICES.txt
# If the build used non-default Cargo features, add: --features <feature-list>
```

On Linux or macOS the generator writes the embedded prototype notices in a
different order (it sorts paths, and only Windows compares them without regard
to case); the content is the same. Regenerate and update the hash above
whenever `tools/zword.exe` is rebuilt or replaced.

## 3. ONNX Runtime 1.31.0 and DirectML (Windows)

**Dependency and feature set.** The workspace `Cargo.toml` pins
`ort = "=2.0.0-rc.15"` with `default-features = false` and features
`["std", "download-binaries", "copy-dylibs", "directml", "api-31"]`.
`qat-router` uses that workspace dependency (`qat-router/src/ort_backend.rs`).
`ort` and `ort-sys` 2.0.0-rc.15 declare `MIT OR Apache-2.0` in `Cargo.lock`.

**What `download-binaries` actually fetches.** From `ort-sys`'s
`build/download/dist.tsv`, the selected Windows x64 DirectML distribution is:

```text
x86_64-pc-windows-msvc  directml
https://cdn.pyke.io/0/pyke:ort-rs/ms@1.31.0/x86_64-pc-windows-msvc+directml.tar.lzma2
sha256 f99aaef23f12986abb05924c944d8433521263ad756b462df762a5a982c98405
```

It is cached at
`%LOCALAPPDATA%\ort.pyke.io\dfbin\x86_64-pc-windows-msvc\f99aaef2…\`.
The extracted archive observed on this host contains:

| File | Bytes | Role |
| --- | ---: | --- |
| `onnxruntime.lib` | 359,948,106 | ONNX Runtime 1.31.0 static library; `ort-sys` links `static=onnxruntime` |
| `DirectML.dll` | 18,527,776 | DirectML execution-provider runtime DLL |

`copy-dylibs` copies/symlinks `.dll` files from that directory next to Cargo
build outputs. At the snapshot, `qat/target/debug/DirectML.dll` is a symbolic
link to the cache; no release output tree yet contained it. The baseline
`app/build/windows/x64/runner/Release` folder predates the `qat-router`
wiring, so a fresh release build must be checked.

**ONNX Runtime licence.** MIT, Copyright (c) Microsoft Corporation:
<https://github.com/microsoft/onnxruntime/blob/v1.31.0/LICENSE>. ONNX
Runtime's binary also incorporates third-party components; upstream ships a
`ThirdPartyNotices.txt` at the repository root for v1.31.0. That file is now
checked in at [`packaging/notices/onnxruntime-ThirdPartyNotices.txt`](packaging/notices/onnxruntime-ThirdPartyNotices.txt)
(338,088 bytes; SHA-256
`143764b952fdb1a7c69ce653bfba74a7744d6a8a573bfb73e235fba356c83de3`;
source tag v1.31.0, git blob `75af6ad7e3db5c34e9ff923734ea49056c578d5f`).
The packagers include it in `licenses/`; it must stay in the release notice
bundle whenever a binary linked with ONNX Runtime is distributed.

**DirectML licence — not open source.** `DirectML.dll` is Microsoft DirectML,
distributed via the `Microsoft.AI.DirectML` NuGet package. It is governed by
Microsoft's DirectML licence terms (a proprietary Microsoft licence that
permits redistribution as part of applications), not by ONNX Runtime's MIT
licence and not by QAT's Apache-2.0 licence. The ort download archive does
not include a DirectML licence text. Before shipping a binary that needs
`DirectML.dll`:

1. confirm the DirectML version inside the ORT 1.31.0 prebuilt and obtain
   the matching Microsoft licence terms and third-party notices from the
   corresponding `Microsoft.AI.DirectML` NuGet package;
2. include those terms/notices in the release notice bundle and record them
   here; and
3. include `DirectML.dll` in the release package if the DirectML execution
   provider is to work (do not rely on the build-cache symlink).

If that is not done, build without the `directml` feature and use the CPU
provider only. At the snapshot the App release baseline did not include
`DirectML.dll`, so this remains an open release-gate item.

**Models are not bundled.** `qat-router` optionally loads `embedding.onnx`,
`anomaly.onnx`, `whisper_encoder.onnx` and `whisper_decoder.onnx` from the
user's `<QAT_HOME>/models` directory. They are user-supplied, not part of
this repository, and their licences are the user's responsibility. Test
fixtures for ORT are generated in `qat-router/tests/onnx_fixtures.rs` and
are not shipped.

## 4. Rust crates — summary from `Cargo.lock`

**Method (2026-12-24).** `cargo metadata --locked --format-version 1` was run
against the workspace after `cargo fetch --locked` (with the crates fetched,
the same command runs offline); the result reported 464 packages, matching
the 464 `[[package]]` entries in `Cargo.lock`. 29 are workspace members
(QAT's own); 435 are third-party packages, all from
`registry+https://github.com/rust-lang/crates.io-index`. Every third-party
package has a non-empty `license` field; there are no git or path
third-party dependencies. The table below reproduces the declared licence
expressions exactly as metadata reports them.

| Declared licence expression | Packages |
| --- | ---: |
| `MIT OR Apache-2.0` | 212 |
| `MIT` | 44 |
| `Apache-2.0 OR MIT` | 41 |
| `Apache-2.0 WITH LLVM-exception` | 40 |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 25 |
| `MIT/Apache-2.0` | 18 |
| `Unicode-3.0` | 18 |
| `Apache-2.0` | 6 |
| `ISC` | 4 |
| `BSD-3-Clause` | 3 |
| `Unlicense OR MIT` | 3 |
| `Apache-2.0 OR ISC OR MIT` | 2 |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 2 |
| `CDLA-Permissive-2.0` | 2 |
| `Zlib` | 2 |
| `(Apache-2.0 OR MIT) AND BSD-3-Clause` | 1 |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 1 |
| `0BSD OR MIT OR Apache-2.0` | 1 |
| `Apache-2.0 AND ISC` | 1 |
| `Apache-2.0 OR BSL-1.0` | 1 |
| `BSD-2-Clause OR MIT OR Apache-2.0` | 1 |
| `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | 1 |
| `CC0-1.0 OR MIT-0 OR Apache-2.0` | 1 |
| `MIT OR Apache-2.0 OR BSD-1-Clause` | 1 |
| `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | 1 |
| `MIT OR Apache-2.0 OR Zlib` | 1 |
| `MIT OR Zlib OR Apache-2.0` | 1 |
| `Zlib OR Apache-2.0 OR MIT` | 1 |
| **Total** | **435** |

Review notes (no licence text is inferred beyond the declared field):

- **No GPL, AGPL, SSPL or noncommercial licence is declared.** The only
  copyleft mention is `r-efi 7.2.0` = `MIT OR Apache-2.0 OR
  LGPL-2.1-or-later`; QAT selects the MIT or Apache-2.0 option, not the
  LGPL option.
- **AND expressions need all branches honoured:** `encoding_rs 0.8.44`
  (`(Apache-2.0 OR MIT) AND BSD-3-Clause`), `ring 0.17.14`
  (`Apache-2.0 AND ISC`) and `unicode-ident 1.0.27`
  (`(MIT OR Apache-2.0) AND Unicode-3.0`).
- **Unicode-3.0** (18 crates, plus `unicode-ident`): the Unicode Licence v3
  requires its copyright and licence notice to travel with redistributed
  material.
- **CDLA-Permissive-2.0**: `webpki-root-certs 1.0.12` and
  `webpki-roots 1.0.12` (root certificate data). Include the licence and
  attribution.
- **Unlicense / CC0 / BSL-1.0 / Zlib / ISC / BSD** options are permissive;
  the per-crate full texts are in `packaging/notices/rust-crates.txt`.
- `MIT/Apache-2.0` (18 crates) is the legacy Cargo spelling of a dual
  MIT-or-Apache-2.0 grant; treat it as such and include both texts.
- **Dependency security refresh (17:44).** The final lockfile includes
  `wasmtime 36.0.25`, `curve25519-dalek 5.1.0`, `ed25519-dalek 3.0.0`,
  `rusqlite 0.44.0` and `libsqlite3-sys 0.41.0`. `cargo audit --file
  Cargo.lock` exits 0 with only the allowed `chrono 0.4.46` unmaintained
  warning (RUSTSEC-2026-0543); the earlier 23 RUSTSEC advisories are
  cleared. Evidence: the local build-host log `.state/evidence/cargo-audit.log` (not tracked); see
  `docs/LICENSE_COMPLIANCE.md` §2.1.
- This summary uses `license` metadata, not a file-by-file legal review.
  Some crates bundle native code (for example SQLite through
  `libsqlite3-sys`, cryptography through `ring`); the notices they carry in
  their top folder are in the collected texts.

The full package-level inventory is in Appendix A. The 29 workspace crates
in Appendix B are QAT's own; they are not third-party notices.

## 5. Flutter and Dart dependencies

**Pins.** `app/pubspec.yaml` targets Dart `^3.14.3`; the verified toolchain
recorded in the internal build notes (local-only, not tracked) is Flutter 3.50.3 / Dart 3.14.3.
`app/pubspec.lock` has 43 package entries: 36 hosted on pub.dev, 6 from the
Flutter SDK, and 1 local path package (`qat_ffi` → `app/rust_builder`).

| Licence classification | Entries | Notes |
| --- | ---: | --- |
| BSD-3-Clause (hosted) | 29 | Classification from each package's `LICENSE` in the local pub cache |
| BSD-3-Clause (Flutter SDK) | 6 | `flutter`, `flutter_test`, `integration_test`, `flutter_driver`, `fuchsia_remote_debug_protocol`, `sky_engine`; Flutter SDK `LICENSE` (Copyright 2014 The Flutter Authors) |
| Apache-2.0 (hosted) | 4 | `clock`, `fake_async`, `material_color_utilities`, `webdriver` |
| MIT (hosted) | 3 | `build_cli_annotations`, `cupertino_icons`, `flutter_rust_bridge` |
| Apache-2.0 (QAT original path package) | 1 | `qat_ffi` (QAT's own code; local path) |
| **Total** | **43** | |

**Flutter engine and scaffold.**

- The built Windows app includes `flutter_windows.dll` (the Flutter Windows
  engine), the Flutter framework and Material icons enabled by
  `uses-material-design: true`. Flutter is BSD-3-Clause (Copyright 2014 The
  Flutter Authors); ship the Flutter SDK `LICENSE` with the app.
- Nine Windows scaffold files under `app/windows/` (`flutter/CMakeLists.txt`
  and eight `runner/` files) are byte-identical to the stock Flutter 3.50.3
  Windows template and to the copies in `jarvis-main`. Their source is the
  Flutter SDK template, BSD-3-Clause — not jarvis code. They require the
  Flutter licence notice and no jarvis licence.
- `app/pubspec.yaml` declares no custom `fonts:` or `assets:` entries, so no
  third-party fonts or images are bundled.
- 43 entries include dev-only tooling (for example `flutter_lints`, `lints`,
  `test_api`). All are listed for completeness in Appendix C; dev-only
  packages are not compiled into the shipping app. Classification was done
  from local cache `LICENSE` files on 2026-12-20; re-check it whenever
  `pubspec.lock` changes.

## 6. What is not bundled

- No source or binaries from the 23 reference repositories, except
  `tools/zword.exe` as described in section 2 and the Flutter scaffold
  matched in section 5. `raw/`, `packed/` and the original ZIP archives are
  outside the QAT git repository and are not distribution inputs.
- No optional external tools (Frida, Rizin, Ghidra, WinDbg/cdb, x64dbg,
  objdump, compilers) are bundled. QAT invokes a tool only if the user has
  installed it; each tool's own licence applies.
- No ONNX model files, no wake-word models, no fonts and no upstream logos.
- No Python virtual environment or benchmark virtual environment is tracked
  (the `python/.venv` and cache files are ignored local artifacts).

## 7. QAT's own packages and the BPF carve-out

All 29 workspace Cargo packages declare `Apache-2.0` and are listed in
Appendix B. One deliberate exception exists at source-file level:

- `crates/qat-ring0-ebpf/bpf/qat_lsm.bpf.c` carries
  `SPDX-License-Identifier: GPL-2.0-only`, and
  `crates/qat-ring0-ebpf/src/codegen.rs` emits generated eBPF source with
  the same GPL-2.0-only identifier and `char LICENSE[] SEC("license") =
  "GPL";`.
- That eBPF program is a separate kernel-loaded program. It is not linked
  into the Apache-2.0 Rust host or the user-space QAT binaries. The Rust
  host/compiler remains Apache-2.0. This is the only first-party GPL code
  in the tree and it is a QAT Labs preview, not part of the launch core.
- The full GPL-2.0-only text with its scope notice is at
  `crates/qat-ring0-ebpf/bpf/LICENSE.GPL-2.0`; the carve-out rationale is
  at `crates/qat-ring0-ebpf/bpf/README.md`.
- See `NOTICE`, `docs/PROVENANCE.md` and `docs/LICENSE_COMPLIANCE.md` for
  the full carve-out, its launch-scope treatment and the open legal review
  item.

`rsi-tool-template` is a standalone template excluded from the workspace;
its `Cargo.toml` now declares `Apache-2.0` (it is QAT's own code). The
Flutter app's `app/rust` package declares `Apache-2.0`; the Dart package
`qat_ffi` is QAT's own.

## 8. Regenerating these notices

Run these steps from the repository root whenever `Cargo.lock`,
`app/pubspec.lock`, `tools/zword.*` or the `ort` features change, and before
every release, and update the snapshot date and counts above. The packagers
copy the texts from `packaging/notices/`.

### 8.1 Rust licence metadata and full texts

```powershell
# 1. Fetch the crates once.
cargo fetch --locked

# 2. Write the tables of section 4 and appendices A and B, and collect all
#    licence texts in packaging/notices/rust-crates.txt. --check only compares.
python scripts/third_party_notices.py

# 3. Policy, once a deny.toml exists:
cargo deny --locked check licenses bans sources
```

`cargo-deny` is not configured yet; the policy it must enforce is in
`docs/LICENSE_COMPLIANCE.md`. The release workflow makes the component list
(CycloneDX). Crates that carry no licence file of their own are named at the
top of `rust-crates.txt` with their declared licence.

### 8.2 Dart / Flutter

```powershell
flutter --version
flutter pub deps --style=compact
# For each hosted package in app/pubspec.lock, read its LICENSE from
# %LOCALAPPDATA%\Pub\Cache\hosted\pub.dev\<name>-<version>\LICENSE and add it
# to the release licence bundle. SDK packages use <flutter-sdk>\LICENSE.
```

Re-run the lockfile parsing used for Appendix C and confirm 43 entries, the
36/6/1 split and the five licence classifications. Include the Flutter
LICENSE, the Material icons notice and every shipped third-party Dart
package's licence text in the release bundle (a `flutter` app build should
also ship a generated Dart/native notice file).

### 8.3 zword

```powershell
.\tools\zword.exe --version
Get-FileHash .\tools\zword.exe       -Algorithm SHA256
Get-FileHash .\tools\zword.LICENSE   -Algorithm SHA256
Get-FileHash .\tools\zword.THIRD-PARTY-NOTICES.txt -Algorithm SHA256
Get-Content  .\tools\zword.BUILD_COMMIT.txt
```

Compare the version/commit with `raw/zword` (`git -C raw/zword rev-parse
HEAD`), regenerate zword's own third-party notice with its
`scripts/generate-third-party-notices.py` (section 2), and update the
hashes/rows in section 2.

### 8.4 ONNX Runtime / DirectML

```powershell
# Confirm the ort version/features and the downloaded distribution hash.
Select-String -Path Cargo.lock -Pattern 'name = "ort' -Context 0,4
Get-ChildItem "$env:LOCALAPPDATA\ort.pyke.io\dfbin\x86_64-pc-windows-msvc" -Recurse -File
```

Compare the cached directory name with the `dist.tsv` SHA-256 for the
selected distribution. Copy `ThirdPartyNotices.txt` from the matching ONNX
Runtime v1.31.0 source/release, and for DirectML obtain the matching
Microsoft licence terms and notices from the `Microsoft.AI.DirectML` NuGet
package. Update section 3 and the release checklist.

### 8.5 Final checks

1. `git diff --exit-code` after regenerating (or commit the regenerated
   files); update the snapshot date here and in `CREDITS.md`,
   `docs/PROVENANCE.md` and `docs/LICENSE_COMPLIANCE.md`.
2. `cargo deny --locked check licenses bans sources` must report no denied
   licence: AGPL, GPL (except the documented eBPF carve-out), SSPL,
   PolyForm-NC and unknown licences fail.
3. Confirm the full licence-text bundle has one text for every shipped Rust
   crate, Dart package, zword's own dependency notice, ONNX Runtime's
   `ThirdPartyNotices.txt`, DirectML terms when shipped, and the Flutter
   licence.
4. Re-run the provenance checks in `docs/PROVENANCE.md` and record the
   outputs.

---

## Appendix A — third-party Rust crates (435)

Source: `cargo metadata --locked` / `Cargo.lock`, snapshot
2026-12-24. Licence column is the
crate's declared expression; it is not a substitute for the licence text.
Workspace members are excluded here and listed in Appendix B.

| Crate | Version | Declared licence expression |
| --- | --- | --- |
| `addr2line` | 0.25.1 | Apache-2.0 OR MIT |
| `adler2` | 2.0.1 | 0BSD OR MIT OR Apache-2.0 |
| `allocator-api2` | 0.2.22 | MIT OR Apache-2.0 |
| `ambient-authority` | 0.0.2 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `android_system_properties` | 0.1.7 | MIT OR Apache-2.0 |
| `anstream` | 1.0.1 | MIT OR Apache-2.0 |
| `anstyle` | 1.0.15 | MIT OR Apache-2.0 |
| `anstyle-parse` | 1.0.1 | MIT OR Apache-2.0 |
| `anstyle-query` | 1.1.6 | MIT OR Apache-2.0 |
| `anstyle-wincon` | 3.0.12 | MIT OR Apache-2.0 |
| `anyhow` | 1.0.105 | MIT OR Apache-2.0 |
| `arbitrary` | 1.5.0 | MIT OR Apache-2.0 |
| `arrayvec` | 0.7.9 | MIT OR Apache-2.0 |
| `asn1-rs` | 0.7.2 | MIT OR Apache-2.0 |
| `asn1-rs-derive` | 0.6.0 | MIT OR Apache-2.0 |
| `asn1-rs-impl` | 0.2.0 | MIT/Apache-2.0 |
| `assert_matches` | 1.5.0 | MIT/Apache-2.0 |
| `async-trait` | 0.1.92 | MIT OR Apache-2.0 |
| `atomic-waker` | 1.1.2 | Apache-2.0 OR MIT |
| `autocfg` | 1.5.2 | Apache-2.0 OR MIT |
| `aya` | 0.16.0 | MIT OR Apache-2.0 |
| `aya-obj` | 0.6.0 | MIT OR Apache-2.0 |
| `base16ct` | 1.0.0 | Apache-2.0 OR MIT |
| `base64` | 0.22.1 | MIT OR Apache-2.0 |
| `base64` | 0.23.1 | MIT OR Apache-2.0 |
| `base64ct` | 1.8.3 | Apache-2.0 OR MIT |
| `bit-vec` | 0.9.1 | Apache-2.0 OR MIT |
| `bitflags` | 2.13.2 | MIT OR Apache-2.0 |
| `blake3` | 1.8.9 | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception |
| `block-buffer` | 0.10.4 | MIT OR Apache-2.0 |
| `block-buffer` | 0.12.3 | MIT OR Apache-2.0 |
| `bumpalo` | 3.20.4 | MIT OR Apache-2.0 |
| `bytecheck` | 0.8.3 | MIT |
| `bytecheck_derive` | 0.8.3 | MIT |
| `bytes` | 1.12.2 | MIT |
| `cap-fs-ext` | 3.4.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `cap-net-ext` | 3.4.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `cap-primitives` | 3.4.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `cap-rand` | 3.4.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `cap-std` | 3.4.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `cap-time-ext` | 3.4.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `cc` | 1.15.0 | MIT OR Apache-2.0 |
| `cfg-if` | 1.0.5 | MIT OR Apache-2.0 |
| `cfg_aliases` | 0.2.2 | MIT |
| `chacha20` | 0.10.2 | MIT OR Apache-2.0 |
| `chrono` | 0.4.46 | MIT OR Apache-2.0 |
| `clap` | 4.6.10 | MIT OR Apache-2.0 |
| `clap_builder` | 4.6.10 | MIT OR Apache-2.0 |
| `clap_derive` | 4.6.9 | MIT OR Apache-2.0 |
| `clap_lex` | 1.1.2 | MIT OR Apache-2.0 |
| `cmov` | 0.5.4 | Apache-2.0 OR MIT |
| `cobs` | 0.3.0 | MIT OR Apache-2.0 |
| `colorchoice` | 1.0.6 | MIT OR Apache-2.0 |
| `const-oid` | 0.10.3 | Apache-2.0 OR MIT |
| `constant_time_eq` | 0.6.2 | CC0-1.0 OR MIT-0 OR Apache-2.0 |
| `core-foundation` | 0.10.1 | MIT OR Apache-2.0 |
| `core-foundation-sys` | 0.8.7 | MIT OR Apache-2.0 |
| `core_detect` | 1.0.0 | MIT/Apache-2.0 |
| `cpubits` | 0.1.1 | MIT OR Apache-2.0 |
| `cpufeatures` | 0.2.17 | MIT OR Apache-2.0 |
| `cpufeatures` | 0.3.2 | MIT OR Apache-2.0 |
| `cranelift-assembler-x64` | 0.123.25 | Apache-2.0 WITH LLVM-exception |
| `cranelift-assembler-x64-meta` | 0.123.25 | Apache-2.0 WITH LLVM-exception |
| `cranelift-bforest` | 0.123.25 | Apache-2.0 WITH LLVM-exception |
| `cranelift-bitset` | 0.123.25 | Apache-2.0 WITH LLVM-exception |
| `cranelift-codegen` | 0.123.25 | Apache-2.0 WITH LLVM-exception |
| `cranelift-codegen-meta` | 0.123.25 | Apache-2.0 WITH LLVM-exception |
| `cranelift-codegen-shared` | 0.123.25 | Apache-2.0 WITH LLVM-exception |
| `cranelift-control` | 0.123.25 | Apache-2.0 WITH LLVM-exception |
| `cranelift-entity` | 0.123.25 | Apache-2.0 WITH LLVM-exception |
| `cranelift-frontend` | 0.123.25 | Apache-2.0 WITH LLVM-exception |
| `cranelift-isle` | 0.123.25 | Apache-2.0 WITH LLVM-exception |
| `cranelift-native` | 0.123.25 | Apache-2.0 WITH LLVM-exception |
| `cranelift-srcgen` | 0.123.25 | Apache-2.0 WITH LLVM-exception |
| `crc32fast` | 1.5.6 | MIT OR Apache-2.0 |
| `crypto-bigint` | 0.7.12 | Apache-2.0 OR MIT |
| `crypto-common` | 0.1.7 | MIT OR Apache-2.0 |
| `crypto-common` | 0.2.2 | MIT OR Apache-2.0 |
| `ctutils` | 0.4.9 | Apache-2.0 OR MIT |
| `curve25519-dalek` | 5.1.0 | BSD-3-Clause |
| `curve25519-dalek-derive` | 0.1.1 | MIT/Apache-2.0 |
| `data-encoding` | 2.11.1 | MIT |
| `der` | 0.8.3 | Apache-2.0 OR MIT |
| `der-parser` | 10.0.0 | MIT OR Apache-2.0 |
| `deranged` | 0.5.9 | MIT OR Apache-2.0 |
| `digest` | 0.10.7 | MIT OR Apache-2.0 |
| `digest` | 0.11.3 | MIT OR Apache-2.0 |
| `displaydoc` | 0.2.7 | MIT OR Apache-2.0 |
| `ecdsa` | 0.17.1 | Apache-2.0 OR MIT |
| `ed25519` | 3.0.0 | Apache-2.0 OR MIT |
| `ed25519-dalek` | 3.0.0 | BSD-3-Clause |
| `either` | 1.19.0 | MIT OR Apache-2.0 |
| `elliptic-curve` | 0.14.3 | Apache-2.0 OR MIT |
| `embedded-io` | 0.4.0 | MIT OR Apache-2.0 |
| `embedded-io` | 0.6.1 | MIT OR Apache-2.0 |
| `encoding_rs` | 0.8.44 | (Apache-2.0 OR MIT) AND BSD-3-Clause |
| `equivalent` | 1.0.3 | Apache-2.0 OR MIT |
| `errno` | 0.3.15 | MIT OR Apache-2.0 |
| `fallible-iterator` | 0.3.0 | MIT/Apache-2.0 |
| `fallible-streaming-iterator` | 0.1.9 | MIT/Apache-2.0 |
| `fastrand` | 2.5.0 | Apache-2.0 OR MIT |
| `fd-lock` | 4.0.4 | MIT OR Apache-2.0 |
| `ff` | 0.14.0 | MIT/Apache-2.0 |
| `fiat-crypto` | 0.3.0 | MIT OR Apache-2.0 OR BSD-1-Clause |
| `find-msvc-tools` | 0.1.18 | MIT OR Apache-2.0 |
| `foldhash` | 0.1.5 | Zlib |
| `foldhash` | 0.2.0 | Zlib |
| `foreign-types` | 0.3.2 | MIT/Apache-2.0 |
| `foreign-types-shared` | 0.1.1 | MIT/Apache-2.0 |
| `form_urlencoded` | 1.2.3 | MIT OR Apache-2.0 |
| `fs-set-times` | 0.20.4 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `futures` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-channel` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-core` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-io` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-sink` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-task` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-util` | 0.3.34 | MIT OR Apache-2.0 |
| `generic-array` | 0.14.7 | MIT |
| `getrandom` | 0.2.17 | MIT OR Apache-2.0 |
| `getrandom` | 0.4.4 | MIT OR Apache-2.0 |
| `gimli` | 0.32.3 | MIT OR Apache-2.0 |
| `group` | 0.14.0 | MIT/Apache-2.0 |
| `hashbrown` | 0.15.5 | MIT OR Apache-2.0 |
| `hashbrown` | 0.17.2 | MIT OR Apache-2.0 |
| `hashlink` | 0.12.3 | MIT OR Apache-2.0 |
| `heck` | 0.5.0 | MIT OR Apache-2.0 |
| `hex` | 0.4.3 | MIT OR Apache-2.0 |
| `hmac` | 0.13.0 | MIT OR Apache-2.0 |
| `hmac-sha256` | 1.1.17 | ISC |
| `http` | 1.6.0 | MIT OR Apache-2.0 |
| `http-body` | 1.1.0 | MIT |
| `http-body-util` | 0.1.5 | MIT |
| `httparse` | 1.10.1 | MIT OR Apache-2.0 |
| `hybrid-array` | 0.4.16 | MIT OR Apache-2.0 |
| `hyper` | 1.13.1 | MIT |
| `hyper-rustls` | 0.27.11 | Apache-2.0 OR ISC OR MIT |
| `hyper-util` | 0.1.22 | MIT |
| `iana-time-zone` | 0.1.65 | MIT OR Apache-2.0 |
| `iana-time-zone-haiku` | 0.1.2 | MIT OR Apache-2.0 |
| `icu_collections` | 2.4.0 | Unicode-3.0 |
| `icu_locale_core` | 2.4.0 | Unicode-3.0 |
| `icu_normalizer` | 2.4.0 | Unicode-3.0 |
| `icu_normalizer_data` | 2.4.0 | Unicode-3.0 |
| `icu_properties` | 2.4.0 | Unicode-3.0 |
| `icu_properties_data` | 2.4.0 | Unicode-3.0 |
| `icu_provider` | 2.4.0 | Unicode-3.0 |
| `id-arena` | 2.3.0 | MIT/Apache-2.0 |
| `idna` | 1.1.0 | MIT OR Apache-2.0 |
| `idna_adapter` | 1.2.2 | Apache-2.0 OR MIT |
| `indexmap` | 2.15.0 | Apache-2.0 OR MIT |
| `io-extras` | 0.18.4 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `io-lifetimes` | 2.0.4 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `ipnet` | 2.12.3 | MIT OR Apache-2.0 |
| `is_terminal_polyfill` | 1.70.2 | MIT OR Apache-2.0 |
| `itertools` | 0.14.0 | MIT OR Apache-2.0 |
| `itoa` | 1.0.19 | MIT OR Apache-2.0 |
| `js-sys` | 0.3.107 | MIT OR Apache-2.0 |
| `lazy_static` | 1.5.1 | MIT OR Apache-2.0 |
| `leb128` | 0.2.7 | MIT OR Apache-2.0 |
| `leb128fmt` | 0.1.0 | MIT OR Apache-2.0 |
| `libc` | 0.2.192 | MIT OR Apache-2.0 |
| `libloading` | 0.9.1 | ISC |
| `libm` | 0.2.16 | MIT |
| `libsqlite3-sys` | 0.41.0 | MIT |
| `linux-raw-sys` | 0.12.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `linux-raw-sys` | 0.4.15 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `litemap` | 0.8.3 | Unicode-3.0 |
| `log` | 0.4.35 | MIT OR Apache-2.0 |
| `lru-slab` | 0.1.3 | MIT OR Apache-2.0 OR Zlib |
| `lzma-rust2` | 0.15.8 | Apache-2.0 |
| `mach2` | 0.4.3 | BSD-2-Clause OR MIT OR Apache-2.0 |
| `matrixmultiply` | 0.3.11 | MIT/Apache-2.0 |
| `maybe-owned` | 0.3.4 | MIT OR Apache-2.0 |
| `memchr` | 2.8.4 | Unlicense OR MIT |
| `memfd` | 0.6.6 | MIT OR Apache-2.0 |
| `minimal-lexical` | 0.2.1 | MIT/Apache-2.0 |
| `miniz_oxide` | 0.8.9 | MIT OR Zlib OR Apache-2.0 |
| `mio` | 1.2.6 | MIT |
| `multiversion_no_op` | 1.0.0 | Apache-2.0 OR MIT |
| `munge` | 0.4.7 | MIT |
| `munge_macro` | 0.4.7 | MIT |
| `native-tls` | 0.2.18 | MIT OR Apache-2.0 |
| `ndarray` | 0.17.2 | MIT OR Apache-2.0 |
| `nom` | 7.1.3 | MIT |
| `num-bigint` | 0.4.8 | MIT OR Apache-2.0 |
| `num-complex` | 0.4.6 | MIT OR Apache-2.0 |
| `num-conv` | 0.2.2 | MIT OR Apache-2.0 |
| `num-integer` | 0.1.47 | MIT OR Apache-2.0 |
| `num-traits` | 0.2.19 | MIT OR Apache-2.0 |
| `object` | 0.37.3 | Apache-2.0 OR MIT |
| `object` | 0.40.0 | Apache-2.0 OR MIT |
| `oid-registry` | 0.8.1 | MIT OR Apache-2.0 |
| `once_cell` | 1.21.4 | MIT OR Apache-2.0 |
| `once_cell_polyfill` | 1.70.2 | MIT OR Apache-2.0 |
| `openssl` | 0.10.83 | Apache-2.0 |
| `openssl-macros` | 0.1.2 | MIT OR Apache-2.0 |
| `openssl-probe` | 0.2.2 | MIT OR Apache-2.0 |
| `openssl-sys` | 0.9.119 | MIT |
| `ort` | 2.0.0-rc.15 | MIT OR Apache-2.0 |
| `ort-sys` | 2.0.0-rc.15 | MIT OR Apache-2.0 |
| `p256` | 0.14.0 | Apache-2.0 OR MIT |
| `pem` | 4.0.1 | MIT |
| `pem-rfc7468` | 1.0.0 | Apache-2.0 OR MIT |
| `percent-encoding` | 2.3.2 | MIT OR Apache-2.0 |
| `pin-project-lite` | 0.2.19 | Apache-2.0 OR MIT |
| `pkcs8` | 0.11.0 | Apache-2.0 OR MIT |
| `pkg-config` | 0.3.34 | MIT OR Apache-2.0 |
| `portable-atomic` | 1.15.0 | Apache-2.0 OR MIT |
| `portable-atomic-util` | 0.2.8 | Apache-2.0 OR MIT |
| `postcard` | 1.2.0 | MIT OR Apache-2.0 |
| `potential_utf` | 0.1.6 | Unicode-3.0 |
| `powerfmt` | 0.2.1 | MIT OR Apache-2.0 |
| `ppv-lite86` | 0.2.21 | MIT OR Apache-2.0 |
| `primefield` | 0.14.0 | Apache-2.0 OR MIT |
| `primeorder` | 0.14.0 | Apache-2.0 OR MIT |
| `proc-macro2` | 1.0.107 | MIT OR Apache-2.0 |
| `ptr_meta` | 0.3.2 | MIT |
| `ptr_meta_derive` | 0.3.2 | MIT |
| `pulley-interpreter` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `pulley-macros` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `quinn` | 0.11.12 | MIT OR Apache-2.0 |
| `quinn-proto` | 0.11.19 | MIT OR Apache-2.0 |
| `quinn-udp` | 0.5.16 | MIT OR Apache-2.0 |
| `quote` | 1.0.47 | MIT OR Apache-2.0 |
| `r-efi` | 7.2.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later |
| `rancor` | 0.1.3 | MIT |
| `rand` | 0.10.5 | MIT OR Apache-2.0 |
| `rand` | 0.8.8 | MIT OR Apache-2.0 |
| `rand_chacha` | 0.3.1 | MIT OR Apache-2.0 |
| `rand_core` | 0.10.1 | MIT OR Apache-2.0 |
| `rand_core` | 0.6.4 | MIT OR Apache-2.0 |
| `rand_pcg` | 0.10.3 | MIT OR Apache-2.0 |
| `rawpointer` | 0.2.1 | MIT/Apache-2.0 |
| `rcgen` | 0.14.12 | MIT OR Apache-2.0 |
| `regalloc2` | 0.12.2 | Apache-2.0 WITH LLVM-exception |
| `rend` | 0.5.4 | MIT |
| `reqwest` | 0.12.28 | MIT OR Apache-2.0 |
| `rfc6979` | 0.6.0 | Apache-2.0 OR MIT |
| `ring` | 0.17.14 | Apache-2.0 AND ISC |
| `rkyv` | 0.8.18 | MIT |
| `rkyv_derive` | 0.8.18 | MIT |
| `rsqlite-vfs` | 0.2.0 | MIT |
| `rusqlite` | 0.44.0 | MIT |
| `rustc-hash` | 2.1.5 | Apache-2.0 OR MIT |
| `rustc_version` | 0.4.1 | MIT OR Apache-2.0 |
| `rusticata-macros` | 4.1.0 | MIT/Apache-2.0 |
| `rustix` | 0.38.44 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `rustix` | 1.1.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `rustix-linux-procfs` | 0.1.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `rustls` | 0.23.49 | Apache-2.0 OR ISC OR MIT |
| `rustls-pki-types` | 1.16.0 | MIT OR Apache-2.0 |
| `rustls-webpki` | 0.103.17 | ISC |
| `rustversion` | 1.0.23 | MIT OR Apache-2.0 |
| `ryu` | 1.0.23 | Apache-2.0 OR BSL-1.0 |
| `schannel` | 0.1.30 | MIT |
| `scopeguard` | 1.2.0 | MIT OR Apache-2.0 |
| `sec1` | 0.8.1 | Apache-2.0 OR MIT |
| `security-framework` | 3.7.0 | MIT OR Apache-2.0 |
| `security-framework-sys` | 2.17.0 | MIT OR Apache-2.0 |
| `semver` | 1.0.28 | MIT OR Apache-2.0 |
| `serde` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_core` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_derive` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_json` | 1.0.157 | MIT OR Apache-2.0 |
| `serde_urlencoded` | 0.7.1 | MIT/Apache-2.0 |
| `serdect` | 0.4.3 | Apache-2.0 OR MIT |
| `sha2` | 0.10.9 | MIT OR Apache-2.0 |
| `sha2` | 0.11.3 | MIT OR Apache-2.0 |
| `shlex` | 2.0.1 | MIT OR Apache-2.0 |
| `signal-hook-registry` | 1.4.9 | MIT OR Apache-2.0 |
| `signature` | 3.0.0 | Apache-2.0 OR MIT |
| `simdutf8` | 0.1.5 | MIT OR Apache-2.0 |
| `slab` | 0.4.12 | MIT |
| `smallvec` | 1.16.7 | MIT OR Apache-2.0 |
| `socket2` | 0.6.7 | MIT OR Apache-2.0 |
| `spki` | 0.8.1 | Apache-2.0 OR MIT |
| `sqlite-wasm-rs` | 0.7.1 | MIT |
| `stable_deref_trait` | 1.2.1 | MIT OR Apache-2.0 |
| `strsim` | 0.11.1 | MIT |
| `subtle` | 2.6.1 | BSD-3-Clause |
| `syn` | 2.0.119 | MIT OR Apache-2.0 |
| `syn` | 3.0.10 | MIT OR Apache-2.0 |
| `sync_wrapper` | 1.0.3 | Apache-2.0 |
| `synstructure` | 0.13.2 | MIT |
| `synstructure` | 0.14.0 | MIT |
| `system-interface` | 0.27.5 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `target-lexicon` | 0.13.6 | Apache-2.0 WITH LLVM-exception |
| `tempfile` | 3.27.0 | MIT OR Apache-2.0 |
| `termcolor` | 1.4.1 | Unlicense OR MIT |
| `thiserror` | 1.0.69 | MIT OR Apache-2.0 |
| `thiserror` | 2.0.21 | MIT OR Apache-2.0 |
| `thiserror-impl` | 1.0.69 | MIT OR Apache-2.0 |
| `thiserror-impl` | 2.0.21 | MIT OR Apache-2.0 |
| `time` | 0.3.55 | MIT OR Apache-2.0 |
| `time-core` | 0.1.9 | MIT OR Apache-2.0 |
| `time-macros` | 0.2.32 | MIT OR Apache-2.0 |
| `tinystr` | 0.8.5 | Unicode-3.0 |
| `tinyvec` | 1.13.3 | Zlib OR Apache-2.0 OR MIT |
| `tokio` | 1.54.2 | MIT |
| `tokio-macros` | 2.7.2 | MIT |
| `tokio-rustls` | 0.26.6 | MIT OR Apache-2.0 |
| `tower` | 0.5.3 | MIT |
| `tower-http` | 0.6.11 | MIT |
| `tower-layer` | 0.3.3 | MIT |
| `tower-service` | 0.3.3 | MIT |
| `tracing` | 0.1.45 | MIT |
| `tracing-attributes` | 0.1.32 | MIT |
| `tracing-core` | 0.1.37 | MIT |
| `try-lock` | 0.2.5 | MIT |
| `typenum` | 1.20.1 | MIT OR Apache-2.0 |
| `uiautomation` | 0.26.0 | Apache-2.0 |
| `uiautomation_derive` | 0.7.11 | Apache-2.0 |
| `unicode-ident` | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `unicode-width` | 0.2.3 | MIT OR Apache-2.0 |
| `unicode-xid` | 0.2.6 | MIT OR Apache-2.0 |
| `untrusted` | 0.9.0 | ISC |
| `ureq` | 3.6.0 | MIT OR Apache-2.0 |
| `ureq-proto` | 0.7.2 | MIT OR Apache-2.0 |
| `url` | 2.5.9 | MIT OR Apache-2.0 |
| `utf8-zero` | 0.8.1 | MIT OR Apache-2.0 |
| `utf8_iter` | 1.1.0 | Apache-2.0 OR MIT |
| `utf8parse` | 0.2.2 | Apache-2.0 OR MIT |
| `utf_types` | 1.0.0 | Apache-2.0 OR MIT |
| `uuid` | 1.29.3 | Apache-2.0 OR MIT |
| `vcpkg` | 0.2.15 | MIT/Apache-2.0 |
| `version_check` | 0.9.5 | MIT/Apache-2.0 |
| `want` | 0.3.2 | MIT |
| `wasi` | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `wasm-bindgen` | 0.2.130 | MIT OR Apache-2.0 |
| `wasm-bindgen-futures` | 0.4.80 | MIT OR Apache-2.0 |
| `wasm-bindgen-macro` | 0.2.130 | MIT OR Apache-2.0 |
| `wasm-bindgen-macro-support` | 0.2.130 | MIT OR Apache-2.0 |
| `wasm-bindgen-shared` | 0.2.130 | MIT OR Apache-2.0 |
| `wasm-encoder` | 0.236.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `wasm-encoder` | 0.264.0 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `wasmparser` | 0.236.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `wasmparser` | 0.264.0 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `wasmprinter` | 0.236.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `wasmtime` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-environ` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-asm-macros` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-component-macro` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-component-util` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-cranelift` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-fiber` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-jit-debug` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-jit-icache-coherence` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-math` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-slab` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-unwinder` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-versioned-export-macros` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-winch` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-wit-bindgen` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-wasi` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-wasi-io` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wast` | 264.0.0 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `wast` | 35.0.2 | Apache-2.0 WITH LLVM-exception |
| `wat` | 1.264.0 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `web-sys` | 0.3.107 | MIT OR Apache-2.0 |
| `web-time` | 1.1.0 | MIT OR Apache-2.0 |
| `webpki-root-certs` | 1.0.12 | CDLA-Permissive-2.0 |
| `webpki-roots` | 1.0.12 | CDLA-Permissive-2.0 |
| `wiggle` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wiggle-generate` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `wiggle-macro` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `winapi-util` | 0.1.11 | Unlicense OR MIT |
| `winch-codegen` | 36.0.25 | Apache-2.0 WITH LLVM-exception |
| `windows` | 0.101.0 | MIT OR Apache-2.0 |
| `windows` | 0.61.3 | MIT OR Apache-2.0 |
| `windows-collections` | 0.101.0 | MIT OR Apache-2.0 |
| `windows-collections` | 0.2.0 | MIT OR Apache-2.0 |
| `windows-core` | 0.101.0 | MIT OR Apache-2.0 |
| `windows-core` | 0.61.2 | MIT OR Apache-2.0 |
| `windows-core` | 0.62.2 | MIT OR Apache-2.0 |
| `windows-future` | 0.101.0 | MIT OR Apache-2.0 |
| `windows-future` | 0.2.1 | MIT OR Apache-2.0 |
| `windows-implement` | 0.101.0 | MIT OR Apache-2.0 |
| `windows-implement` | 0.60.2 | MIT OR Apache-2.0 |
| `windows-interface` | 0.101.0 | MIT OR Apache-2.0 |
| `windows-interface` | 0.59.3 | MIT OR Apache-2.0 |
| `windows-link` | 0.1.3 | MIT OR Apache-2.0 |
| `windows-link` | 0.101.0 | MIT OR Apache-2.0 |
| `windows-link` | 0.2.1 | MIT OR Apache-2.0 |
| `windows-numerics` | 0.101.0 | MIT OR Apache-2.0 |
| `windows-numerics` | 0.2.0 | MIT OR Apache-2.0 |
| `windows-reference` | 0.101.0 | MIT OR Apache-2.0 |
| `windows-result` | 0.101.0 | MIT OR Apache-2.0 |
| `windows-result` | 0.3.4 | MIT OR Apache-2.0 |
| `windows-result` | 0.4.1 | MIT OR Apache-2.0 |
| `windows-strings` | 0.101.0 | MIT OR Apache-2.0 |
| `windows-strings` | 0.4.2 | MIT OR Apache-2.0 |
| `windows-strings` | 0.5.1 | MIT OR Apache-2.0 |
| `windows-sys` | 0.52.0 | MIT OR Apache-2.0 |
| `windows-sys` | 0.60.2 | MIT OR Apache-2.0 |
| `windows-sys` | 0.61.2 | MIT OR Apache-2.0 |
| `windows-targets` | 0.52.6 | MIT OR Apache-2.0 |
| `windows-targets` | 0.53.5 | MIT OR Apache-2.0 |
| `windows-threading` | 0.1.0 | MIT OR Apache-2.0 |
| `windows-threading` | 0.101.0 | MIT OR Apache-2.0 |
| `windows-time` | 0.101.0 | MIT OR Apache-2.0 |
| `windows_aarch64_gnullvm` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_aarch64_gnullvm` | 0.53.1 | MIT OR Apache-2.0 |
| `windows_aarch64_msvc` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_aarch64_msvc` | 0.53.1 | MIT OR Apache-2.0 |
| `windows_i686_gnu` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_i686_gnu` | 0.53.1 | MIT OR Apache-2.0 |
| `windows_i686_gnullvm` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_i686_gnullvm` | 0.53.1 | MIT OR Apache-2.0 |
| `windows_i686_msvc` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_i686_msvc` | 0.53.1 | MIT OR Apache-2.0 |
| `windows_x86_64_gnu` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_x86_64_gnu` | 0.53.1 | MIT OR Apache-2.0 |
| `windows_x86_64_gnullvm` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_x86_64_gnullvm` | 0.53.1 | MIT OR Apache-2.0 |
| `windows_x86_64_msvc` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_x86_64_msvc` | 0.53.1 | MIT OR Apache-2.0 |
| `winx` | 0.36.5 | Apache-2.0 WITH LLVM-exception |
| `wit-parser` | 0.236.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `witx` | 0.9.1 | Apache-2.0 |
| `wnaf` | 0.14.1 | Apache-2.0 OR MIT |
| `writeable` | 0.6.4 | Unicode-3.0 |
| `x509-parser` | 0.18.1 | MIT OR Apache-2.0 |
| `yasna` | 0.6.0 | MIT OR Apache-2.0 |
| `yoke` | 0.8.4 | Unicode-3.0 |
| `yoke-derive` | 0.8.4 | Unicode-3.0 |
| `zerocopy` | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zerocopy-derive` | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zerofrom` | 0.1.8 | Unicode-3.0 |
| `zerofrom-derive` | 0.1.8 | Unicode-3.0 |
| `zeroize` | 1.9.2 | Apache-2.0 OR MIT |
| `zerotrie` | 0.2.5 | Unicode-3.0 |
| `zerovec` | 0.11.9 | Unicode-3.0 |
| `zerovec-derive` | 0.11.7 | Unicode-3.0 |
| `zmij` | 1.0.23 | MIT |

## Appendix B — QAT workspace crates (29)

All 32 declare `Apache-2.0` in `cargo metadata`. This declaration does not
cover the GPL-2.0-only BPF C source/generated eBPF source described in
section 7; the Rust host/compiler remains Apache-2.0.

| Workspace package | Version | Declared licence |
| --- | --- | --- |
| `qat-aat-verify` | 2.6.0 | Apache-2.0 |
| `qat-aegis` | 2.6.0 | Apache-2.0 |
| `qat-brain` | 2.6.0 | Apache-2.0 |
| `qat-cli` | 2.6.0 | Apache-2.0 |
| `qat-core` | 2.6.0 | Apache-2.0 |
| `qat-cybernetics` | 2.6.0 | Apache-2.0 |
| `qat-evidence-verify` | 2.6.0 | Apache-2.0 |
| `qat-exec` | 2.6.0 | Apache-2.0 |
| `qat-ffi` | 2.6.0 | Apache-2.0 |
| `qat-flow` | 2.6.0 | Apache-2.0 |
| `qat-forge` | 2.6.0 | Apache-2.0 |
| `qat-hud` | 2.6.0 | Apache-2.0 |
| `qat-immunity` | 2.6.0 | Apache-2.0 |
| `qat-immunity-core` | 2.6.0 | Apache-2.0 |
| `qat-ledger` | 2.6.0 | Apache-2.0 |
| `qat-mesh` | 2.6.0 | Apache-2.0 |
| `qat-oracle` | 2.6.0 | Apache-2.0 |
| `qat-probe` | 2.6.0 | Apache-2.0 |
| `qat-quorum` | 2.6.0 | Apache-2.0 |
| `qat-re` | 2.6.0 | Apache-2.0 |
| `qat-ring0` | 2.6.0 | Apache-2.0 |
| `qat-ring0-ebpf` | 2.6.0 | Apache-2.0 |
| `qat-router` | 2.6.0 | Apache-2.0 |
| `qat-rsi` | 2.6.0 | Apache-2.0 |
| `qat-sandbox` | 2.6.0 | Apache-2.0 |
| `qat-scitt-air-verify` | 2.6.0 | Apache-2.0 |
| `qat-scope` | 2.6.0 | Apache-2.0 |
| `qat-strike` | 2.6.0 | Apache-2.0 |
| `qat-tracekit-verify` | 2.6.0 | Apache-2.0 |
| `qat-verify-wasm` | 2.6.0 | Apache-2.0 |
| `qat-witness` | 2.6.0 | Apache-2.0 |
| `qat-zk` | 2.6.0 | Apache-2.0 |

## Appendix C — Dart/Flutter packages (43)

Source: `app/pubspec.lock`, snapshot 2026-12-20. Licence classification was
read from the matching `LICENSE` in the local pub cache (hosted packages),
the Flutter SDK `LICENSE` (SDK packages), or QAT's own manifest (the path
package `qat_ffi`). "hosted" means pub.dev. 43 entries = 36 hosted + 6 SDK +
1 path.

| Package | Version | Lock dependency | Source | Licence classification |
| --- | --- | --- | --- | --- |
| `args` | 2.7.0 | transitive | hosted | BSD-3-Clause |
| `async` | 2.13.1 | transitive | hosted | BSD-3-Clause |
| `boolean_selector` | 2.1.2 | transitive | hosted | BSD-3-Clause |
| `build_cli_annotations` | 2.1.1 | transitive | hosted | MIT |
| `characters` | 1.4.1 | transitive | hosted | BSD-3-Clause |
| `clock` | 1.1.3 | transitive | hosted | Apache-2.0 |
| `collection` | 1.19.1 | transitive | hosted | BSD-3-Clause |
| `cupertino_icons` | 1.0.9 | direct | hosted | MIT |
| `fake_async` | 1.3.3 | transitive | hosted | Apache-2.0 |
| `file` | 7.0.1 | transitive | hosted | BSD-3-Clause |
| `flutter` | 0.0.0 | direct | sdk | BSD-3-Clause (Flutter SDK) |
| `flutter_driver` | 0.0.0 | transitive | sdk | BSD-3-Clause (Flutter SDK) |
| `flutter_lints` | 6.0.0 | direct | hosted | BSD-3-Clause |
| `flutter_rust_bridge` | 2.13.0 | direct | hosted | MIT |
| `flutter_test` | 0.0.0 | direct | sdk | BSD-3-Clause (Flutter SDK) |
| `fuchsia_remote_debug_protocol` | 0.0.0 | transitive | sdk | BSD-3-Clause (Flutter SDK) |
| `integration_test` | 0.0.0 | direct | sdk | BSD-3-Clause (Flutter SDK) |
| `leak_tracker` | 11.0.2 | transitive | hosted | BSD-3-Clause |
| `leak_tracker_flutter_testing` | 3.0.10 | transitive | hosted | BSD-3-Clause |
| `leak_tracker_testing` | 3.0.2 | transitive | hosted | BSD-3-Clause |
| `lints` | 6.1.0 | transitive | hosted | BSD-3-Clause |
| `listen` | 1.0.1 | transitive | hosted | BSD-3-Clause |
| `logging` | 1.3.0 | transitive | hosted | BSD-3-Clause |
| `matcher` | 0.12.20 | transitive | hosted | BSD-3-Clause |
| `material_color_utilities` | 0.13.0 | transitive | hosted | Apache-2.0 |
| `meta` | 1.19.0 | transitive | hosted | BSD-3-Clause |
| `path` | 1.9.1 | transitive | hosted | BSD-3-Clause |
| `platform` | 3.2.0 | transitive | hosted | BSD-3-Clause |
| `plugin_platform_interface` | 2.1.8 | transitive | hosted | BSD-3-Clause |
| `process` | 5.0.6 | transitive | hosted | BSD-3-Clause |
| `qat_ffi` | 0.0.1 | direct | path | Apache-2.0 (QAT original) |
| `sky_engine` | 0.0.0 | transitive | sdk | BSD-3-Clause (Flutter SDK) |
| `source_span` | 1.10.2 | transitive | hosted | BSD-3-Clause |
| `stack_trace` | 1.12.2 | transitive | hosted | BSD-3-Clause |
| `stream_channel` | 2.1.4 | transitive | hosted | BSD-3-Clause |
| `string_scanner` | 1.4.1 | transitive | hosted | BSD-3-Clause |
| `sync_http` | 0.3.2 | transitive | hosted | BSD-3-Clause |
| `term_glyph` | 1.2.2 | transitive | hosted | BSD-3-Clause |
| `test_api` | 0.7.14 | transitive | hosted | BSD-3-Clause |
| `vector_math` | 2.4.3 | transitive | hosted | BSD-3-Clause |
| `vm_service` | 15.4.0 | transitive | hosted | BSD-3-Clause |
| `web` | 1.1.2 | transitive | hosted | BSD-3-Clause |
| `webdriver` | 3.2.0 | transitive | hosted | Apache-2.0 |
