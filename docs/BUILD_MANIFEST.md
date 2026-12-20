# QAT v1.0.0 — Final Build Manifest

**Generated:** 2026-12-20T15:18:32.0693267Z  
**Source commit:** `b07d5b589b379caac86da6e4a7c0b4a18dbf7dd4` (worktree dirty at manifest: False)  
**Host:** Microsoft Windows 11 Pro for Workstations Insider Preview · Intel(R) Core(TM) Ultra 9 285H · 31.4 GB RAM  
**Generated JSON (authoritative):** `.state/FINAL_BUILD_MANIFEST.json`

## Artifacts (exact paths and SHA-256)

| Role | Path | Bytes | SHA-256 |
|---|---|---:|---|
| CLI release binary | `target/release/qat.exe` | 27595264 | `ccb602368bcc4b20c623170a8f65311414c8bef67e80124d37d6e3b6edc05694` |
| Flutter Windows runner | `app/build/windows/x64/runner/Release/qat.exe` | 91136 | `c584847f5fb553625274395be2228d115e3953fa95186bea8a304df0147a2bb1` |
| Flutter Rust/FFI core cdylib | `app/build/windows/x64/runner/Release/qat_core.dll` | 43873280 | `f8b90eed9e973afed947db623bd406a01aefb3cb20a7dc2b01c309a5b4912eb0` |
| Flutter engine | `app/build/windows/x64/runner/Release/flutter_windows.dll` | 21333504 | `a2cd07644fa514c515d690731c7e83cc754706c5891b0c8c84bfb738918d2f89` |
| Flutter AOT app | `app/build/windows/x64/runner/Release/data/app.so` | 6030296 | `5e0b5a79a310e18941b6422a8e01a6c6f05d44e11b727c493a2ea30d9180462f` |
| compiled shader asset | `app/build/windows/x64/runner/Release/data/flutter_assets/shaders/qat_atmosphere.frag` | 27264 | `d79675af85f301a00995c4938d961dfe56f51d23f1a9b883e9ca24e9b672e830` |
| bundled Apache-2.0 zword v0.2.3 external binary | `tools/zword.exe` | 43342336 | `b6b1582389e1e6fb6904d81368ebaaeb475288f20e1cc71df843b603d30854e0` |
| zword licence | `tools/zword.LICENSE` | 11358 | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| Windows portable release archive | `dist/qat-v1.0.0-windows-x64.zip` | 66824465 | `cd621af3315694b2af5acf9a00e4a18c4177417779bd934cb3a9aab252d72f3d` |
| Inno Setup Windows installer | `dist/qat-v1.0.0-windows-x64-setup.exe` | 42783771 | `32aac497cf02d009afd0f55f44de5bddb9355cf8933489a2b7fea099abcd3171` |
| release checksum list | `dist/SHA256SUMS.txt` | 192 | `2f29868a74d6c33a8e1ad7f995649373e64bc8bc52acbc2dd8348b26f92409b8` |
| staged release manifest | `dist/qat/manifest.json` | 7780 | `0783bcf8d7e9b63c0542e3cf4326b49f00618d4df0ebbb9255d7b5081347c21f` |
| CycloneDX 1.5 Rust-workspace SBOM | `sbom/qat-1.0.0.cdx.json` | 497570 | `2c6fcd81d7fb225d867e64fc2eb812cab052401ce930c259f3f7f766bf6bf371` |
| HUD THE RELIEF golden (1440x900) | `docs/assets/hud/home-1440x900.png` | 829983 | `2e888e8979b36a906a23761a88fb07d8a1e410c3bb07f21f5b3e5b954b232736` |
| HUD THE RELIEF golden (1920x1080) | `docs/assets/hud/home-1920x1080.png` | 1131894 | `26ce9a926e5ba3048d86781ec2466c4e8e26c468fe3abd1670f09e2aa4441e99` |
| DPI-aware live HUD window capture | `docs/assets/hud/live-capture.png` | 1146093 | `42cf17d946cc1ba31dbea45de3902c98a2d4e64920b54cd88950d014f41fbf6b` |
| HUD 15-second golden-state reel | `docs/assets/hud/qat-relief-15s.mp4` | 575592 | `6cae6d8325866eeadab6a9e5f15e87d84b8a44905dff672104d7358b71933868` |
| README | `README.md` | 26573 | `98624990434e233bc26f515c7b5455c63f5037a9c8758e6fc64d639141f62279` |
| licence | `LICENSE` | 12084 | `60b3168888e9e81da7851d22aa1af4e11f1321558239b75571ce94841f7ef0c9` |
| notice | `NOTICE` | 6505 | `82c5e8ba62192ab839bd700fb28c79149df4179437280b96b55848600bb502f0` |
| credits | `CREDITS.md` | 17365 | `ba180a3c206f31d4e4a880075f862e110e0fad1607d329d5da268db6ee4ee347` |
| third-party notices | `THIRD_PARTY_NOTICES.md` | 45078 | `e833996dafd6615adfba9f322f3f69c18d5d41d59cc4ea28a199efd51fd757dc` |
| QAT Bench v0 raw summary | `bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/summary.json` | 25049 | `4b9a01db0cde3ab5562d46012305267a9edd72e7cf9cf22ffacb2669b01f9b87` |
| QAT Bench v0 evidence hashes | `bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/SHA256SUMS` | 16889 | `b831791af26328203915f55d7792a4b0cb64ef12a62e0f7e940ea11890511666` |

> **Note on the two QAT Bench rows.** This table is the v1.0.0 record taken on the
> Windows build host, where the run's text files had CRLF line endings. The run is
> committed with canonical LF line endings (`.gitattributes`), so the values to
> check against the repository are: `summary.json` — 24256 bytes, SHA-256
> `5ec566593b081dceac27d63654233bdac2f1be36759bef8b263dab62799cad2b` (the value
> `claims/CLAIMS.json` cites); `SHA256SUMS` — 16889 bytes, SHA-256
> `943309df7ab4803faa1977c31d20084238dbde8969b51e0f59233d7482376118`. The
> `SHA256SUMS` recorded above still listed the CRLF digests of six files and did
> not verify against the committed tree; it was regenerated from the LF files.

## Verification state

- `cargo check --workspace` exit 0 — `.state/evidence/wave1-workspace-check.log`
- `cargo test --workspace` exit 0: **492 passed, 0 failed** — `.state/evidence/wave2-workspace-tests.log`
- `cargo audit` exit 0 (no RustSec vulnerabilities; chrono unmaintained warning) — `.state/evidence/cargo-audit.log`
- QAT Bench v0: **4/12 registered tasks measured, 20/20 trials passed** (QB-01..04); 7 not_run; QB-07 BLOCKED (no WSL2) — `bench/results/qat-bench-v0/`
- Flutter: analyze clean, widget tests green, Windows release built; qat.exe process verified alive with qat_core.dll loaded.
- Live qat-rsi pipeline: real cargo build wasm32-wasip2, sandbox tests, hot-mount, hot-swap, signed skill — `.state/evidence/wave3-rsi-tests.log`
- Final smoke: `.state/smoke/final/smoke-summary.json` (all_ok=True)
- **Linux / Ring-0: UNVERIFIED** — WSL2 is not installed; eBPF is cfg-gated and no BPF object was built, loaded or attached.

## SOURCE_MAP coverage

- Repositories mapped: **23 / 23**
- Integrated (clean-room design or external Apache-2.0 binary): **22**
- Reference-only, no code: **1** (aegis-core-main, PolyForm-NC)
- Authoritative: `.state/SOURCE_MAP.json`

## Evidence logs

| Log | Bytes | SHA-256 |
|---|---:|---|
| `.state/evidence/wave1-workspace-check.log` | 4034 | `4267b9b10bb5697ef789a39732d1aa166b84b197c7b928999c6e80bc4ed79915` |
| `.state/evidence/wave2-workspace-tests.log` | 52244 | `2920077add6c823680960c1714cc1d1001f4960d84fecc8d15a2deba40b5a680` |
| `.state/evidence/wave3-rsi-tests.log` | 6356 | `883b5d6e7fbed16dba2f5375b4ff38a7a31ebbd62b79a868b6c9084594c555d5` |
| `.state/evidence/wave4-flutter-analyze.log` | 98 | `49fc3fefbbf0eafd9e99968fdb181a857aad61897cdbedd0c72e38ec05f53796` |
| `.state/evidence/wave4-flutter-tests.log` | 9653 | `7a903653992174616442c49b2884ece5f49c6c3c02929f835109a273ca4739ea` |
| `.state/evidence/final-flutter-release-build.log` | 126 | `11a74ad62b8ac36f091cebb1c9dede294186b97563ef117630d9ffeadb3f75ec` |
| `.state/evidence/final-release-cli-build.log` | 2851 | `e1885c300ce6500c2f121595bed5de3fd5f6edb47b141335e0eac548e04eef0a` |
| `.state/evidence/smoke-ffi-engine.log` | 750 | `58fc43dc99bc0f73e14f01d576979a4ef26eb8f7427c0af685bd468e6264f78c` |
| `.state/evidence/cargo-audit.log` | 554 | `53cd4a360120f7ef0e58fcaddb05fbf07480507e60e577d20f02903741920fd7` |
| `.state/evidence/wave2-pytest-first.log` | 81 | `bfce81a920a305e888c2d21f12eb35beb7c515e88d5d692d6df4756a46f89a0e` |
| `.state/evidence/final-smoke-headless.log` | 825 | `ecd583e651d9633a692e0e42d56d2a90e59715fd6fe19242108a30223f8969ad` |
| `.state/evidence/final-flutter-analyze.log` | 424 | `363a473680966b0994fdf51ef95623f0147b76c7c7c04f8720c73553023c2439` |
| `.state/evidence/final-flutter-tests.log` | 11830 | `dcff3638aa974a3d3d095ae826edbcf31ed6258e6b34abd5969c727e15372789` |
| `.state/evidence/final-smoke.log` | 1014 | `12156080964cea346124afb5caf7350bf8eff58abae94d144d160654df19b022` |
| `.state/evidence/final-smoke-summary.json` | 1983 | `28ded8ee0d5880e51ee681cf5a903149429e4725627e44efa291013c4c81024b` |
| `.state/evidence/final-hud-window.png` | 1146093 | `42cf17d946cc1ba31dbea45de3902c98a2d4e64920b54cd88950d014f41fbf6b` |
| `.state/evidence/final-package-release.log` | 9017 | `768f0f809522766c6b8c98a7a8910ca3ee9a269643c77b3efd31c8f8883abf17` |

