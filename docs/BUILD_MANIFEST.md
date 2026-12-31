# QAT v1.0.0 — Final Build Manifest

**Generated:** 2026-12-20T15:18:32.0693267Z  
**Source commit:** `b07d5b589b379caac86da6e4a7c0b4a18dbf7dd4` (worktree dirty at manifest: False)  
**Host:** Microsoft Windows 11 Pro for Workstations Insider Preview · Intel(R) Core(TM) Ultra 9 285H · 31.4 GB RAM  
**Generated JSON (local build-host manifest, not tracked):** `.state/FINAL_BUILD_MANIFEST.json`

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
| CycloneDX 1.5 Rust-workspace SBOM | `sbom/qat-1.0.0.cdx.json` | 483036 | `c1427376b0105ad9b8f8823df1d15b7421c73e90bf52d65a4441efd01e15fabc` |
| HUD THE RELIEF golden (1440x900) | `docs/assets/hud/home-1440x900.png` | 829983 | `2e888e8979b36a906a23761a88fb07d8a1e410c3bb07f21f5b3e5b954b232736` |
| HUD THE RELIEF golden (1920x1080) | `docs/assets/hud/home-1920x1080.png` | 1131894 | `26ce9a926e5ba3048d86781ec2466c4e8e26c468fe3abd1670f09e2aa4441e99` |
| DPI-aware live HUD window capture | `docs/assets/hud/live-capture.png` | 1146093 | `42cf17d946cc1ba31dbea45de3902c98a2d4e64920b54cd88950d014f41fbf6b` |
| HUD 15-second golden-state reel | `docs/assets/hud/qat-relief-15s.mp4` | 575592 | `6cae6d8325866eeadab6a9e5f15e87d84b8a44905dff672104d7358b71933868` |
| README | `README.md` | 26573 | `98624990434e233bc26f515c7b5455c63f5037a9c8758e6fc64d639141f62279` |
| licence | `LICENSE` | 12084 | `60b3168888e9e81da7851d22aa1af4e11f1321558239b75571ce94841f7ef0c9` |
| notice | `NOTICE` | 6505 | `82c5e8ba62192ab839bd700fb28c79149df4179437280b96b55848600bb502f0` |
| credits | `CREDITS.md` | 17366 | `42e9183396a65b6e47701a55ee923998626772a10198c5a93e6e5b8336c2e077` |
| third-party notices | `THIRD_PARTY_NOTICES.md` | 45078 | `e833996dafd6615adfba9f322f3f69c18d5d41d59cc4ea28a199efd51fd757dc` |
| QAT Bench v0 raw summary | `bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/summary.json` | 24254 | `1e119eb85be33a1ab2d037af4dc63032aaeb7cb73139cdf9357d4f6e097064be` |
| QAT Bench v0 evidence hashes | `bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/SHA256SUMS` | 16889 | `c8bffcac1f12deb9118123077b4bfcf8a7b37f5acde65ec2ed9f2f6c82b08067` |

> **Note on the two QAT Bench rows.** This table is the v1.0.0 record taken on the
> Windows build host, where the run's text files had CRLF line endings. The run is
> committed with canonical LF line endings (`.gitattributes`), so the values to
> check against the repository are the table rows above: `summary.json` — 24254
> bytes, SHA-256 `1e119eb85be33a1ab2d037af4dc63032aaeb7cb73139cdf9357d4f6e097064be`
> (the value `claims/CLAIMS.json` cites); `SHA256SUMS` — 16889 bytes, SHA-256
> `c8bffcac1f12deb9118123077b4bfcf8a7b37f5acde65ec2ed9f2f6c82b08067`. The
> `SHA256SUMS` first committed for this run listed CRLF digests of six files.
> Those digests were regenerated from the LF files, and regenerated again after
> the recorded host paths and host name were replaced.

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
- Source map: local build-host file `.state/SOURCE_MAP.json` (not tracked)

## Evidence logs

| Log | Bytes | SHA-256 |
|---|---:|---|
| `.state/evidence/wave1-workspace-check.log` | 3938 | `705512214d13a9b548f533523c9c26101db26a546db84b87fe3a22f04dbe39fc` |
| `.state/evidence/wave2-workspace-tests.log` | 51269 | `cf8bd6ef886d919046b4379bb6a14e28d9c76bd5f881897ecca811509c34e4ef` |
| `.state/evidence/wave3-rsi-tests.log` | 6211 | `ab40b87d07754a70f00a624cfd6db7e286af04bfb92f9ea99ac3c4018cc3c3da` |
| `.state/evidence/wave4-flutter-analyze.log` | 98 | `49fc3fefbbf0eafd9e99968fdb181a857aad61897cdbedd0c72e38ec05f53796` |
| `.state/evidence/wave4-flutter-tests.log` | 9652 | `51da58ac0ce5ffd3d232ec72ab77e262e890f1f6607a29c5cc3eb18badb42510` |
| `.state/evidence/final-flutter-release-build.log` | 126 | `11a74ad62b8ac36f091cebb1c9dede294186b97563ef117630d9ffeadb3f75ec` |
| `.state/evidence/final-release-cli-build.log` | 2768 | `593ad9369b2f51b667edb3105c3d603d7d5c3143eb79677a925bf583795c222b` |
| `.state/evidence/smoke-ffi-engine.log` | 750 | `e2385075776ab8c34311c3d00446cc42d79bf170181e3fd21ef2de4019d6dbe3` |
| `.state/evidence/cargo-audit.log` | 541 | `89ea6e9bfde77b6519eeb51d65d6464fd08121b8892ff324e2672e71e6a9d453` |
| `.state/evidence/wave2-pytest-first.log` | 81 | `bfce81a920a305e888c2d21f12eb35beb7c515e88d5d692d6df4756a46f89a0e` |
| `.state/evidence/final-smoke-headless.log` | 818 | `53aa6990f792b55cda8c6e1c82b18edd95f5e8e4416b3778e4aa8880bea0470f` |
| `.state/evidence/final-flutter-analyze.log` | 424 | `363a473680966b0994fdf51ef95623f0147b76c7c7c04f8720c73553023c2439` |
| `.state/evidence/final-flutter-tests.log` | 11829 | `5157aa6fdad454bbc3cdf0fb536150f8b72425d99416003a0fabec627f11a8be` |
| `.state/evidence/final-smoke.log` | 1007 | `e710e2cb17aefdaacac5f8511a3fa967a0fa2cf5a42b4d4b8971d4801d960b04` |
| `.state/evidence/final-smoke-summary.json` | 1931 | `ea896d221b320e30bdc39d15daa5b99c5fce624045c05e9e61cfeff0a7a38bed` |
| `.state/evidence/final-hud-window.png` | 1146093 | `42cf17d946cc1ba31dbea45de3902c98a2d4e64920b54cd88950d014f41fbf6b` |
| `.state/evidence/final-package-release.log` | 8912 | `dc00ab2ae1eff0a3d85c6d7a12b6cb724c73e52aa039cd3264fc9b478552c4cd` |

