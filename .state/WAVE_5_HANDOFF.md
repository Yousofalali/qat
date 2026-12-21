# WAVE 5 HANDOFF — THE RELIEF, final build, release staging, launch gate

**Completed:** 2026-12-20 ~18:14 +03 (15:14 UTC). **Version:** 1.0.0.

## 1. HUD V2 — THE RELIEF (default home, supersedes crystal and Command Deck)

The default home screen is the **Jordanian coast Subsea-to-Kernel Relief** (`CoreView`):
procedural 3D-projected relief of the Jordan coast/Petra canyons on a `#040507` void, cyan
(nominal), crimson (inferred/alert/blocked) and platinum (observed) execution filaments,
smoked-sapphire typed-C diff plane (left, `D`) and Sijill Merkle-DAG scrubber (right, `S`),
data-bound evidence sheet, bottom tactile rail with event-driven waveform and ESC×2 kill pill,
top-left `QAT | قَطّ` + `AGENT FLIGHT RECORDER // v1.0`, top-right LIVE/UTC/route/scope.
The permanent caption is `STYLISED RELIEF · SCHEMATIC ROUTES` (procedural, not DEM data).

- Gate: `flutter analyze` **No issues found!** · `flutter test` **88 passed / 0 failed**
  (68 prior + 9 new Relief interaction/model + 11 goldens) · `flutter build windows --release`
  **success** (41.2 s; `qat.exe` 91,136 B, `qat_core.dll` 43,873,280 B, `data/app.so` 6,030,296 B).
- Evidence: `.state/evidence/final-flutter-analyze.log`, `final-flutter-tests.log`,
  `final-flutter-release-build.log`.
- Gallery (`docs/assets/hud/`): `home-1440x900.png`, `home-1920x1080.png`, `alert.png`,
  `proof-verified.png`, `replay.png`, `plane-typed-c-diff.png`, `plane-sijill-timetravel.png`,
  `sijill-plane.png`, `typed-c-plane.png`, `evidence-sheet.png`, `boot.png`, `empty.png`,
  `degraded.png`, `live-capture.png`, `qat-relief-15s.mp4` (1440×900, 30 fps, H.264, 15.000 s;
  golden-state reel, not interactive mouse footage).
- Live launch (final smoke, final build): real `qat.exe` pid alive; title
  `QAT | قَطّ — Agent Flight Recorder`; `qat_core.dll` loaded; DPI-aware PrintWindow capture
  **2904×1768** (physical; 175% DPI) saved as `.state/evidence/final-hud-window.png` and
  `docs/assets/hud/live-capture.png`. A non-DPI-aware PrintWindow capture is clipped to
  1659×1010 — that was a capture artifact, not a UI layout bug; the 2904×1768 capture shows
  the entire Relief, rail and telemetry.
- Key handling: `0`/Home → Relief; `1–5` → Command Deck / Topology / Workbench / RSI / Sijill;
  `Ctrl/⌘+K`/`Ctrl+P` palette; `/` command line; `D`/`S` planes; `T` replay toggle; `[`/`]` step;
  `V` verify+seal; `R` replay; `Space` motion; `?` shortcuts. 19 palette actions.
- **Known limitations (do not overclaim):** native Windows titlebar/border is still present —
  only the interior is zero-chrome; no `qat_relief.frag` (uses CustomPainter + 3D projection and
  the existing `qat_atmosphere.frag`); relief is stylised, no bundled DEM/live-cable data; the
  left diff plane shows fixture/golden diffs because the live backend's `workbench.patch` is
  still null (honest baseline/empty state); the 15 s clip is a golden-state reel.

## 2. Security upgrade (after audit)

`wasmtime 36.0.25`, `ed25519-dalek 3.0.0`, `curve25519-dalek 5.1.0`, `rusqlite 0.44.0`,
`libsqlite3-sys 0.41.0`; OS-filled 32-byte Ed25519 seeds. `cargo audit --file Cargo.lock`
**exit 0** with only the `chrono 0.4.46` unmaintained warning (RUSTSEC-2026-0543, no fixed
release). Final Rust/CLI was rebuilt after this bump. `cargo test --workspace` **492 passed,
0 failed**; `cargo fmt --all --check` clean; the CI audit step is blocking.
CycloneDX 1.5 SBOM generated locally: `sbom/qat-1.0.0.cdx.json` (395 components = 15 workspace
+ 380 crates.io; 15 per-crate files + `sbom/SHA256SUMS.txt`; `sbom-cyclonedx.log`).

## 3. Final smoke — 8/8 OK (`scripts/final-smoke.ps1`, release CLI + final HUD)

`.state/evidence/final-smoke.log`, `final-smoke-summary.json` (`all_ok: true`):

1. doctor (ledger valid; route local:ForcedLocal; WSL2 unavailable)
2. scope default-deny → mint → allow localhost → deny outside
3. signed ledger write ×3 → verify (BLAKE3/SHA-256/Ed25519)
4. time-travel prefix → 1 node; head → 3 nodes
5. Sijill proof export (JSON + Markdown) → verify → one-label tamper rejected (exit 1)
6. SQLite signature mutation on sequence 1 → verify exit 1, localised
7. real `qat-rsi` pipeline: `cargo build` wasm32-wasip2 → sandbox → hot-mount → invoke →
   hot-swap → signed skill (`.state/smoke/final/07-rsi-pipeline.log`)
8. Flutter HUD launch: alive, title, `qat_core.dll`, DPI-aware 2904×1768 capture.

## 4. Final artifacts

Authoritative: `.state/FINAL_BUILD_MANIFEST.json`, `docs/BUILD_MANIFEST.md`,
`dist/qat/manifest.json`, `dist/SHA256SUMS.txt`.

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| `target/release/qat.exe` (CLI) | 27,595,776 | `497e72356a7640f8a0faa5b1de02dbc1070b1107b166ccd736aaa3da0ae84082` |
| `app/.../Release/qat.exe` (HUD runner) | 91,136 | `c584847f5fb553625274395be2228d115e3953fa95186bea8a304df0147a2bb1` |
| `app/.../Release/qat_core.dll` | 43,873,280 | `c37ad020bb563bb48757e251af5da811a7a91639c078bc83190da79460f7f973` |
| `app/.../Release/data/app.so` | 6,030,296 | `35689dd59a594fed9f4b44bca1e301e413cd61364ac7928779eec55ead435928` |
| `dist/qat-v1.0.0-windows-x64.zip` | 66,825,016 | `5d5dc7838a35fddb2350bcf52eedd03cecc96c492a54c2f6bb2d07060cf3c61b` |
| `dist/qat-v1.0.0-windows-x64-setup.exe` | 42,775,773 | `cc6003cd5aa369f2e071fa76b903aefd02cbf1657cd6aa558742b67f9a1b96e5` |
| `tools/zword.exe` | 43,342,336 | `b6b1582389e1e6fb6904d81368ebaaeb475288f20e1cc71df843b603d30854e0` |
| `sbom/qat-1.0.0.cdx.json` | 483,036 | `c1427376b0105ad9b8f8823df1d15b7421c73e90bf52d65a4441efd01e15fabc` |

The zip/installer were repackaged at 18:09 after the last HUD rebuild; `dist/qat/qat_core.dll`
matches `app/.../Release/qat_core.dll`. Notice gaps remain 2 (zword's own THIRD-PARTY-NOTICES,
ONNX Runtime ThirdPartyNotices) — documented, not hidden.

## 5. Other gates

- QAT Bench v0: QB-01..04 20/20 trials, 4/12 measured, 7 `not_run`, QB-07 `BLOCKED` (no WSL2);
  `verify`, `lock check`, `claims check` all OK (6 claims, max L1). pytest 54.
- Docs: README (EN+AR, 261+ lines), 280+ relative links 0 broken; claims check with README OK;
  `llms.txt` + `docs/llms-full.txt`; CHANGELOG, ROADMAP, ACADEMY, SPONSORS, GOVERNANCE, CITATION;
  vector logo/hero (7-point Jordanian-inspired star; provenance disclaimer) + raster banner.
- 35+ tracked logs now under `.state/evidence/` (`.gitignore` has `!.state/evidence/*.log`);
  `.state/smoke/` remains ignored (copies of the smoke summary/capture are in evidence).
- SOURCE_MAP: 23 repositories = 22 integrated (clean-room or external Apache-2.0 binary) +
  1 reference-only (`aegis-core-main`, PolyForm-NC). No AGPL/GPL/NC code copied.
- **P1/P2 NOT BUILT in v1.0.0:** `qat arena`, `qat bench --svg`, `qat dispatch --merkle`,
  `qat bunker --export`, Windows native active defence, app-icon rollout; Campaign 3.0
  Decision Core items (`crates/qat-brain`, `qat scan`, `qat proxy --mcp`, `qat guard --diff`,
  `qat bounty --merkle`) — none claimed until built and tested. See `docs/ROADMAP.md`.
- **Linux / Ring-0: UNVERIFIED** (no WSL2); no eBPF object built/loaded/attached.

## 6. Next (launch)

Clean public export via `qatt-orchestrator/tools/public-export.ps1` (uses `git archive HEAD`,
strips `.state/orchestrator/`, `RESUME.md`, checkpoint-loop files; keeps evidence/triage/state
receipts and `.state/evidence` logs), then public repo flip + v1.0.0 release from the clean
export. Do not publish `.state/orchestrator` or `RESUME.md`.
