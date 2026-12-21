# WAVE 4 HANDOFF — The single-window tactical HUD

> **Superseded in part by `WAVE_5_HANDOFF.md` (2026-12-20 18:10 +03):** the default home
> screen is now **THE RELIEF** (Jordanian coast subsea-to-kernel relief, zero-chrome interior,
> smoked-sapphire diff/Sijill planes, tactile rail). The five original views remain reachable
> via `1–5`; the window title is `QAT | قَطّ — Agent Flight Recorder`; tests are now 88/88
> with `flutter analyze` clean. Statements below about the old Command Deck as default and
> 68 tests describe the earlier Wave 4 state.

**Gate:** `flutter analyze` → No issues found; `flutter test` → 68/68 passed;
`flutter build windows --release` → success; produces
`app/build/windows/x64/runner/Release/qat.exe` plus `qat_core.dll`.

## Wiring

- Flutter 3.50.3 / Dart 3.14.3; `app/` is a **flutter_rust_bridge 2.13.0** project.
- `app/rust` is package/lib `qat_core` (standalone workspace), depends on workspace `qat-ffi`.
  Cargokit (`app/rust_builder/windows/CMakeLists.txt`) builds it with package name `qat_core`
  so the output DLL is **`qat_core.dll`**; generated Dart loader stem is `qat_core`.
- `app/rust/src/api/qat_api.rs` exposes: `qatInit`, `qatSnapshot`, `qatCommand`, `qatCheckout`,
  `qatExportProof`, `qatAnalyze`, `qatRsiSynthesize`, `qatArmKillSwitch`,
  `qatResetKillSwitch`, `qatPing`.
- `crates/qat-ffi` projects live runtime data: route, stats, scope tokens, topology
  nodes/edges, timeline, evidence integrity, events, workbench, RSI tools/skills, traps
  (observed DecoyNode ledger records), mesh, kill-switch state and doctor. `qatAnalyze` calls
  real `ReEngine::analyze` (zword) and returns hex preview + pseudocode + CFG + call graph;
  `qatRsiSynthesize` runs the real RsiEngine and updates the projection; kill switch uses the
  real WH_KEYBOARD_LL hook.

## Visual / interaction

- Palette: Basalt Obsidian `#090A0F`, Nabataean Sandstone Crimson `#D93829`, Red Sea
  Bioluminescent Cyan `#00F0FF`; custom painters for chamfered plates, hairlines, gauges,
  reactor, command rail and force-directed topology graph; GLSL fragment shader
  `app/shaders/qat_atmosphere.frag` (compiled to `data/flutter_assets/shaders/`).
- Five views in one window: Command Deck (bilingual command input/quick deck, route + scope
  badge, kill switch, voice toggle), Topology + time-travel scrubber (pan/zoom/tap graph,
  checkout), Binary/Forge Workbench (hex, typed-C, CFG, call graph, fuzz/patch panes, analyze
  path input), RSI & Skill Forge monitor (synthesize button, tool/skill cards), Sijill
  Evidence Capsule (observed/inferred counts, integrity, timeline, JSON/Markdown proof export).
- Arabic wordmark `قَطّ` and bilingual labels; window title fixed to Unicode escapes
  `QAT (قَطّ) — Sovereign Autonomous Cybernetics OS` in `app/windows/runner/main.cpp`.
- App uses custom Material-free UI code (Flutter widget primitives only) and no third-party
  UI packages. Tests: `app/test/qat_*_test.dart` (68 total).

## Launch evidence

- Startup smoke (after final title rebuild): `qat.exe` process alive, main window title
  `QAT (قَطّ) — Sovereign Autonomous Cybernetics OS`, module list contains
  `...\Release\qat_core.dll`; hashes recorded in `.state/evidence/final-build-manifest.json`.
- Earlier launch: PID alive after 8 s, memory ~973 MB, `qat_core.dll` loaded, Impeller
  OpenGLES backend; title had mojibake before the UTF-16 escape fix (corrected + rebuilt).
- UI agent final: analyze No issues; 68/68 tests; build 43 s; `qat_core.dll` 43,665,408 bytes.
- Headless HUD backend gate: `cargo test -p qat-hud` (79) + env-gated live desktop 6/6
  (capture, UIA, hook double-Esc).

## Known costs / limits

- `qat_core.dll` is ~43.7 MB because it embeds all engines (wasmtime, ORT, QUIC, UI data).
  First launch working set is ~1 GB; optimize by feature-gating preview engines if desired.
- Shader is a real GLSL asset; if `FragmentProgram.fromAsset` fails at runtime the atmosphere
  painter falls back gracefully.
- No Chromium/UI E2E automation; widget tests + process/module/hash smoke are the evidence.
  A screenshot should be captured on the final launch (see final smoke artifacts).
