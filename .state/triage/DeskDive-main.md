# DeskDive-main — HUD triage

**Triaged:** 2026-12-20 (UTC) · **Repo root read:** `raw/DeskDive-main/DeskDive-main/` (nested one level below `SOURCE_MAP.json`'s `raw_path`) · **Verdict:** the strongest Rust reference for QAT's **native desktop engine, HUD overlay, control envelope and safety gate**. It is the closest thing to a whole `qat-hud` backend. **Correction to the HUD brief: DeskDive has no UIA tree.** Its Windows layer is Win32 GDI capture + SendInput/low-level hooks + a `GetGUIThreadInfo` editable heuristic; the only UIA code in this four-repo set is in `open-skydive-main`.

## 1. Purpose

DeskDive v0.4.1 is a single ~10–14 MB Rust binary that gives an agent screen observation, pointer/keyboard control, click-through HUD overlays, natural-language/voice driving, and local safety gates across Linux, macOS and Windows (README:11-13, 39, 101-105). `deskdive mcp` exposes six stdio MCP tools; a resident daemon owns one desktop session under a single-writer claim; a five-role model router (`Speech/Brain/Decide/Motor/Verify`) sits above four desktop backends (`docs/architecture.md:17-41, 49-60`).

## 2. Languages, build, verification

- **Rust, edition 2024, MSRV 1.89**, one binary: `Cargo.toml:1-9`; features `tray` (default) and optional `wayland` (`:11-22`). Dependencies include `tiny-skia` (overlay rasterisation), `tokio`, `serde`, `rmp-serde`, `image`, `windows-sys 0.101` (`:24-68`); release profile LTO/size-optimised (`:82-93`).
- `cargo build --release` / `cargo install --locked --git …` (README:59-61); `cargo test`; 37 `*_suite.rs` integration suites under `tests/` (e.g. `tests/control_suite.rs`, `tests/hud_overlay_suite.rs`, `tests/mcp_suite.rs`, `tests/native_win32_suite.rs`).
- Python helpers only under `engine/` (dexter, vlx grounding); protocols XML for wlr-layer-shell.
- No UI Automation API (`IUIAutomation`) references — only i18n/permission prose. Windows capture is GDI; input is SendInput + `WH_KEYBOARD_LL`/`WH_MOUSE_LL` (`src/desktop/win32.rs:47-75, 256-341`; `src/desktop/win32/input.rs`).

## 3. Top 8 reusable artefacts

### 1. `DesktopBackend` trait + shared geometry/observation types

`src/desktop/mod.rs:116-169` — the public trait: `observe`, `observe_passive`, `apply(observation_id, Primitive, CancellationToken)`, `apply_paced`, `events`, `release_all_inputs`, `capabilities`, `paste_chord`, `list_windows`, `focus_window_by_id`. `:171-404` — the value types: `CaptureRequest`, `Observation` (id, `captured_at`, bounds, `Arc<RgbaImage>`, monitors, active_window, pointer), `ObservationMeta`, `MonitorInfo` (id, bounds, `scale_factor`, primary, work_area, logical_bounds), `WindowInfo`, `Rect` (virtual-desktop physical pixels, i32 origin), `NormPoint` ([0,1] per axis), `PointerState`, `Primitive` (Move/Click/Press/Release/Drag/Scroll/Key/Text), `InputEvent`/`InputKind`, `Capabilities`, `Receipt`, `DesktopError`. Internal driver contract at `src/desktop/driver.rs:47-71`; resolution/execution core at `:172-460`; `DesktopBackend` adapter at `:561-658`.
→ Use this as `qat-engine`'s OS seam almost verbatim. Capabilities are explicit booleans, observations are immutable and ID-addressed, and stale geometry is a typed error (`StaleObservation`).

### 2. `FrameGate` — observation change detection / action verification

`src/frame.rs:5-13` 256×160 row-major luminance `FrameSignature` + digest; `:18-61` `OsDelta`, `RoiComparison`, `FrameDecision { reason, send_frame, dirty_rect, os_delta }`, `FrameReason`, `FrameDelivery`; `:218-295` `mark_sent` promotes only an acknowledged upload to baseline; `observe` compares monitor/bounds/focus/title and computes a dirty rect; `:297-388` `compare_roi` ignores cursor/caret flicker with a vertical-stroke test; `src/desktop/driver.rs:38` 64 MiB frame history budget; `src/control/gate.rs:68-92` uses it for "did the action change the screen?".
→ Pure Rust, no Win32: port first. It is both the capture throttle and the progress/verification primitive for QAT.

### 3. Control request & result protocol (`Envelope`, `Action`, `Update`, `Gate`, `ResultMsg`)

`src/control/mod.rs:127-136` `Envelope { session_id, generation_id, seq, command_id, observation_id, scene_revision }`; `:138-166` `Update` (Begin/Delta/Ready/Block/Cancelled/SceneDelta/SemanticAction); `:168-212` `Action` (Move, Click, Drag, Scroll, Key, Text, Inspect, Wait, Stop, Circle, Box, Arrow, Label, Clear); `:219-269` `ResolvedAction` / `ResolvedStep` (targets pinned in virtual-desktop pixels; no re-query after confirmation); `:271-340` `Gate { Allow, Review{deadline, review_id}, Block(reason) }` and `ResultMsg` with wire statuses `block | planned | applied_unverified | executed | verified | failed | nack`; `:342-389` `Timings`, `Evidence`, `SessionState`, `ControlStatus`.
→ This is the HUD ↔ engine command envelope, the optimistic-concurrency token (`generation_id`, `scene_revision`, `seq`), and the audit record. Port to Rust and mirror as JSON for Flutter.

### 4. Mode lattice, origins, outcomes, blockers

`src/control/mod.rs:40-57` `ExecutionMode` is ordered `Standard < StepConfirm < DryRun < Guide` with `is_stricter_than`; `:59-88` `ActionPacing { Calm, Standard, Fast }`, `CommandOrigin` stamped at ingress (never deserialised from a tool call), `CommandOutcome`; `:109-125` reset outcomes; `:356-366` `SessionState { Ready, Listening, Running, Paused, Editing, Reviewing, Terminated }`; `:481-490` `blocked()` (Paused/Terminated/Editing/Reviewing). `src/control/gate.rs:4-12` only ever raises the mode floor; no model update or client envelope can lower it.
→ Copy the lattice and the stamping rule: the QAT MCP/LLM path must not be able to loosen mode or claim an origin it does not have.

### 5. Daemon IPC v2 — length-prefixed MessagePack, closed request set, SID-locked pipe

`src/daemon/ipc.rs:29-34` `IpcWireRequest { protocol_version, request }`; `:36-109` closed `IpcRequest` set (`Status`, `Prompt`, `Observe`, `ObserveRoi`, `ObserveSince`, `Submit { envelope, update, owner }`, `Pause`, `Resume`, `Stop`, `ResetSession`, `UpdateSettings`, `ReplayHistory`, memory, uplink, record, `Shutdown`); `:111-166` `IpcResponse`; `:176-190` endpoint — Windows `\\.\pipe\deskdive-ipc-{user_sid}` via `src/daemon/ipc/windows.rs`, Unix socket under a 0700 dir; `:256-297` **4-byte big-endian length + `rmp_serde::to_vec_named`**, 1 MiB request / 64 MiB response caps, limit checked before allocation; `:329-384` serve loop (10 s read timeout, protocol-mismatch response); `src/daemon/ipc/windows.rs:18-146` SDDL DACL pinned to the user SID.
→ This should be QAT engine's local control channel. Reuse the envelope/limits; keep a JSON front for Flutter if a Dart msgpack dependency is unwanted.

### 6. Windows native backend + layered HUD/overlay model

`src/desktop/win32.rs:30-341` capabilities probe, `GetDpiForMonitor` scale (`:114-139`), `WDA_EXCLUDEFROMCAPTURE` self-exclusion probe (`:141-173`), low-level hook install (`:47-61`), 15 ms `VK_PACKET` text gap (`:31-32, 317-325`), editable-focus heuristic via `GetGUIThreadInfo`/`GetWindowLongW` (`:181-219`), monitor enum (`:221-245`), GDI capture, pointer, SendInput (`:256-341`). Overlay: `src/overlay/win32.rs:207-260` `WS_EX_LAYERED | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW | WS_EX_TOPMOST`, three surfaces (canvas/pill/panel), `WS_EX_TRANSPARENT` hit-testing toggled for what must receive clicks, `:456+` `Surfaces` impl; `src/overlay/mod.rs:122-258` `HudOptions`, `HudContext`, `HudTarget`, `HudPresentation`, `PreviewGeometry`, `ConfirmPreview`, `HudPhase { Thinking, Locating, Moving, Clicking, Dragging, Scrolling, Typing, Checking }`, `HudCueKind`; `:618-689` `Scene`, `OverlayShape { Circle, Box, Arrow, Label }`, `PillState`, `ReviewAction`, `ReviewDetails`; `src/overlay/hud_snapshot.rs:13-92` retained HUD pixmaps for recording only (never feeds AI/MCP captures).
→ QAT's Windows driver + always-on-top click-through HUD live here; take the `HudCue`/`ConfirmPreview`/`ReviewAction` model for the Flutter confirm UI.

### 7. Safety controller stack — destructive, progress, repeat, physical takeover, local-only confirm

`src/control/gate.rs:1-120`: mode floor, `ProgressGuard` (three actions without screen/focus progress → pause, `INEFFECTIVE_REASON` at `:14-15`), `RepeatGuard` (four identical updates → block, `:94-116`); `:198` `destructive()` label classifier and `:347-384` use on label/intent/target/effect; `src/control/owner.rs:319-338` physical input pauses a pending review; `src/control/owner.rs:382-389` review is admitted only when the local overlay supports confirmation; `docs/architecture.md:53-58` states external MCP/synthetic input cannot approve `Confirm` or ACP permission cards. README:109-115 documents physical takeover, double-Esc stop, local Confirm, HUD exclusion.
→ Port these guards wholesale and keep the rule that only the local HUD can resolve `Review`; expose pause/stop as separate privileged local paths.

### 8. MCP stdio server contract (six tools, strict schemas)

`src/mcp.rs:146-195` JSON-RPC 2.0 framing: `initialize` negotiates `2024-11-05 | 2025-03-26 | 2025-06-18`, `ping`, `tools/list`, `tools/call`; requests without an `id` are dropped so no fire-and-forget mutation can run (`:159-160`). `:197-267` tool schemas: `desktop_observe {monitor_id?, max_size?, roi?, since_observation_id?}`, `desktop_act { envelope?, action?, update? }`, `overlay_annotate { envelope?, base_revision?, shapes }`, `session_status`, `session_resume`, `session_stop`; `additionalProperties:false`; exactly one action key; `Envelope` requires all six fields; points normalised 0..1; `:269-320` strict deserialisation and capture-param validation (explicit null rejected); `:396-560` handlers; `:563+` `SentView` request dedupe.
→ Copy these six tool names/shapes for QAT's desktop MCP surface and the "one action key / observed envelope" discipline. Tool descriptions are also good text for the model contract.

## 4. Runner-ups worth a second look

- `src/control/motion.rs` (~34 KB; 300 ms pre-click calm guard at `:576, 751, 835`) and `src/control/validation.rs`.
- `src/control/owner.rs` (~62 KB state machine; admission/authority/review submodules).
- `src/daemon/server.rs` (35 KB) + `src/daemon/acp.rs` / `src/daemon/uplink.rs` — local ACP agent jobs through the same gate.
- `src/telemetry/ledger.rs`, `src/telemetry/usage.rs` — token/latency ledgers behind `deskdive usage` / `history`.
- `src/models/catalog.rs` + `src/models/routing.rs` — five-role routing and model catalog; not needed for HUD.
- `src/doctor.rs` — `deskdive doctor --json` diagnostics shape.

## 5. Licensing note

- **MIT OR Apache-2.0** (`Cargo.toml:9`; `LICENSE-MIT`, `LICENSE-APACHE`; README:127-131). Pick one for QAT, ship the chosen text plus `NOTICE`.
- `NOTICE` credits design/protocol predecessors (opendyv, open-skydive, freefall, OPENDIVE Apache-2.0 portions only, Steelman-Labs/dexter) and bundled Rust deps; `THIRD_PARTY_LICENSES/` carries their texts and OFL fonts. Keep `NOTICE` intact when copying modules.
- No copyleft in the core Rust crate; the GPL `asr/` helper of OPENDIVE is explicitly excluded per `NOTICE`.

## 6. Integration plan — QAT Flutter HUD + Rust engine

**Take:** `desktop` (types + Win32 only), `frame`, `control` (protocol/gate/validation/motion/owner), `overlay` (model + Win32 + tiny-skia rendering), `daemon/ipc` (+ Windows transport), `mcp` tool definitions. **Drop (bloat / not HUD):** Linux X11/Wayland, macOS, `tui`, `src/i18n/catalog.rs` (210 KB), `models/brain/*`, `cli/connect/uplink`, recording, tray, `engine/`, `src/session.rs` (compiled only on Linux, `src/lib.rs:17-18`), and the bulk of the 40 integration test files.

Proposed crates:

1. `qat-hud-protocol` (serde) — `HudState` (from jarvis), `Envelope`, `Action`, `Update`, `Gate`, `ResultMsg`, `SessionState`, `ControlStatus`, `HudCueKind`, `ConfirmPreview`, `OverlayShape`, `ReviewAction`. This is the single JSON vocabulary shared by Rust and Flutter.
2. `qat-engine` (or `qat-desktop`) — copy the module split: `desktop::{mod, driver, win32, win32/{gdi,input,focus,launcher,plan}}`, `frame`, `control::{mod, gate, validation, motion, owner}`, `overlay::{mod, win32, layout, render}`.
3. `qat-engined` — `daemon/ipc` server over the SID-restricted named pipe; Flutter connects through a JSON `hud.sock`/named-pipe shim that maps 1:1 onto the same `Envelope`/`Submit` messages (MessagePack stays Rust↔Rust).
4. `qat-mcp` — the six tools from `src/mcp.rs:197-267` plus the `overlay_annotate` shapes; external MCP calls are never allowed to resolve `Review`.

Order and acceptance:

1. Port pure types + `FrameGate` (no Win32); add its unit tests from `src/frame.rs` and the `tests/*` expectations; verify with `cargo test`.
2. Port the `DesktopBackend` trait and Win32 backend; smoke on the target Windows host with a real monitor, DPI 100/150 and one mixed-DPI pair.
3. Port `Envelope` + `Gate`/`ResultMsg` + IPC; write a JSON mirror and a Dart codec; round-trip contract test.
4. Port the overlay model and Win32 layered windows; verify `WDA_EXCLUDEFROMCAPTURE` (HUD absent from frames), click-through on the canvas, and clickable confirm card; only local UI may approve.
5. Flutter: adopt jarvis's `JarvisState`/`TaskRun` for the top-level display and DeskDive's `SessionState`/`HudCue`/`ReviewAction` for the engine view; map `awaiting` → a `Reviewing` confirmation card.

**Risks / gaps:** DeskDive is a 398-file, ~40-dependency codebase — copy modules, do not add the crate wholesale. Its Windows code is claimed measured (README:141-149) but this triage is static. Coordinate conventions are **physical virtual-desktop pixels** here; do not mix them with open-skydive's per-display point coordinates or UIA screen-rect values.
