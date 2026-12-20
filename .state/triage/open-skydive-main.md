# open-skydive-main — HUD triage

**Triaged:** 2026-12-20 (UTC) · **Repo root read:** `raw/open-skydive-main/open-skydive-main/` (nested one level below `SOURCE_MAP.json`'s `raw_path`) · **Verdict:** the **only real UI Automation implementation** in the HUD set, plus the best **background-app isolation** (pid+start-time binding, posted window messages) and a three-valued safety gate. Its own README says the Windows UIA/capture/input code has only been type-checked and has **never run on real Windows** (`clients/windows/README.md:124-133`) — treat it as a strong design with an unverified runtime.

## 1. Purpose

Open Skydive is an open-source, model-agnostic voice-and-screen computer-use agent for macOS, Windows (CLI/task window) and Linux (Rust clients). A Python "brain" plans screenshot→command loops; a native client captures the screen, reads accessibility, and posts input only after a safety gate (`README.md:13, 125-143, 151-160`). Four modes: `dry-run` (default, plans only), `background` (acts on the bound target without moving the pointer), `drive` (real input, needs consent), `guide` (explains/points, never acts) (`clients/core/src/protocol.rs:93-130`).

## 2. Languages, build, verification

- **Python 3.11+ brain:** `pyproject.toml:5-69` (exact pins, `mcp==1.30.0`); `src/openskydive/`; entry `openskydive` CLI. Optional `local-stt`/`voice` extras.
- **Rust workspace** for Windows/Linux clients: edition 2024, rust 1.85, `clients/Cargo.toml:6-23` members `core`, `windows`, `linux`, `desktop`; Windows client uses `windows` crate + `openskydive-client-core`. Build/test via `make test-clients`, `make check-windows`, `cargo test` in `clients/`.
- SwiftUI macOS app in `app/`; JSON Schema contract at `protocol/openskydive-protocol.v1.json` (draft 2020-12, 38 `$defs`, 33 event names, `x-media`, `x-modes`), with Python/Swift/Rust parity tests (`protocol/README.md:25-33`).
- No MCP server in Rust; MCP is the Python brain (`src/openskydive/mcp/__init__.py:115-252`, 17 `openskydive_*` tools).

## 3. Top 8 reusable artefacts

### 1. Wire protocol v1 — envelope, 33 events, 13-byte media header

`protocol/README.md:3-68` — one WebSocket per session at `ws://127.0.0.1:8765/v1/session`; each text frame is `{type, id, session, ts, data}`; unknown fields rejected; dry-run default; guide client-side refuses input. `protocol/openskydive-protocol.v1.json` top-level `x-media` = `>BdI` 13 bytes (`kind:u8`, `ts:f64`, `seq:u32`), kinds 1 `screen_frame` (JPEG), 2 `audio_in` (PCM16 24 kHz mono), 3 `voice_out`. `clients/core/src/protocol.rs:8-159` — event constants (18 client→brain at `:52-71`, 15 brain→client at `:72-88`), `Mode` at `:93-130`, `Envelope` at `:148-159`, `encode` at `:427-436`; payload types `SessionCreate`, `FrameMeta` (`changed_rect`, `region`), `CommandResult(s)`, `InputNack`, `ConfirmReply`, `ClientState`, `AxElement`, `AxElements`, `AxResult` at `:163-301`; brain events `SessionCreated`, `Commands{cmds: Vec<WireCommand>}`, `ConfirmRequest{confirm_id, summary, countdown_s}`, `Say`, `AxQuery`, `TaskUpdated` at `:305-424`.
→ Use as QAT's **external client protocol reference** (event names, `x-media` header, `confirm.request` / `task.updated` / `ax.query` shapes) rather than inventing a second wire. Note it is a WebSocket text/binary protocol, not MCP.

### 2. Windows UI Automation (`WinAx` + pure mapper)

`clients/windows/src/win/ax.rs:55-250` — `CUIAutomation`; **one** `IUIAutomationCacheRequest` with `TreeScope_Subtree` + ControlView, 8 cached properties; `ElementFromHandleBuildCache` per target top-level window (`:190`); pattern handles `Invoke`, `Toggle`, `SelectionItem`, `ExpandCollapse`, `Value`, `LegacyIAccessible`; `impl Accessibility for WinAx` at `:173`. `clients/windows/src/uia.rs:10-51` UIA control-type → role map; `:56-79` cached properties and `MAX_VALUE_CHARS=200`; `:83-90` `reads_value` / `clip_value`; `:93-124` `Patterns`/`UiaElement`; `:133-154` `to_ax` (drops password subtrees, stamps `owner` via pid start time); `:159-168` `frame_rect`; `:173-465` `locate` a live element. `clients/core/src/privacy.rs:189-250` `element_table` (`MAX_ELEMENTS=150`) + `AxNode` (`:172-188`). `clients/core/src/backend.rs:31-46` `AxAction { Press, Focus, Insert }` and `Accessibility` trait.
→ Port to `qat-engine::uia` (Rust). The cache request, password redaction, owner-binding and 150-node cap are exactly what a production QAT UIA layer needs.

### 3. Private-mode target binding and frame guard

`clients/core/src/privacy.rs:16-74` `TargetBinding { pid, start_time }`, `CaptureScope`, `WindowInfo`, `CapturePlan`, `Refusal`; `:85-165` `plan_capture`, `FrameGuard::allow` (latches on a foreign frame, target exit, or pid reuse and then refuses all future frames); `:250-257` `frontmost_for_wire`. `clients/windows/src/winlist.rs:58-160` — UWP `ApplicationFrameHost` owner re-attribution (`:35-77`), `window_infos` (exited processes refused), `paint_order` bottom-first, `first_window` = focus→caret→active→topmost, `find_target` by executable name; `clients/windows/src/frame.rs:82-106` `composite`: black frame with only the target's window pixels.
→ QAT's "observe/act one app only" privacy boundary. The pid+start_time pair (not pid alone) is the important invariant.

### 4. Background-mode posting: no pointer movement, target-only windows

`clients/windows/src/background.rs:1-155` — pure planner `messages(&[PlannedEvent]) -> Vec<Msg>`; `Msg::{Mouse, Wheel, Key, Char, Sleep}`; WM_* constants; refuses modifier shortcuts in background; `key_lparam` / `point_lparam` builders. `clients/windows/src/win/input.rs:84-144` — real execution: mouse point resolves `WindowFromPoint`, must pass `owned_by(h, target)` or returns `off_target_window`; keys go to target's focus window, else caret/active/topmost (`focus_window` at `:60-77`); `PostMessageW` only. UIA patterns (`clients/windows/src/uia.rs` `plan_act`) are the preferred path for `#N` element lines.
→ `qat-engine::input::background`; gives QAT an isolated "background hands" mode without moving the user's pointer, and a fail-closed window ownership check.

### 5. Command-line grammar (shared by Python brain, Swift, Rust)

`clients/core/src/lines.rs:1-125` — the exact grammar and `Line` enum: `move X Y`, `click X Y [left|right|middle] [xN]`, `double`, `drag`, `scroll`, `type "text"`, `press KEY[+KEY]`, `hold`/`release`, `wait MS`, `press #N`, `type #N "text"`, `focus #N`, `open "App"`, `NoInput { say, done, note, task, inspect, point }`; limits `MAX_TYPE_CHARS=2000`, `MAX_WAIT_MS=10000`, `MAX_OPEN_CHARS=200` (`:95-97`); parser `:242-347` tolerates bullets/backticks/`click(10,20)`/aliases (`:231-240`). `src/openskydive/commands.py:45-111` verb sets and aliases; `:153-178` `Command` / `Rejected`; `:521-583` coordinate spaces `PIXELS` vs `NORM1000` (`grid_to_frame`). `src/openskydive/draw.py:43-93` 15 draw shapes + aliases + limits. `src/openskydive/instant.py:1-86` model-free instant English grammar (`Intent`) that becomes ordinary command lines.
→ Adopt as QAT's plan-line grammar (`qat-hud-protocol::line`): one accepted input form, strict structured output, aliases normalised at the edge. Its "instant commands" layer is a cheap low-latency win.

### 6. `SafetyGate` — allow / confirm / deny with risk score plus local floor

`src/openskydive/safety/gate.py:49-129` hard-deny regexes (incl. Windows-specific), always-confirm key combos, safe combos, `CHECK_VERBS`, mutating/pointer/element sets; `:132-148` `Verdict { action: allow|confirm|deny, reason, risk, decision_ms, backend }`; `SafetyGate.__init__` `:150-180` (threshold 0.6, timeout 2.5 s, `dry_run`/live, `confirmations`, `confirm_every_action`); `assess` `:254-279` (rules → risk model → local fallback; a target whose own name says send/submit/delete/pay/credentials always confirms); `check` / `finalize` `:281-307` (confirm in command order, live only; dry-run reports would-ask without posting). `:141-147` normalises coarse 0..1 risk.
→ Port the three-valued `Verdict` and the "risk floor from target names" rule into `qat-engine::safety`. Keep it independent of any LLM decision backend so QAT can run fully local.

### 7. Change gate and frame shaping

`src/openskydive/capture/gate.py:9-67` — `THUMB=(96,60)`, `fit_size`, grayscale thumbnail, `diff_score` = mean absolute difference (0..255), `ChangeGate(threshold=1.5, heartbeat_s=2.0)` returns `(keep, changed, score)`; heartbeat keeps the model from acting on a stale view. `clients/windows/src/frame.rs:14-16` `MAX_WIDTH=1920`; `:109-143` box-filter downscale; `:145-158` 24-bit BGR rows; `:56-69` crop; `:7-12` `Bgra`.
→ Use as the cheap preview/telemetry thumbnail gate; DeskDive's `FrameGate` (256×160 luma + dirty rect + caret filter) is the better **verification** primitive. Do not ship both as competing gates; one (`FrameGate`) for actions, this one only for previews.

### 8. MCP surface + wire-gate dispatch

`src/openskydive/mcp/__init__.py:115-252` — `build()` creates an MCP server with 17 tools: `openskydive_observe`, `run_task`, `task_status`, `tasks`, `act`, `click`, `move_pointer`, `drag`, `type_text`, `press`, `scroll`, `open_app`, `close_app`, `point`, `decide`, `stop`, `set_mode`; a local bridge `call(op, **args)` at `:81-115`. `src/openskydive/server/dispatch.py:17-236` — `target`, `crop_png`, `stale`, `WireGate` (SafetyGate subclass at `:75`), `WireSink` (`:147`), `SessionBrain` (`:236`); `src/openskydive/server/session.py:157+` `Session`. Every typed MCP control routes through the same safety gate and mode checks as `openskydive_act` (README:61-66).
→ QAT MCP should use a single gate for both typed and line APIs; copy the `task_id` + poll (`task_status`/`tasks`) shape for long agent runs, and keep `stop`/`set_mode` as special tools.

## 4. Runner-ups worth a second look

- `clients/core/src/backend.rs:9-95` — `Capture`, `Accessibility`, `Input`, `AppLauncher`, `ProcessProbe`, `Backends` seam (excellent OS-neutral trait layout to compare with DeskDive's `DesktopBackend`).
- `clients/core/src/session.rs:24-583` — client loop: `start`, `capture_once`, `pump`, `on_user_event`, `release_input`, `send_state`.
- `clients/core/src/plan.rs` — planned event algebra (`PlannedEvent`), used by both background and drive paths.
- `src/openskydive/redact.py`, `src/openskydive/privacy.py` — Python-side redaction/data-boundary helpers.
- `src/openskydive/draw.py:532+` — `DrawBudget` and draw feedback ids.
- `protocol/openskydive-protocol.v1.json` `x-draw` (described at `protocol/README.md:17-20`) — on-screen drawing spec (macOS only today; `clients/core/src/lines.rs:18-22` says Windows/Linux not implemented). The referenced `docs/draw.md` is not present in this checkout.

## 5. Licensing note

- **MIT** (`LICENSE:1-22`; `pyproject.toml:10`; `clients/Cargo.toml:14` workspace `license = "MIT"`). Keep **both** copyright notices: Freefall contributors (original work) and Open Skydive contributors (`LICENSE:3-4`).
- No copyleft found in the packages/protocol; Rust deps are pinned with checksums and `clients/deny.toml` allow-lists licenses. Python deps are exactly pinned (`pyproject.toml:19-69`) — if any are vendored, keep their notices.
- The similarly named "OpenAI Skydive" in the README comparison is a different, proprietary product; do not conflate it with this MIT repo.

## 6. Integration plan — QAT Flutter HUD + Rust engine

**Take:** UIA (`clients/windows/src/win/ax.rs`, `clients/windows/src/uia.rs` pure mapping, `AxNode`/`element_table`), private-mode `TargetBinding`/`FrameGuard`/`window_infos`/`paint_order`, background `messages` + `clients/windows/src/win/input.rs` posting, command grammar, safety-gate rules, `ChangeGate` preview logic, and the MCP tool/gate routing pattern. **Drop:** the Python brain/providers/voice pipeline (too large for the HUD engine), the macOS Swift app, Linux/X11/Wayland clients, the full 33-event protocol if QAT already adopts jarvis's event vocabulary (reuse its payload shapes selectively).

1. **`qat-engine::uia`** — port `clients/windows/src/uia.rs` first (pure: role map, `reads_value`, `clip_value`, `frame_rect`, `to_ax`, `locate`), then `clients/windows/src/win/ax.rs` (cache request + `ElementFromHandleBuildCache` + pattern invocation). Acceptance: fixture app in Private mode exposes fields/button; a password field's value never appears in the table; >150 nodes truncates with `truncated=true`.
2. **`qat-engine::isolation`** — `TargetBinding` pid+start_time, `FrameGuard`, window enumeration, UWP owner correction, `paint_order`; refuse frames from any other owner; a reused pid latches closed.
3. **`qat-engine::input::background`** — port `background::messages` and the `clients/windows/src/win/input.rs` `WindowFromPoint`→`owned_by`→`PostMessageW` path; modifier shortcuts return "needs drive".
4. **`qat-engine::safety`** — port `Verdict`/`SafetyGate` semantics (rules, confirm combos, risk floor, `confirm_every_action`, dry-run reporting) and merge with DeskDive's guards. Keep local confirm as the only approver.
5. **`qat-hud-protocol`** — adopt the `AxElement`/`AxElements` field names for the accessibility inspector and `ConfirmRequest` shape for the confirm card; reuse the command grammar as `PlanLine`.
6. **Flutter HUD** — show the optional accessibility table (role/title/rect) and an "App scope: <exe>" chip from `TargetBinding`; map `Mode` to a mode chip: `dry-run` / `background` / `drive` / `guide`.

**Must verify before trusting:** the repo's own README (`clients/windows/README.md:124-133`) states every `src/win/*` module, UIA cache request, posted-message path, SendInput path and hook has only been type-checked and has never run on real Windows. QAT must write and run live UIA/private-mode tests on the target host; until then, treat this code as unproven design. Also align coordinates: open-skydive uses global **points** (per-monitor DPI-aware v2 ⇒ points == physical pixels on Windows, `clients/windows/README.md:102-104`), while DeskDive uses virtual-desktop physical pixels; QAT should pick the latter and convert at the UIA boundary.
