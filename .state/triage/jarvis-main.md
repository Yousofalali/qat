# jarvis-main — HUD triage

**Triaged:** 2026-12-20 (UTC) · **Repo root read:** `raw/jarvis-main/jarvis-main/` (archive is nested one level below `SOURCE_MAP.json`'s `raw_path`) · **Verdict:** primary reference for the **Flutter HUD**, the **run / TaskRun state model**, the **run-event → HUD protocol**, and the **voice-sidecar wire**. It is a remote-Linux-VPS dashboard: no Windows APIs, no UIA, no MCP, no Rust.

## 1. Purpose

JARVIS is a Windows desktop client for a Hermes agent on a Linux VPS. It combines a hand-painted Flutter HUD (no Material widgets), SSH `/proc` telemetry, Hermes REST+SSE runs, and an on-device Python voice sidecar (README:44, 66-73, 152-175, 235-268). One command pipeline (`lib/core/jarvis_core.dart`) supports concurrent runs threaded onto one Hermes session. Design rule: every number on screen traces to a real source; a reading that cannot be taken shows a dash (README:53, 191).

## 2. Languages, build, verification

- **Dart / Flutter** (SDK `^3.12.1`, Windows desktop): `pubspec.yaml:19-22, 30-42`; `flutter analyze` + `flutter test` (README:360-378). No Material; every widget is a `CustomPainter` (README:185-191).
- **Python 3.12** voice sidecar: `sidecar/jarvis_voice.py` (~51 KB), `sidecar/requirements.txt`; `python -m unittest discover -s sidecar`; `--probe` / `--selftest` (README:119-127, 345-358).
- Windows packaging: `flutter build windows --release` + Inno Setup `installer/jarvis.iss` (README:380-391).
- Telemetry transport is **SSH to Linux** (`dartssh2`), `dartssh2`/`http` etc. in `pubspec.yaml:37-42`; no Rust, no Win32/UIA/MCP.
- Golden SSE captures: `docs/sse-sample.txt`, `docs/sse-subagent.txt`; probe notes: `docs/hermes-probe.md`.

## 3. Top 8 reusable artefacts

### 1. `JarvisState` + multi-run aggregate — the HUD state vocabulary

`lib/core/jarvis_state.dart:9-64` defines nine values — `idle`, `listening`, `transcribing`, `processing`, `working`, `awaiting`, `success`, `error`, `disconnected` — each with its display word, colour, `isLive`, and `isRunning`; `:1-4` states every visual treatment, voice line and overlay keys off this enum and nothing else. `lib/core/task_run.dart:133-150` defines `aggregateState`: `awaiting` wins over `working` over `processing` over `idle`.
→ Port verbatim as `qat-hud-protocol::HudState` plus `aggregate_state()`; it is the cheapest way to give Flutter, Rust, voice and MCP one shared word.

### 2. `TaskRun` + `AgentEntry` — per-run state, roster, counters

`lib/core/task_run.dart:55-131` (`TaskRun`: command, startedAt, runId, state, reply buffer, `agents`, `question`, `usage`, `toolsStarted/Finished`, `sawEnd`, `settled`, timers). `lib/core/task_run.dart:19-52` (`AgentEntry`: id, label, goal, childSessionId, isPrimary, currentTool, done, finishedAt, elapsed). A task is its own window/roster/transcript; the HUD shows one aggregate word for all of them, but one blocked task still blocks (comments at 69-76, 133-138).
→ `TaskRun` / `AgentEntry` in `qat-hud-protocol`; engine keeps `HashMap<RunId, TaskRun>` and aggregates exactly as above.

### 3. Run-event model + tolerant SSE parser

`lib/data/models/run_event.dart:17-46` enumerates the wire names (`tool.started`, `tool.completed`, `message.delta`, `reasoning.available`, `subagent.start`, `approval.request`, `approval.responded`, `run.completed`, `run.cancelled`, `run.failed`, `run.steered`); `:68-121` `RunEvent` keeps the raw map and typed accessors; `:124-136` `Usage`; `:144-175` `Subagent`; `:182-215` `ApprovalRequest`; `:218-334` `SessionMessage` / `ToolCall` / `ToolResult`. `lib/data/hermes_sse.dart:22-109` is a buffered line parser: every frame is a bare `data:` JSON line whose `event` field carries the name (no SSE `event:`); unknown names and malformed JSON are surfaced via callbacks; partial trailing lines are retained; `flush()` drains EOF.
Wire facts confirmed against captures (README:254-268, 261-267): `tool.completed` has duration/error but **no output**; `subagent.complete` **never fires**; a finished run's SSE stream cannot be reattached; `tool` row content is a JSON string needing a second decode.
→ Rust `RunEvent` enum with `Unknown { name, raw }`, `serde` over `raw`; port the buffered parser as a pure state machine; replay `docs/sse-sample.txt` / `docs/sse-subagent.txt` as golden tests.

### 4. Hermes run-control REST contract

`lib/data/hermes_client.dart:191-311`: `GET /health` (unauthenticated), `GET /v1/capabilities`, `GET /v1/toolsets`, `POST /v1/runs` with body `{model, input}` and optional `X-Hermes-Session-Id` → 202 (`:205-228`), `GET /v1/runs/{id}` (`:230-231`), `POST /v1/runs/{id}/approval` `{choice}` (`:233-248`; choice ∈ once/session/always/deny), `POST .../steer` `{input}` (`:250-266`), `POST .../stop` (`:268-271`), `GET /v1/runs/{id}/events` SSE (`:273-294`), `GET /api/sessions/{id}/messages?limit=500` (`:296-311`). `Bearer` auth at `:118`; 10 s connect timeout and 30 s request deadline at `:95-107, 149-160`; 401 → `HermesAuthFailed`.
→ Implement a QAT `RunGateway` with the same endpoints/field names (the QAT orchestrator can serve this contract); it lets the existing jarvis-style HUD work against the Rust engine without a second UI protocol.

### 5. Telemetry DTOs + one-round-trip `/proc` sampler

`lib/data/models/telemetry.dart:2-116` (`HostInfo`, `CpuSample`, `MemSample`, `DiskSample`, `NetSample`, `Telemetry`, `ProcessRow`). `lib/data/ssh_client.dart:274-307` host facts; `:309-337` one command per tick joined by `@@` (`/proc/stat`, `/proc/meminfo`, `/proc/loadavg`, `/proc/uptime`, `/proc/net/dev`, `df -B1 -P -x tmpfs …`); parsers: CPU delta `:339-371`, `MemAvailable`-based memory `:373-394`, load/uptime `:396-409`, per-interface rx/tx excluding `lo` `:411-439`, disks `:441-453`; top processes via `ps` `:462-483`; tree `find -printf` `:487-539`; cron/systemd schedule `:544-580`.
The first tick honestly returns `net == null` and CPU 0 (no prior window). → `qat-hud-protocol::Telemetry`; implement a local Windows collector plus an optional Linux `/proc` collector behind a feature flag, sharing the same DTOs.

### 6. `TelemetryController` — staleness, backoff, cadences

`lib/core/telemetry_controller.dart:16-108` (`LinkState {connecting, live, stale, down}`, latest sample, 60-sample histories, latency, recent files). `:122-171` starts a 1 Hz stream and a 5 s stale timer; when telemetry stops (`:108`) the HUD dashes and desaturates instead of holding a stale number. `:224-236` retry ladder 1/2/4/8/15 s with 0.8–1.2 jitter. `:129-144` process poll 5 s, schedule 60 s, tree 3 s. `:211-216` ring-buffer history.
→ `qat-engine::link::LinkMonitor` + Flutter `TelemetryController`; make the 5 s stale rule a contract so every gauge honours it.

### 7. Voice-sidecar WebSocket JSON protocol

`lib/data/voice_client.dart:469-496` hand-rolled WebSocket text frames (loopback port chosen by the app); `:498-567` sidecar→app messages `t = ready | level | wake | listening | transcribing | speaking | partial | final | stt_error` with fields (`rms`, `score`, `state`, `text`, `lang`, `lang_prob`, `reason`); `:570-590` app→sidecar `{c: "listen" | "cancel" | "speak", text}`. `sidecar/jarvis_voice.py:1174-1207` `ready_payload()` advertises capabilities (`microphone`, `wake_word`, `speech_to_text`, `speech_device`, `speech_model`, `gpu_available/name/reason`, `cpu_count`, `text_to_speech`, `voices`) and `errors`; `:1209-1226` `on_command` also accepts `mute_wake` and `set_language`; `:1158-1168` one JSON per text frame, unknown commands ignored.
→ Keep the Python sidecar as an optional child process and mirror these event/command enums in `qat-voice`; it is a clean handshake and avoids re-implementing wake-word/STT on day one.

### 8. HUD design system: palette, plate geometry, one global clock, state-driven reactor

`lib/hud/theme/hud_theme.dart:3-25` `HudColors` (cyan/amber/green/red; violet is reserved *only* for `awaiting`; `textDim`, background, panel fill); `:27-67` `HudGeometry` (`hairline`, `chamfer`, panel padding, `platePath` chamfered plate); `:69-152` `HudFonts` + `HudText` (Orbitron / Rajdhani / JetBrains Mono / Noto Sans Arabic fallback); `:154-175` `HudPaint` (hairline, glow, fill). `lib/hud/theme/hud_clock.dart:11-58` exposes **one** Ticker via an InheritedWidget. `lib/hud/widgets/reactor_core.dart:24-80` `ReactorParams.of(state)` turns state into tweenable numbers (core radius/glow, iris, spin, drift, fracture, saturation) rather than switching painters; `lib/hud/widgets/radial_gauge.dart:16-38` treats null percent as a dash and `stale` as desaturated; `lib/hud/widgets/agent_ring.dart:33` `AgentRoster`.
→ Recreate the same palette/constants in `qat_hud/lib/hud/`; copy the single-ticker rule and the `ReactorParams` pattern for QAT's status orb. Do not ship the "JARVIS" name or Marvel-associated artwork (see §5).

## 4. Runner-ups worth a second look

- `lib/core/run_handoff.dart:19-119` — run-id-only handoff persistence for multiple concurrent runs; 6 h stale ceiling.
- `lib/data/models/fs_node.dart:68-134` — `FsSnapshot.diff()` (created/modified/deleted, first reading reports nothing) + `:108-133` newest-first tree ordering.
- `lib/panels/panel_spec.dart:56-185` — fenced `sprite` / `panel` blocks and rectangular normalisation, with instructions for the model.
- `lib/core/connection_cascade.dart:16-238` — six-step self-verifying connection checklist with actionable failure text.
- `lib/core/jarvis_core.dart:955-1066` — event → `TaskRun` state mapping; `:1071-1110` settle/sawEnd logic; `:1133+` reattach from transcript.
- `lib/data/ssh_client.dart:109-164` — containerised-Hermes discovery and `docker exec` key read; only relevant if QAT ever uses a remote Hermes.

## 5. Licensing note

- Source: **Apache License 2.0** (`LICENSE:1-4`; README:418-447, 538-547), with a `NOTICE` file; README:425-426 states no copyleft in the dependency graph. Reuse requires keeping the licence and NOTICE text.
- **Non-commercial caveat on the distributed build:** the bundled openWakeWord `hey_jarvis` model is **CC BY-NC-SA 4.0** (README:428-441). Do not ship it in a commercial QAT product; replace the wake-word model. GPU builds also bundle cuBLAS under the NVIDIA compute EULA (README:443-444).
- **Trademark:** "JARVIS" is a Marvel trademark and the project ships a trademark analysis (README:449-500, `TRADEMARKS.md`). QAT must not reuse the name, logo, or Marvel-associated art.
- Bundled fonts (`assets/fonts/`, wired in `pubspec.yaml:74-90`) are OFL-1.1 per README:426 — keep their notices if copied.

## 6. Integration plan — QAT Flutter HUD + Rust engine

**Adopt (high confidence):** state vocabulary, TaskRun roster, RunEvent + SSE parser + REST contract, telemetry DTOs and staleness rules, HUD theme/geometry/clock/reactor pattern, voice protocol. **Do not take:** SSH-by-default transport, `dartssh2` forwarding, window_manager popup spawning, the JARVIS name/branding, or the NC wake-word model.

1. **`qat-hud-protocol` (new Rust crate, serde):** `HudState`, `TaskRun`, `AgentEntry`, `RunEvent`, `ApprovalRequest`, `Usage`, `Telemetry`/`HostInfo` + `LinkState`. Use snake_case JSON so the same payload goes Flutter ↔ Rust. Contract tests: `aggregate_state` truth table; `RunEvent` round-trip; replay both `docs/sse-*.txt` fixtures.
2. **`qat-engine` run gateway:** implement `RunGateway` with the Hermes REST/SSE surface from `lib/data/hermes_client.dart:191-311`, emitting `RunEvent` into the HUD bus. QAT's orchestrator/re engine can publish the same event names; the HUD stays unchanged.
3. **`qat-engine` telemetry:** local Windows collector first (CPU/mem/net/disk/process from Windows APIs or `sysinfo`), exposing `Telemetry` at 1 Hz. Keep the `/proc` parser as a `remote-linux` module for future nodes. Implement `LinkState` + 5 s stale + backoff exactly.
4. **Flutter app (`apps/qat_hud`):** copy `hud_theme.dart` constants, `HudClock`, `ReactorParams`, `RadialGauge` dash/stale rule, `QuestionPrompt` (approval choices come from the event), and the terminal stream. The visible state must come from `HudState` only.
5. **Voice:** vendor-free option — spawn `sidecar/jarvis_voice.py` unchanged as an optional sidecar over loopback WS with the message enum in §3.7; strip the non-commercial wake model. If native Rust is later required, keep the protocol and swap the implementation.
6. **Acceptance gates for the port:** (a) SSE fixtures parse without dropping unknown frames; (b) a run blocked on `approval.request` shows `awaiting` with only the offered choices; (c) killing the telemetry feed within 5 s moves every gauge to dash/desaturated; (d) two concurrent runs aggregate as awaiting > working > processing; (e) `flutter analyze` and `cargo test` green.
