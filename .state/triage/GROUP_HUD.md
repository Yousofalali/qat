# GROUP_HUD — Wave 1 synthesis (HUD domain)

**Scope:** `jarvis-main` · `DeskDive-main` · `open-skydive-main` · `binary-mcp` · **Triaged:** 2026-12-20 (UTC) · **Details:** `qat/.state/triage/{jarvis-main,DeskDive-main,open-skydive-main,binary-mcp}.md`

**Bottom line:** build the new `qat-engine` on **DeskDive** (desktop contract, `FrameGate`, control envelope, IPC, Win32/driver, overlay, safety guards, MCP schema), port **open-skydive's** UIA/isolation/background-input/grammar/safety rules as modules, take **jarvis**'s Flutter theme, `HudState`, `TaskRun` roster, run-event/SSE + telemetry + voice contracts, and wrap or port **binary-mcp**'s MCP engineering (catalog/facets, jobs, allowlists, output safety). Use **one** event model per channel: jarvis `RunEvent` for operator runs, DeskDive `Envelope` for desktop control. All four are permissive; jarvis's bundled wake-word model is non-commercial and "JARVIS" is a Marvel trademark.

| Repo | Value | Caveat |
| --- | --- | --- |
| `jarvis-main` (Dart/Flutter + Python sidecar, Apache-2.0) | HUD design system, 9-state `JarvisState` + aggregate, `TaskRun`, Hermes `RunEvent`/SSE + REST, `/proc` telemetry, voice WS | Remote-Linux-VPS client: no Win32/UIA/MCP; NC wake model |
| `DeskDive-main` (Rust, MIT OR Apache-2.0) | **qat-engine skeleton**: `DesktopBackend`, `FrameGate`, `Envelope`/`Action`/`Gate`/`ResultMsg`, modes, MessagePack IPC, Win32 HUD, six MCP tools, guards | **No UIA**; 398 files/40 deps — copy modules; physical pixels |
| `open-skydive-main` (Python brain + Rust clients, MIT) | **Only real UIA**: `WinAx` cache request/patterns, password redaction, 150-node table; `TargetBinding`, `FrameGuard`, posted-message background input, command grammar, `SafetyGate` | Own README: Windows UIA/capture/input **never ran on real Windows**; brain too big |
| `binary-mcp` (Python + C++, Apache-2.0) | Tool catalog facets, grouped `op` tools, file-backed job registry, fail-closed debugger allowlists, untrusted envelope + 24k budget, WinDbg/x64dbg protocols | Python/C++; wrap as optional MCP subprocess; port patterns |

**Corrections:** UIA is **not** in DeskDive (`open-skydive-main/clients/windows` only, unproven). `jarvis-main` is not Windows-native. `binary-mcp` is not Rust. Archives are nested at `raw/<name>/<name>/` except `binary-mcp`.

## 1. Exact APIs to port

| Source | API / type | QAT target |
| --- | --- | --- |
| jarvis `lib/core/jarvis_state.dart:9-64`, `task_run.dart:133-150` | `JarvisState`, `aggregateState` (awaiting > working > processing > idle) | `qat-hud-protocol::HudState` + `aggregate_state`; Flutter `hud/state.dart` |
| jarvis `lib/hud/theme/hud_theme.dart:3-175`, `hud_clock.dart:11-58`, `reactor_core.dart:24-80`, `radial_gauge.dart:16-38` | palette/plate/text, single ticker, `ReactorParams.of(state)`, null→dash/stale→desaturate | Flutter `hud/theme`, `reactor`, `radial_gauge` |
| jarvis `lib/core/task_run.dart:19-131`, `lib/data/models/run_event.dart:17-334`, `question_prompt.dart:35` | `TaskRun`, `AgentEntry`, `RunEvent`, `ApprovalRequest`, `Usage` | `qat-hud-protocol`, Flutter `hud/models` |
| jarvis `lib/data/hermes_sse.dart:22-109`, `hermes_client.dart:191-311` | tolerant `RunEvent` SSE parser; REST `/v1/runs` + `X-Hermes-Session-Id`, approval/steer/stop, `/api/sessions/{id}/messages` | `qat-engine::run_events`, `qat-engine::run_gateway` |
| jarvis `lib/data/models/telemetry.dart:2-116`, `ssh_client.dart:274-453`, `telemetry_controller.dart:16-248` | `Telemetry` DTOs + `/proc` parsers; `LinkState`, 5 s stale, backoff 1/2/4/8/15 s | `qat-engine::telemetry`, `qat-engine::link` |
| jarvis `lib/data/voice_client.dart:498-590`, `sidecar/jarvis_voice.py:1174-1226` | WS JSON `ready/level/wake/listening/transcribing/speaking/partial/final/stt_error`; `{c:listen|cancel|speak}` | optional `qat-voice` or unchanged Python sidecar |
| DeskDive `src/desktop/mod.rs:116-404`, `driver.rs:47-71` | `DesktopBackend`, `CaptureRequest`, `Observation`, `MonitorInfo`, `WindowInfo`, `Rect`, `NormPoint`, `PointerState`, `Primitive`, `Capabilities`, `Receipt`, `DesktopError` | `qat-engine::desktop` (near-verbatim) |
| DeskDive `src/frame.rs:5-61,218-388` | `FrameGate`, `FrameSignature`, `FrameDecision`, `OsDelta`, `RoiComparison` | `qat-engine::frame`; port first (pure Rust) |
| DeskDive `src/control/mod.rs:40-125,127-340,356-389` | `Envelope`, `Update`, `Action`, `ResolvedAction`, `Gate`, `ResultMsg`, `SessionState`, `ControlStatus`, `ExecutionMode`, `CommandOrigin`, `CommandOutcome`, `blocked` | `qat-hud-protocol::control`, `qat-engine::control` |
| DeskDive `src/daemon/ipc.rs:29-166,176-190,256-297` | `IpcWireRequest`/`IpcRequest`/`IpcResponse`; 4-byte BE length + MessagePack; 1 MiB/64 MiB; SID pipe | `qat-engine::ipc` (`qat-engined`) |
| DeskDive `src/desktop/win32.rs:30-341`, `src/overlay/win32.rs:207-260`, `src/overlay/mod.rs:122-258,618-689`, `hud_snapshot.rs:13-92` | `Win32Desktop` (GDI, DPI, hooks, WDA exclusion), layered `Layer`, `HudTarget`, `ConfirmPreview`, `HudPhase`, `HudCueKind`, `OverlayShape`, `ReviewAction` | `qat-engine::desktop::win32`, `qat-engine::overlay` |
| DeskDive `src/control/gate.rs:1-120,198`; `owner.rs:319-389`; `src/mcp.rs:146-267` | `ProgressGuard`, `RepeatGuard`, `destructive()`, local-only review; six MCP tools + strict envelope schema | `qat-engine::safety::guards`; `qat-mcp` desktop namespace |
| open-skydive `clients/windows/src/win/ax.rs:55-250`, `.../uia.rs:10-168`, `clients/core/src/privacy.rs:172-250`, `backend.rs:31-46` | `WinAx` cache request, `UiaElement`, `to_ax`, `reads_value`, `frame_rect`, `locate`, `AxNode`, `element_table`; `Accessibility`, `AxAction` | `qat-engine::uia` |
| open-skydive `clients/core/src/privacy.rs:16-165`, `clients/windows/src/winlist.rs:58-160`, `frame.rs:82-106` | `TargetBinding {pid,start_time}`, `FrameGuard::allow`, `window_infos`, `paint_order`, `first_window`, `find_target`, `composite` | `qat-engine::isolation` |
| open-skydive `clients/windows/src/background.rs:1-155`, `win/input.rs:84-144` | `background::messages`, `Msg`, `key_lparam`/`point_lparam`, `WindowFromPoint`→`owned_by`→`PostMessageW` | `qat-engine::input::background` |
| open-skydive `clients/core/src/lines.rs:1-125,242-347`; `commands.py:45-111,153-178,521-583`; `draw.py:43-93`; `instant.py:1-86` | `Line` grammar, `Command`/`Rejected`, `PIXELS`/`NORM1000`, draw verbs, instant `Intent` | `qat-hud-protocol::line`, `qat-engine::plan` |
| open-skydive `src/openskydive/safety/gate.py:49-138,254-324` | `SafetyGate.assess/check/finalize`, `Verdict {allow|confirm|deny, risk, reason}`, target-name risk floor | `qat-engine::safety::verdict` |
| binary-mcp `src/engines/jobs.py:81-114,645-960` | job states, 15 s heartbeat/120 s stale, attach-by-key `submit`/`cancel`/`sweep` | `qat-runtime::jobs` |
| binary-mcp `src/tool_catalog.py:37-314`; `src/tools/dynamic_tools.py:852-948` | `ToolEntry {category, facets}`, `apply_catalog`, `build_op_catalog`, `dispatch_op` | `qat-mcp::catalog` |
| binary-mcp `src/utils/output_budget.py:30-113`, `formatters.py:41-135,210-317`, `security.py:393,722,925`; `windbg/allowlist.py:658-748` | `cap_output` 24k, `wrap_untrusted`, `sanitize_binary_path`, `validate_state_id`, `validate_command` | `qat-mcp::render`, `qat-core::path`, `qat-re::gate` |

**Reuse selectively, not as the internal bus:** open-skydive's 33-event protocol (`AxElement`/`ConfirmRequest` shapes only); its `ChangeGate` (cheap preview only — verification uses DeskDive `FrameGate`); either repo's Python brain/provider code. Avoid two competing frame gates or safety gates.

## 2. Candidate Rust structs (`qat-hud-protocol`; serde JSON to Flutter, MessagePack Rust↔Rust)

```rust
// HUD / runs (jarvis-derived)
pub enum HudState { Idle, Listening, Transcribing, Processing, Working, Awaiting, Success, Error, Disconnected }
pub enum LinkState { Connecting, Live, Stale, Down }
pub struct TaskRun { pub run_id: Option<String>, pub command: String, pub state: HudState,
    pub reply: String, pub agents: Vec<AgentEntry>, pub question: Option<ApprovalRequest>,
    pub usage: Option<Usage>, pub tools_started: u32, pub tools_finished: u32,
    pub started_at_ms: u64, pub saw_end: bool, pub settled: bool }
pub struct AgentEntry { pub id: String, pub label: String, pub goal: String,
    pub child_session_id: Option<String>, pub is_primary: bool,
    pub current_tool: Option<String>, pub done: bool, pub finished_at_ms: Option<u64> }
pub struct Telemetry { pub at_ms: u64, pub cpu: CpuSample, pub mem: MemSample,
    pub disks: Vec<DiskSample>, pub net: Option<NetSample>, pub load: [f64; 3], pub uptime_s: u64 }

// Control / overlay (DeskDive-derived)
pub enum ExecutionMode { Standard, StepConfirm, DryRun, Guide }
pub enum SessionState { Ready, Listening, Running, Paused, Editing, Reviewing, Terminated }
pub enum Gate { Allow, Review { deadline_ms: u64, review_id: u64 }, Block(String) }
pub enum Target { Point(NormPoint), Query(String) }
pub enum HudPhase { Thinking, Locating, Moving, Clicking, Dragging, Scrolling, Typing, Checking }
pub enum OverlayShape { Circle { center: NormPoint, radius_px: f64 }, Box { bounds: Rect },
    Arrow { from: NormPoint, to: NormPoint }, Label { at: NormPoint, text: String } }
pub enum ReviewAction { Move, Click { button: MouseButton, count: u8 }, Drag, Scroll { delta: i32 },
    Key { chord: Vec<String> }, Text { characters: usize }, LaunchApp, OpenUrl, FocusWindow, Block { steps: usize } }
pub struct Envelope { pub session_id: String, pub generation_id: u64, pub seq: u64,
    pub command_id: String, pub observation_id: Option<u64>, pub scene_revision: u64 }
pub enum Action { Move { target: Target }, Click { target: Target, button: MouseButton, count: u8 },
    Drag { from: Target, to: Target }, Scroll { target: Target, delta: i32 }, Key { chord: Vec<String> },
    Text(String), Inspect { target: Option<Target> }, Wait { ms: u64 }, Stop,
    Circle { center: NormPoint, radius_px: f64 }, Box { bounds: Rect },
    Arrow { from: NormPoint, to: NormPoint }, Label { at: NormPoint, text: String }, Clear }
pub enum ResultMsg { Block(BlockOutcome), Planned { observation_id: u64, preview: Option<ConfirmPreview> },
    AppliedUnverified { receipt: Receipt, reason: String }, Executed { receipt: Receipt, timings: Timings },
    Verified(Evidence), Failed(String), Nack { reason: String, current_generation: u64, current_revision: u64 } }
pub struct ConfirmPreview { pub geometry: PreviewGeometry, pub label: Option<String>, pub step_index: Option<NonZeroUsize> }

// Desktop / isolation / UIA (DeskDive + open-skydive)
pub struct Rect { pub x: i32, pub y: i32, pub width: u32, pub height: u32 }
pub struct NormPoint { pub x: f64, pub y: f64 }
pub struct Observation { pub observation_id: u64, pub captured_at_ms: u64, pub bounds: Rect,
    pub frame: Arc<RgbaImage>, pub monitors: Vec<MonitorInfo>, pub active_window: Option<WindowInfo>,
    pub pointer: Option<PointerState> }
pub struct Capabilities { pub capture: bool, pub capture_exclusion: bool, pub input_injection: bool,
    pub physical_input_monitoring: bool, pub keyboard_confirmation: bool,
    pub intervention: Option<InterventionCapability> }
pub struct FrameDecision { pub reason: FrameReason, pub send_frame: bool,
    pub dirty_rect: Option<Rect>, pub os_delta: OsDelta }
pub struct TargetBinding { pub pid: u32, pub start_time: u64 }
pub struct AxNode { pub role: String, pub title: Option<String>, pub label: Option<String>,
    pub placeholder: Option<String>, pub id: Option<String>, pub value: Option<String>,
    pub enabled: bool, pub secure: bool, pub owner: Option<TargetBinding>,
    pub rect: [i64; 4], pub children: Vec<AxNode> }
pub enum AxAction { Press, Focus, Insert(String) }
pub struct Verdict { pub action: VerdictAction, pub reason: String,
    pub risk: Option<f64>, pub decision_ms: Option<f64>, pub backend: String }

// Jobs / MCP (binary-mcp-derived)
pub enum JobState { Running, Succeeded, Failed, Cancelled, Orphaned }
pub struct JobRecord { pub job_id: String, pub key: String, pub state: JobState, pub progress: String,
    pub created_at_ms: u64, pub heartbeat_ms: Option<u64>, pub result: Option<String>, pub error: Option<String> }
pub struct ToolEntry { pub category: String, pub facets: BTreeSet<String> }
```

**Traits to mirror:** `DesktopBackend` (`observe`, `apply(observation_id, Primitive, CancellationToken)`, `events`, `release_all_inputs`, `capabilities`, `list_windows`, `focus_window_by_id`); open-skydive `Capture`/`Accessibility`/`Input`/`AppLauncher`/`ProcessProbe`; `FrameGate::{observe, mark_sent, compare_roi}`; `SafetyGate::{assess, finalize}`; `JobRegistry::{submit, cancel, sweep, list_jobs}`.

**State mapping:** `HudState` = what the operator sees; `SessionState` = what the engine may do. `Ready→Idle`, `Listening→Listening`, `Running→Working`, `Paused|Editing|Reviewing→Awaiting`, `Terminated→Idle`; a pending local `Review` overrides to `Awaiting`.

## 3. Layout, order, acceptance

`crates/qat-hud-protocol` (DTOs, line grammar) · `crates/qat-engine` (desktop/win32, frame, control, overlay, uia, isolation, safety, telemetry, run_events, link, voice) · `crates/qat-runtime` (jobs, sha256+UTC evidence ledger) · `crates/qat-mcp` (six desktop tools, catalog/facets, render budget; binary-mcp child) · `apps/qat_hud` (Flutter).

1. **W1–W2:** protocol crate + pure ports (`FrameGate`, `lines::parse`, `SafetyGate` rules, `aggregate_state`); golden tests from jarvis `docs/sse-*.txt`, DeskDive `tests/control_suite.rs`/`hud_overlay_suite.rs`, open-skydive `clients/core/tests/spec.rs`, binary-mcp `tests/test_windbg_allowlist.py`; Flutter theme/ticker/reactor + `HudState`.
2. **W2:** Win32 driver/capture/input (DeskDive) + local `Telemetry`; verify at 100 %/150 % DPI on a real monitor.
3. **W3:** UIA + `TargetBinding`/`FrameGuard` + background posting (open-skydive) — **first live Windows test**, required.
4. **W4:** envelope + MessagePack daemon IPC + overlay + local confirm card + six MCP tools; only local UI can approve `Review`.
5. **W5:** optional voice sidecar, jobs rail, binary-mcp as on-demand stdio MCP child for Ghidra/x64dbg/WinDbg.

**Gates:** `cargo test` for protocol/frame/gate/grammar; `flutter analyze` + `flutter build windows --release`; SSE replay; 5 s telemetry stale → dash; awaiting > working > processing; `WDA_EXCLUDEFROMCAPTURE` hides HUD; password fields never in `AxNode.value`; frame guard latches on foreign frame/pid reuse; 24k budget closes untrusted envelopes; no stubs.

## 4. Licence, risks, decisions

**Licence:** all permissive. jarvis **Apache-2.0** + NOTICE, but openWakeWord `hey_jarvis` model is **CC BY-NC-SA 4.0** (replace before commercial ship) and "JARVIS" is Marvel's (rename). DeskDive **MIT OR Apache-2.0** — keep `NOTICE` + `THIRD_PARTY_LICENSES/` credits (opendyv, open-skydive, freefall, OPENDIVE Apache parts, dexter). open-skydive **MIT** — keep both Freefall and Open Skydive notices. binary-mcp **Apache-2.0** (no root NOTICE). One `qat/NOTICE` + `qat/THIRD_PARTY_NOTICES.md`; jarvis fonts are OFL-1.1.

- **UIA is unproven:** open-skydive's own README says Windows UIA/capture/input never ran on real Windows. Spike + live test; fallback = DeskDive Win32 focus/edit heuristics + coordinate actions.
- **Coordinates:** use **virtual-desktop physical pixels** internally; normalise 0..1 only at the MCP/annotation edge; convert UIA rects with `frame_rect` into observation pixels (do not mix with open-skydive's per-display point model).
- **Skeleton decision:** DeskDive is the engine; import open-skydive's UIA/isolation/background/window-list modules; do not merge two event protocols/gates.
- **binary-mcp cost:** spawn requires Python 3.12 + Ghidra/Java 21 + Pybag/WinDbg + x64dbg; otherwise port job/allowlist/render/catalog patterns only.
- **Evidence:** all findings are static source/README inspection (2026-12-20); no sample executed or fetched.
