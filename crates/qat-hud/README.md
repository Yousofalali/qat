# qat-hud

Windows-native perception and control primitives for the QAT HUD (Wave 2 engine).
The crate is a library (`qat_hud`). `HudEngine` binds the shared `Arc<QatRuntime>`
for bus telemetry (`qat.hud.state`, `qat.hud.killswitch`, `qat.hud.capture`,
`qat.hud.uia`); the standalone functions and pure state machines work without a
runtime. There are no background threads except the lifetime of an installed
kill-switch hook.

```
src/state.rs         HudState (9 states) + label() + aggregate_state precedence
src/kill_switch.rs   KillSwitchMachine (double-Esc, 900 ms) + KillSwitchHandle (WH_KEYBOARD_LL)
src/capture.rs       CaptureFrame + GDI primary-screen capture (BitBlt into a top-down DIB)
src/uia.rs           UiaSnapshot/UiaElement + cached UI Automation traversal + redaction
src/target.rs        TargetBinding (pid + creation FILETIME) + FrameGuard latch
src/isolation.rs     IsolatedProcess: Windows Job Object, KILL_ON_JOB_CLOSE
src/debug_bridge.rs  DebugBridge + fail-closed command allowlist + timed subprocess capture
src/engine.rs        HudEngine: Arc<QatRuntime> binding, qat.hud.* bus telemetry
src/capabilities.rs  HudCapabilities real probe
src/sys.rs           private FILETIME / timestamp helpers
```

## Public API

All fallible operations return `HudError` (thiserror). DTOs derive
`serde::{Serialize, Deserialize}`.

| Area | Exports |
| --- | --- |
| State | `HudState::{Idle,Listening,Transcribing,Processing,Working,Awaiting,Success,Error,Disconnected}`, `label()`, `as_str()`, `aggregate_state(&[HudState]) -> HudState` (free fn and `HudState::aggregate_state`) |
| Kill switch | `KillSwitchMachine::new()/with_window(ms)`, `feed_key(vk, timestamp_ms) -> Option<KillSwitchEvent>`, `armed()`, `generation()`, `triggered()`, `reset()`; `KillSwitchHandle::install()`, `generation()`, `triggered()`, `armed()`, `reset()`, `uninstall()`; `DOUBLE_ESC_WINDOW_MS = 900` |
| Capture | `capture_primary() -> Result<CaptureFrame, HudError>`; `CaptureFrame { width, height, stride, captured_at_us, bgra }`, `pixel(x,y) -> Option<[u8;4]>`, `luma_thumbnail(w,h) -> Vec<u8>`, `sha256_hex() -> String`, `validate()` |
| UIA | `capture_uia_tree(max_nodes) -> Result<UiaSnapshot, HudError>`; `UiaSnapshot { foreground_title, elements, truncated }`; `UiaElement { role, name, automation_id, value, bounds, enabled, focused, is_password }`; `capabilities() -> HudCapabilities` |
| Target | `TargetBinding { pid, start_time }`, `TargetBinding::bind_pid(pid)` / `bind_process_name(name)` (also free `bind_pid` / `bind_process_name`), `process_start_time(pid)`; `FrameGuard::{new, unbound, from_binding, observe, allow, check_live, is_latched, latched, reason, tripped}`; `FrameObservation::{healthy, wrong_owner, pid_reused, target_exited}`; `FrameGuardReason::{WrongOwner, TargetExited, PidReused}` |
| Isolation | `IsolatedProcess::spawn(program, args, cwd)` (cwd: `Option<&Path>`), `pid()`, `wait_timeout(Duration) -> Result<Option<u32>>`, `terminate()`, `is_running()`, `exit_code()`; Drop terminates the job |
| Debugger | `DebugBridge::detect()/new()`, `available()`, `installations()`, `path_for()`, `is_available()`, `validate_command()`, `execute(pid_or_exe, command, timeout)`, `execute_with(backend, ...)`; free `validate_command`, `normalized_command`, `build_debugger_args`, `detect_debuggers`, `detect_backends`; `DebugOutput { backend, command, stdout, stderr, exit_code, truncated }`; `DebugBackend::{Cdb, WinDbg, X64Dbg}`, `DebugTarget::{Attach{pid}, Launch{exe}}`, `DebuggerInstallation` |
| Engine | `HudEngine::new(Arc<QatRuntime>)`, `runtime()`, `publish_state(HudState)`, `publish_kill(&KillSwitchEvent)`, `publish_capture(&CaptureFrame)` (digest + metadata only, no pixels), `publish_uia(&UiaSnapshot)`, `capture_and_publish()`, `uia_and_publish(max_nodes)`; bus topics `qat.hud.{state,killswitch,capture,uia}`; publishes via `QatRuntime::record_event` |

### Semantics worth knowing

* **Aggregation** mirrors jarvis exactly: `Awaiting` wins; else `Working`; else
  `Processing`; else `Idle`. `Listening/Transcribing/Success/Error/Disconnected`
  are ambient and do not outrank a live run. `label()` returns jarvis's HUD words
  (`STANDING BY`, `AWAITING YOU`, `FAULT`, ...); `as_str()` returns the serde
  snake_case name.
* **Kill switch**: only Escape key-downs count; non-Escape keys are ignored.
  A second Esc at `first + 900 ms` is inside the window; `+901 ms` re-arms from
  that press instead of firing. `triggered` is sticky until `reset()`; the
  generation is monotonic and `reset()` keeps it. The hook tracks the Esc
  down/up edge so auto-repeat from a held key does not count as two taps, and it
  passes the key through (`CallNextHookEx`). Injected Esc is observed too, so a
  synthetic test can drive the real hook. The hook lives on its own
  message-loop thread; `Drop` posts `WM_QUIT`, joins, and unhooks on the
  installing thread. `uninstall()` is idempotent.
* **Capture** is the primary display only (origin 0,0), top-down BGRA, alpha
  forced to 255, stride = width×4. The calling thread is switched to
  per-monitor-v2 DPI awareness and restored. All GDI objects are RAII-owned.
  `luma_thumbnail` is an area average with Rec. 601 integer luma.
* **UIA**: one Control View walk with one cache request (bounds, control type,
  name, automation id, enabled, password, focus). Values are read live only for
  `Edit`/`ComboBox` and only when `IsPassword` is confirmed false; password
  elements are not descended into and pass through `redact_password_value` as a
  final gate. `max_nodes` is a hard cap; `truncated` is set when the tree has
  more nodes. Bounds are screen pixels `[left, top, width, height]`.
* **Binding/guard**: `start_time` is the process creation FILETIME (u64).
  `bind_process_name` matches the executable stem case-insensitively (`.exe`
  optional), preferring the foreground process then the lowest pid. The guard
  latches permanently on a wrong/missing owner, a missing probe (exited), or a
  changed start time (pid reuse); once latched every later observation is
  refused.
* **Isolation**: `CreateProcessW` with `CREATE_SUSPENDED | CREATE_NO_WINDOW`,
  assign to a fresh Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, then
  `ResumeThread`. Any failure cleans up the child and job. `Drop` terminates the
  job if running and closes the job handle (killing stragglers).
* **Debugger allowlist**: only `lm`, the `k*` stack family, thread selectors
  (`~`, `~*k`, `~0s`, ...), `r [register]`, `u`/`db`/`dq` with address/symbol
  tokens, `.lastevent`, `!analyze -v` and the `q` family (`q`,`qq`,`qqq`,`qd`,
  `qqd`,`qqqd`). `; | & < > ( ) { } [ ] " ' $ \ , % ^ = /` and any
  non-printable/non-ASCII character reject the command. cdb/WinDbg are invoked
  as `-c "<command>; q"` (attach: `-p <pid> -c ...`; launch: `-c ... <exe>`).
  x64dbg uses its 2025.08+ `-pid`/`-c` options. stdout/stderr go to temp files
  (no pipe deadlock), are capped at 24,000 bytes per stream, and the child is
  killed on timeout (`HudError::DebuggerTimeout`). `QAT_CDB_BIN`,
  `QAT_WINDBG_BIN`, `QAT_X64DBG_BIN` override detection.

## Tests

```powershell
cargo test -p qat-hud                                  # headless default suite
$env:QAT_DESKTOP_TESTS='1'
cargo test -p qat-hud --test live_desktop -- --nocapture --test-threads=1
$env:QAT_DESKTOP_KEY_TESTS='1'                         # opt-in: injects two Escape taps
cargo test -p qat-hud --test live_desktop live_double_escape_injection -- --nocapture
```

Default suite: 70 unit tests + 9 `tests/contract.rs` tests, all offline/headless;
the 6 tests in `tests/live_desktop.rs` return immediately unless
`QAT_DESKTOP_TESTS=1`. Isolation tests use real `cmd.exe` children and a real Job
Object; the debugger runner is exercised with real `cmd.exe` subprocesses; the
three `HudEngine` tests open a real temporary `QatRuntime` and decode the
published mesh frames.

### Live evidence (2026-12-20, this Windows host)

* `capabilities()`: capture=true, uia=true, keyboard_hook=true, job_objects=true,
  debuggers=[] (no cdb/WinDbg/x64dbg installed; execute-with-debugger not
  exercised live).
* GDI capture: 2880×1800, stride 11520, 20,736,000 bytes; digest of the final
  run was `88fe53f7b53b8743db49751931e069b9d3291fc9bec59c5652831cc3b0a42567`
  (content-dependent, so each run differs). All 64×36 thumbnail cells were
  non-zero.
* UIA: foreground title 57 chars; observed trees were 132, 151 and 200 elements
  as the foreground app changed (`truncated=false`, `false`, then `true` at the
  200 cap; last-run roles: button 142, field 2, group 29, image 1, row 7, tab 2,
  text 16, window 1); `capture_uia_tree(3)` returned 3 elements with
  `truncated=true`; no password element contained a value.
* Hook: install → uninstall → reinstall → drop succeeded; injecting two Escape
  taps via `keybd_event` produced generation 1, and `reset()` cleared the trigger.

## Caveats

* **No debugger binaries on this host.** Detection returns `[]`; `execute` returns
  `HudError::NoDebugger` after validating the command and target. Argument
  construction, the allowlist, subprocess capture, truncation and timeout are
  tested, but a live cdb/WinDbg session is unverified here.
* **x64dbg** command-line execution assumes the 2025.08+ `-pid`/`-c` options; it
  is a GUI whose log is not normally on stdout, so cdb/WinDbg are the reliable
  command backends. cdb is preferred when detected.
* **UIA redaction** relies on the provider's `IsPassword` property (the standard
  UIA signal). If `IsPassword` cannot be read, the value is not read either.
* **`IsolatedProcess` quoting** follows the MSVC CRT / `CommandLineToArgvW`
  rules (same as `std::process::Command`). `cmd /C` has different inner quote
  rules; put a single quoted command string in one argument and avoid embedded
  quotes (or use `raw_arg`-style single-token commands).
* `capture_primary` captures the primary monitor only; UIA bounds are screen
  pixels in the virtual desktop (primary at 0,0 here).
* Non-Windows builds compile the pure state machines and return
  `HudError::Unsupported` from the OS-backed calls; this was only built and
  tested on Windows.
