# QAT Stream Studio

A local, human-in-the-loop OBS broadcast kit for a QAT live stream: a 1920×1080
transparent HUD, a loopback-only telemetry bridge, and an FFmpeg helper for
captioned vertical cuts.

> **Scope:** this is a standalone add-on. It is **not part of the v1.0 or v1.1
> product**, not part of the product claim surface, and not covered by QAT's
> product benchmarks or claims. It ships **no credentials and no posting
> integration** — nothing here uploads, records, or publishes to any service.

## Files

| File | Purpose |
|---|---|
| `hud.html` | Self-contained OBS Browser Source overlay. Inline CSS/JS, no CDN, no external fonts, no external scripts. |
| `telemetry_ws.py` | Local WebSocket bridge on `127.0.0.1:8765`; live local reads or `--demo` synthetic telemetry. |
| `slice_clip.py` | Local FFmpeg helper: VOD → 1080×1920 H.264/AAC clips with burned-in captions. Manifest or loudness auto-detect. |
| `requirements.txt` | Python packages for the bridge (`websockets`, optional `psutil`). |
| `README.md` | This file. |

## Requirements

- **Python 3.10+** for the two `.py` helpers.
- **websockets ≥ 12** for `telemetry_ws.py` (install from `requirements.txt`).
- **psutil ≥ 5.9** is optional: with it, the HUD gets real CPU and memory
  percentages; without it, those tiles show `—` and a warning event.
- **FFmpeg** with `drawtext` (libfreetype) and `libx264` for `slice_clip.py`.
  A full build is required; a minimal build without drawtext produces a clear
  error. No Whisper or speech model is needed.
- **OBS Studio** with a Browser Source, or any 1920×1080 browser for the
  `?bg=1` preview. OBS itself is optional for HUD/telemetry/clip testing.

All commands below run from the repository root in PowerShell.

```powershell
cd C:\Users\example\Desktop\QATT\qat
python -m pip install -r stream-studio\requirements.txt
```

Check the FFmpeg build:

```powershell
ffmpeg -hide_banner -filters   | findstr drawtext
ffmpeg -hide_banner -encoders  | findstr libx264
```

If `ffmpeg` is not on PATH, pass `--ffmpeg C:\path\to\ffmpeg.exe`. If neither
`drawtext` nor `libx264` is listed, install a full FFmpeg build.

## 1. Start the telemetry bridge

### Real (local read-only) mode

```powershell
# Works when `qat` is on PATH:
python stream-studio\telemetry_ws.py

# For this repository checkout, use the local built CLI:
python stream-studio\telemetry_ws.py --qat-exe target\release\qat.exe
```

The bridge prints `ws://127.0.0.1:8765 (loopback only)` and pushes a telemetry
payload every 2 seconds. It binds only to `127.0.0.1`; it has no authentication
and must not be exposed beyond the local machine.

At startup it runs one local `qat doctor --json` call and builds a short,
path-free event log from the doctor checks/warnings. It never calls GitHub,
OBS, YouTube, Twitch, or any other network service. GitHub **stars** therefore
stay `—` in live mode (the current bridge emits `"stars": null`). The HUD
ticker also supports a numeric `metrics.stars` if a future local producer
supplies one.

If `psutil` is installed, CPU%, memory%, used/total GB, and logical CPU count
are sampled locally each cycle. If it is not installed, CPU/MEM show `—` and a
warning event is logged. GPU and NPU tiles show the **detected device names**
reported by `qat doctor`, not live GPU/NPU utilisation (the bridge does not
invent a percentage). `BACKEND` is the doctor's local route label;
`RELEASE` is the doctor's version field. If `qat doctor` is missing or fails,
the bridge still serves the host readout and records a warning event.

Useful flags:

```powershell
python stream-studio\telemetry_ws.py --help
python stream-studio\telemetry_ws.py --qat-exe target\release\qat.exe --port 8765 --once
```

`--once` prints one JSON payload and exits without opening a socket. It is a
good way to inspect what the HUD will receive. `--port` changes the port (the
HUD is hard-coded to 8765, so change both if you need another port).

### Synthetic demo mode

```powershell
python stream-studio\telemetry_ws.py --demo
```

`--demo` reads **no** machine state: no `qat doctor`, no `psutil`, no hostname.
Every payload has `"mode": "demo"`, `"demo": true`, `"source": "synthetic"`,
`host: "DEMO-HOST"`, synthetic device labels, synthetic events, and a synthetic
`release: "1.0.0-demo"`. The HUD detects those fields and turns on the red
`DEMO · SYNTHETIC TELEMETRY` badge, watermark, ticker `DEMO` markers, and
`DEMO FEED` state **even if the URL does not contain `?demo=1`**. Demo data is
for layout preview only; do not present a demo feed as live.

### Payload and HUD fields

```json
{
  "type": "telemetry",
  "ts": 1766240000.0,
  "host": "DESKTOP-EXAMPLE",
  "mode": "live",
  "demo": false,
  "source": "local",
  "metrics": {
    "cpu_pct": 23.4,
    "cpu_count": 16,
    "mem_pct": 61.0,
    "mem_used_gb": 9.8,
    "mem_total_gb": 15.9,
    "gpu": "Intel(R) Arc(TM) 140T GPU (16GB)",
    "gpu_pct": null,
    "npu": "Intel(R) AI Boost",
    "npu_pct": null,
    "backend": "local:NoApiKey",
    "backend_detail": "hashing-trick:blake3-384 / statistical:online-token-rarity",
    "release": "1.0.0",
    "stars": null
  },
  "events": [
    {"ts": 1766240000.0, "level": "info", "source": "QAT DOCTOR", "message": "Ledger integrity verified"}
  ]
}
```

`ts` is Unix epoch seconds. The HUD tolerates missing keys: absent fields show
`—`. Event entries can be strings or objects with `ts`/`level`/`source`/`message`.
The event log is capped at five visible entries. `level` is one of
`info`, `warn`, or `error`.

### What the bridge deliberately does not read

No browser data, cookies, history, credential files, API keys, or environment
secrets. The `qat doctor` child process is given a small allow-listed
environment rather than the full environment, so credential-like variables are
not passed to it. No external network requests are made. The audio waveform is
entirely client-side; no audio is sent to this bridge.

Before streaming in live mode, remember that the **host name and detected
hardware names are displayed on the overlay**. Review them for your stream.

## 2. Open the HUD

### Browser preview (not OBS)

`?bg=1` adds a dark preview backdrop and fits the 1920×1080 stage to the
browser window. It is for preview only; leave it off in OBS so the page stays
transparent.

```powershell
$hud = ([System.Uri](Resolve-Path '.\stream-studio\hud.html').Path).AbsoluteUri
Start-Process "$hud?bg=1&demo=1"   # fully local synthetic preview, no server needed
```

For a live preview, start the bridge in one terminal, then:

```powershell
$hud = ([System.Uri](Resolve-Path '.\stream-studio\hud.html').Path).AbsoluteUri
Start-Process "$hud?bg=1"
```

Without a bridge, the HUD stays in `CONNECTING` / `RECONNECTING` and shows `—`.
It retries with backoff automatically (about 1s, then up to 15s). No manual
refresh is required.

### OBS setup — Browser Source, 1920×1080, local file

Start the telemetry bridge first (live or `--demo`), then in OBS:

1. **Sources → + → Browser**.
2. Check **Local file** and choose
   `C:\Users\example\Desktop\QATT\qat\stream-studio\hud.html`.
3. Set **Width = 1920**, **Height = 1080**.
4. Leave **Custom CSS** empty. Do not add `?bg=1`; the page is transparent by
   default and composites over your scene.
5. Do not use the "Shutdown source when not visible" / "Refresh browser when
   scene becomes active" options if you want the mic permission and WebSocket
   state to persist across scene switches.

The HUD uses **system fonts** (Bahnschrift/Segoe UI and Cascadia Mono/Consolas
with fallbacks); nothing is downloaded. No browser refresh is needed after the
first load except when editing the HTML.

#### Mission and countdown query parameters

Append parameters to the HUD URL:

| Parameter | Meaning |
|---|---|
| `mission=TEXT` | Current-mission title. URL-encode spaces/punctuation (or use `+` for spaces). Defaults to `QAT LIVE · PROOF OR IT DIDN’T HAPPEN`. |
| `countdown=VALUE` | Seconds (`900`), `MM:SS` (`15:00`), `HH:MM:SS` (`01:00:00`), or an ISO-8601 timestamp such as `2026-12-21T18:00:00Z`. Defaults to 15 minutes. Numeric durations restart on reload; an ISO timestamp is absolute. Uses the browser's local clock for display. |
| `demo=1` | Fully local synthetic preview: synthetic telemetry every 1s, synthetic waveform, `DEMO` badges, **no WebSocket connection and no microphone access**. |
| `bg=1` | Browser preview backdrop and fit-to-window; never use in OBS. |

Example:

```text
file:///C:/Users/example/Desktop/QATT/qat/stream-studio/hud.html?mission=QAT%20LIVE%20%C2%B7%20EVIDENCE%20WALKTHROUGH&countdown=2026-12-21T18:00:00Z
```

With **Local file** checked, OBS may treat the chosen path as a plain file and
not accept query strings. To use `?mission=...&countdown=...`, uncheck **Local
file** and paste the equivalent `file:///.../hud.html?...` URL into the URL
field. (The default no-query setup should stay on Local file.) If you use
`mission` text with non-ASCII characters, percent-encode it.

#### Microphone interaction in OBS

The microphone is **off on load**. The HUD never calls `getUserMedia` until you
click **ENABLE MICROPHONE**; `?demo=1` and a demo feed disable that button.

In OBS, right-click the Browser Source → **Interact**, click the button, and
allow microphone permission if the embedded browser prompts. OBS builds can
differ in how they expose/allow `getUserMedia`: if your OBS refuses the
permission, open the HUD in a normal browser window and capture that window, or
use the HUD for telemetry/visuals only. No microphone flow is required for the
HUD to work.

The visualiser does not send audio to OBS and does not add a microphone to
your stream. Add a separate **Audio Input Capture** source for your voice.
When the mic is live, audio is processed only in browser memory for the
visualisation; it is not recorded, uploaded, or saved. Permission denied, no
device, or a busy device returns to the visible **MIC OFF** state with a retry
message. Clicking again while live turns it off and releases the device.

## 3. Demo vs real: honesty notes

- **`hud.html?demo=1&bg=1`** is entirely local synthetic preview: synthetic
  telemetry, synthetic star count/release/device labels, synthetic waveform,
  `DEMO` badge/watermark/ticker markers. It does not connect to the WebSocket
  and does not request mic access.
- **`telemetry_ws.py --demo`** is synthetic server-side telemetry and is
  labelled `DEMO` by the HUD from the payload flags. Do not run it for a real
  broadcast. `release: "1.0.0-demo"` and `stars: 1284` are invented preview
  values, not release facts or real GitHub numbers.
- **Live mode** reads only local data. `qat doctor` runs **once at startup**,
  so the event log is a startup snapshot, not a continuous live agent event
  stream. CPU/memory use `psutil` if available. GPU/NPU are detected names from
  doctor, not usage. Stars are `—` because no network call is made. WSL2 or
  other doctor warnings appear as `warn` events. Missing data is shown as `—`.
- If the bridge disconnects, the HUD keeps the last values visibly marked
  `LAST DATA … RETRYING` and reconnects automatically; it does not claim the
  feed is live.
- The audio visualiser is decorative. In demo it is synthetic; in live mode its
  shape depends on microphone input/room levels and is not a calibrated meter.
- All details are labelled in the HUD and above; the project's v1.0/v1.1
  product claims remain in the main repository and do not include this kit.

## 4. Slice a VOD into 9:16 captioned clips

`slice_clip.py` uses local FFmpeg only. It outputs **1080×1920, 9:16, H.264
(yuv420p) + AAC MP4** with faststart: a darkened, blurred background fills the
vertical frame, the source video is fitted in the middle, a small top label is
burned in, and the caption is burned in at the lower third with `drawtext`.
No Whisper, speech recognition, model download, or network request is used.

### Manifest mode (explicit clips + captions)

Create `manifest.json`:

```json
[
  {"start": "00:01:15", "end": 104.5, "caption": "Proof, not adjectives."},
  {"start": 162, "end": "00:03:05", "caption": "Show the ledger."}
]
```

`start`/`end` accept seconds (number or numeric string), `MM:SS`, or
`HH:MM:SS`. `caption` is required and must be a non-empty string. A single
`{start,end,caption}` object and `{"clips": [...]}` are also accepted.

```powershell
python stream-studio\slice_clip.py .\VOD.mp4 `
  --manifest .\manifest.json `
  --out-dir .\stream-studio\clips
```

### Loudness auto-detect mode (no transcription)

```powershell
python stream-studio\slice_clip.py .\VOD.mp4 `
  --auto-detect `
  --out-dir .\stream-studio\clips `
  --threshold -24 --min-clip 8 --max-clip 45 --max-clips 5
```

This is **loudness-based**, not a semantic highlight finder. FFmpeg's EBU R128
scanner logs momentary loudness; the helper:

1. finds regions at or above `--threshold` (default `-24 LUFS`);
2. merges loud regions separated by up to `--min-gap` seconds (default 6s);
3. pads before/after (`--pad-before 2`, `--pad-after 2.5`);
4. drops regions shorter than `--min-clip` (8s), splits longer than
   `--max-clip` (45s), and keeps the top `--max-clips` (5) by mean loudness;
5. burns in a generic label caption for all auto clips:
   `QAT · AUTO CUT · LOUDNESS HIGHLIGHT`.

Auto-cut captions are **not transcripts**. There is no speech recognition. Use
`--auto-caption "YOUR ON-SCREEN LABEL"` to change the generic label (it cannot
be empty). If no region crosses the threshold, lower `--threshold` (for
example `-30`) or use a manifest. Auto-detect requires an audio track.

### Options, output and limits

- Input: local `VOD` path. Output files are named
  `clip_01_00m02s-00m08s.mp4` (manifest) or `auto_01_…mp4` (auto-detect).
- `--out-dir` defaults to `./clips`; outputs are created there. Existing
  outputs are refused unless `--overwrite` is passed.
- `--dry-run` prints the plan (times, captions, names) and renders nothing.
- `--font PATH` overrides the caption font. Defaults try Segoe UI Bold /
  Bahnschrift / Arial Bold on Windows, common bold fonts on macOS/Linux.
  If no font is found, or your captions need a script/glyph the default lacks
  (for example Arabic), pass a font that contains the glyphs. Text shaping uses
  FFmpeg's drawtext; the helper writes UTF-8 caption text files with LF line
  endings.
- Captions wrap at about 24–27 characters and are limited to four lines; very
  long captions are shortened with an ellipsis. Keep captions short for the
  cleanest result.
- Output is 1080×1920, libx264 CRF 19, `yuv420p`, AAC 192k target at 48 kHz,
  `+faststart`, original metadata stripped. The full source frame is kept
  (scaled and centred); there is no smart crop or face tracking.
- FFmpeg is required. If it is missing, or lacks `drawtext` or `libx264`, the
  helper exits with a clear message and non-zero status. No partial further
  clips are attempted after an FFmpeg error. `--ffmpeg PATH` points to an
  explicit binary.

## Quick sanity checks

```powershell
python -m py_compile stream-studio\telemetry_ws.py stream-studio\slice_clip.py
python stream-studio\telemetry_ws.py --demo --once
python stream-studio\slice_clip.py .\VOD.mp4 --manifest .\manifest.json --dry-run
```

`hud.html` is self-contained: no external `http(s)` script, font, image, or
stylesheet URLs. `ws://localhost:8765` is the only network endpoint it opens,
and only when not in `?demo=1` mode.

## Out of scope

No OBS control API, no streaming/recording automation, no posting to
YouTube/Twitch/X, no editing UI, no chat integration, no persistent config, no
authentication, no speech-to-text, no upload, no credentials. Nothing here is
part of v1.0/v1.1's product claim surface; treat it as a local production aid.
