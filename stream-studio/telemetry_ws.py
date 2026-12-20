#!/usr/bin/env python3
"""Local, read-only telemetry bridge for the QAT Stream Studio HUD.

The server binds to 127.0.0.1 only and speaks a small JSON protocol:

    {"type": "telemetry", "ts": 1766240000.0, "host": "...",
     "mode": "live", "demo": false, "source": "local",
     "metrics": {...}, "events": [{"ts": 0, "level": "info",
                                   "source": "...", "message": "..."}]}

Live mode reads only:
  * the JSON output of one local ``qat doctor --json`` invocation at startup;
  * optional CPU/memory percentages from ``psutil``, when it is installed.

It never reads browser data, cookies, credential files, or environment
secrets. The qat doctor child process receives a small allow-listed
environment with credential-like variables removed. It never makes outbound
network requests. ``--demo`` reads no machine data at all.

Requires: Python 3.10+, websockets (psutil is optional).
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import errno
import json
import math
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_INTERVAL = 2.0
DEFAULT_QAT_EXE = "qat"

try:
    import psutil as _psutil
except Exception:  # pragma: no cover - optional dependency
    _psutil = None


# These are the only environment variables passed to the qat child. In
# particular, API keys, tokens, cookies, and other credentials are not passed.
_SAFE_ENV_KEYS = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "TMPDIR",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LOCALAPPDATA",
    "APPDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMDATA",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "OS",
)

_CHECK_LABELS = {
    "ledger_integrity": "Ledger integrity",
    "wasm32_wasip2": "Wasm32-wasip2 target",
    "flutter_toolchain": "Flutter toolchain",
    "zword": "zword",
    "hud_release": "HUD release",
    "wsl2": "WSL2",
}

_METRIC_DEFAULTS: dict[str, Any] = {
    "cpu_pct": None,
    "cpu_count": None,
    "mem_pct": None,
    "mem_used_gb": None,
    "mem_total_gb": None,
    "gpu_pct": None,
    "gpu": None,
    "npu_pct": None,
    "npu": None,
    "backend": None,
    "backend_detail": None,
    "release": None,
    # This bridge never calls GitHub or any other network service. A live
    # producer may supply metrics.stars; this one deliberately sends null.
    "stars": None,
}


def _event(ts: float, level: str, source: str, message: str) -> dict[str, Any]:
    return {
        "ts": round(float(ts), 3),
        "level": level,
        "source": source,
        "message": message,
    }


def _clean_text(value: Any, limit: int = 180) -> str | None:
    """Return a short single-line string, rejecting absolute paths."""
    if not isinstance(value, str):
        return None
    text = re.sub(r"\s+", " ", value).strip()
    if not text:
        return None
    if (
        re.match(r"^[A-Za-z]:[\\/]", text)
        or text.startswith("/")
        or re.search(r"(^|[\\/])Users[\\/]", text, re.IGNORECASE)
    ):
        return None
    return text[:limit]


def _detail_text(detail: Any) -> str | None:
    if isinstance(detail, dict):
        for key in ("reason", "message", "state"):
            candidate = _clean_text(detail.get(key))
            if candidate:
                return candidate
        return None
    return _clean_text(detail)


def _check_label(name: str) -> str:
    return _CHECK_LABELS.get(name, name.replace("_", " ").strip().capitalize() or "check")


def _safe_hostname() -> str:
    try:
        name = platform.node() or socket.gethostname()
    except Exception:
        name = ""
    name = re.sub(r"\s+", " ", str(name)).strip()
    return name[:120] or "unknown-host"


def _safe_env() -> dict[str, str]:
    return {key: os.environ[key] for key in _SAFE_ENV_KEYS if key in os.environ}


def _resolve_qat(qat_exe: str) -> str | None:
    candidate = Path(qat_exe).expanduser()
    if candidate.is_file():
        return str(candidate.resolve())
    found = shutil.which(qat_exe)
    return str(Path(found).resolve()) if found else None


def run_doctor(qat_exe: str = DEFAULT_QAT_EXE, timeout: float = 30.0) -> tuple[dict[str, Any] | None, str | None]:
    """Run `qat doctor --json` once and return (document, error)."""
    resolved = _resolve_qat(qat_exe)
    if resolved is None:
        if any(sep and sep in qat_exe for sep in (os.sep, os.altsep)):
            return None, f"qat doctor unavailable: '{qat_exe}' was not found"
        return None, f"qat doctor unavailable: '{qat_exe}' was not found on PATH"

    try:
        completed = subprocess.run(
            [resolved, "doctor", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=_safe_env(),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"qat doctor timed out after {timeout:.0f}s"
    except OSError as exc:
        return None, f"qat doctor could not start: {exc.strerror or exc}"

    stdout = (completed.stdout or "").strip()
    if not stdout:
        return None, f"qat doctor returned no JSON (exit {completed.returncode})"
    try:
        document = json.loads(stdout)
    except json.JSONDecodeError:
        return None, f"qat doctor returned invalid JSON (exit {completed.returncode})"
    if not isinstance(document, dict):
        return None, "qat doctor returned JSON that is not an object"
    return document, None


def metrics_from_doctor(document: dict[str, Any]) -> dict[str, Any]:
    """Extract only the non-secret display fields the HUD knows how to show."""
    metrics: dict[str, Any] = {}
    runtime = document.get("runtime") if isinstance(document.get("runtime"), dict) else {}
    hardware = document.get("hardware") if isinstance(document.get("hardware"), dict) else {}
    local_backend = runtime.get("local_backend") if isinstance(runtime.get("local_backend"), dict) else {}

    version = document.get("version")
    if isinstance(version, (str, int, float)) and not isinstance(version, bool):
        release = _clean_text(str(version), 80)
        if release:
            metrics["release"] = release

    route_label = runtime.get("route_label")
    if not isinstance(route_label, str):
        route = runtime.get("route")
        if isinstance(route, dict):
            route_label = route.get("label") or route.get("kind")
    backend = _clean_text(route_label, 80) if isinstance(route_label, str) else None
    if backend:
        metrics["backend"] = backend

    detail_parts: list[str] = []
    for key in ("embedding_backend", "anomaly_backend"):
        value = local_backend.get(key)
        if isinstance(value, str) and value.strip():
            detail_parts.append(value.strip())
    if detail_parts:
        metrics["backend_detail"] = " / ".join(detail_parts[:2])[:140]

    gpus = hardware.get("gpus")
    if isinstance(gpus, list):
        gpu = next((item.strip() for item in gpus if isinstance(item, str) and item.strip()), None)
        if gpu:
            metrics["gpu"] = gpu[:120]

    npus = hardware.get("npus")
    if isinstance(npus, list):
        npu = next((item.strip() for item in npus if isinstance(item, str) and item.strip()), None)
        if npu:
            metrics["npu"] = npu[:120]

    return metrics


def events_from_doctor(document: dict[str, Any], ts: float) -> list[dict[str, Any]]:
    """Build a short, path-free event log from doctor checks and warnings."""
    events: list[dict[str, Any]] = []
    checks = document.get("checks")
    checks = [item for item in checks if isinstance(item, dict)] if isinstance(checks, list) else []

    passed = sum(1 for check in checks if check.get("ok") is True)
    total = len(checks)
    if total:
        events.append(
            _event(
                ts,
                "info",
                "QAT DOCTOR",
                f"qat doctor complete - {passed}/{total} checks passing",
            )
        )

    ledger = next((check for check in checks if check.get("name") == "ledger_integrity"), None)
    if isinstance(ledger, dict) and ledger.get("ok") is True:
        events.append(_event(ts, "info", "QAT DOCTOR", "Ledger integrity verified"))

    for check in checks:
        if check.get("ok") is not False:
            continue
        name = str(check.get("name") or "check")
        label = _check_label(name)
        detail = _detail_text(check.get("detail"))
        if detail is None and isinstance(check.get("detail"), dict):
            detail = _detail_text(check["detail"].get("reason"))
        message = f"{label} - {detail}" if detail else f"{label} check did not pass"
        level = "error" if check.get("required") is True else "warn"
        events.append(_event(ts, level, "QAT DOCTOR", message))

    warnings = document.get("warnings")
    if isinstance(warnings, list):
        for warning in warnings[:2]:
            text = _clean_text(warning)
            if text:
                events.append(_event(ts, "warn", "QAT DOCTOR", text))

    return events


def _psutil_sample(ps: Any, blocking_cpu: bool = False) -> dict[str, Any]:
    """Read CPU and memory percentages from psutil when available."""
    result: dict[str, Any] = {}
    if ps is None:
        return result

    try:
        cpu = float(ps.cpu_percent(interval=0.25 if blocking_cpu else None))
        if math.isfinite(cpu):
            result["cpu_pct"] = round(max(0.0, min(100.0, cpu)), 1)
    except Exception:
        pass

    try:
        memory = ps.virtual_memory()
        percent = float(memory.percent)
        if math.isfinite(percent):
            result["mem_pct"] = round(max(0.0, min(100.0, percent)), 1)
        total = float(memory.total)
        available = float(memory.available)
        if math.isfinite(total) and total > 0 and math.isfinite(available):
            result["mem_used_gb"] = round(max(0.0, total - available) / 1_000_000_000, 1)
            result["mem_total_gb"] = round(total / 1_000_000_000, 1)
    except Exception:
        pass

    try:
        logical = ps.cpu_count(logical=True)
        if isinstance(logical, int) and logical > 0:
            result["cpu_count"] = logical
    except Exception:
        pass

    return result


class TelemetrySource:
    """Builds telemetry payloads. Reads machine data once per live sample."""

    def __init__(self, qat_exe: str = DEFAULT_QAT_EXE, demo: bool = False) -> None:
        self.demo = demo
        self.started = time.time()
        self._tick = 0
        # Do not even inspect the machine hostname in synthetic demo mode.
        self._host = "DEMO-HOST" if demo else _safe_hostname()
        self._ps = None if demo else _psutil
        self._static_metrics: dict[str, Any] = {}
        self.events: list[dict[str, Any]] = []
        self.doctor_error: str | None = None

        if demo:
            return

        if self._ps is not None:
            try:
                # Prime psutil's non-blocking CPU counter. Subsequent samples
                # then report the mean since the previous call.
                self._ps.cpu_percent(interval=None)
            except Exception:
                self._ps = None

        now = time.time()
        document, error = run_doctor(qat_exe)
        if document is not None:
            self._static_metrics = metrics_from_doctor(document)
            self.events.extend(events_from_doctor(document, now))
        else:
            self.doctor_error = error
            self.events.append(_event(now, "warn", "QAT DOCTOR", error or "qat doctor unavailable"))

        if self._ps is None:
            self.events.append(
                _event(
                    now,
                    "warn",
                    "HOST SENSOR",
                    "psutil not installed - CPU and memory are unavailable until it is installed",
                )
            )

    def _demo_payload(self) -> dict[str, Any]:
        self._tick += 1
        now = time.time()
        t = now - self.started
        cpu = 39.0 + 13.0 * math.sin(t * 0.55) + 4.0 * math.sin(t * 1.8 + 0.6)
        mem = 61.0 + 2.8 * math.sin(t * 0.23)
        gpu = 44.0 + 19.0 * math.sin(t * 0.42 + 1.2)
        events = [
            _event(now - 1.0, "info", "DEMO", "Synthetic heartbeat - no machine was read."),
            _event(
                now - 9.0,
                "info",
                "DEMO",
                "Synthetic evidence event - not a QAT ledger record.",
            ),
            _event(
                now - 18.0,
                "warn",
                "DEMO",
                "Synthetic warning to preview the event-log layout.",
            ),
        ]
        metrics = dict(_METRIC_DEFAULTS)
        metrics.update(
            {
                "cpu_pct": round(max(0.0, cpu), 1),
                "cpu_count": 8,
                "mem_pct": round(max(0.0, mem), 1),
                "mem_used_gb": 9.8,
                "mem_total_gb": 16.0,
                "gpu": "DEMO GPU - synthetic sensor",
                "gpu_pct": round(max(0.0, gpu), 1),
                "npu": "DEMO NPU - synthetic sensor",
                "backend": "demo:synthetic",
                "backend_detail": "Synthetic feed - not a real QAT run",
                "release": "1.0.0-demo",
                "stars": 1284,
            }
        )
        return {
            "type": "telemetry",
            "ts": round(now, 3),
            "host": "DEMO-HOST",
            "mode": "demo",
            "demo": True,
            "source": "synthetic",
            "metrics": metrics,
            "events": events,
        }

    def sample(self, blocking_cpu: bool = False) -> dict[str, Any]:
        if self.demo:
            return self._demo_payload()

        now = time.time()
        metrics = dict(_METRIC_DEFAULTS)
        metrics.update(self._static_metrics)
        metrics.update(_psutil_sample(self._ps, blocking_cpu=blocking_cpu))
        return {
            "type": "telemetry",
            "ts": round(now, 3),
            "host": self._host,
            "mode": "live",
            "demo": False,
            "source": "local",
            "metrics": metrics,
            "events": list(self.events),
        }


def _load_ws_serve() -> Callable[..., Any]:
    """Import server API across websockets 12-17."""
    try:
        from websockets.asyncio.server import serve
        return serve
    except ImportError:
        try:
            from websockets.server import serve
            return serve
        except ImportError as exc:
            raise SystemExit(
                "Missing dependency 'websockets'. Run: "
                "python -m pip install -r stream-studio/requirements.txt"
            ) from exc


async def _safe_send(websocket: Any, message: str) -> bool:
    try:
        await websocket.send(message)
        return True
    except Exception:
        return False


async def serve_forever(
    source: TelemetrySource,
    port: int,
    interval: float,
    ws_serve: Callable[..., Any],
) -> None:
    clients: set[Any] = set()
    latest = json.dumps(source.sample(), ensure_ascii=True, separators=(",", ":"))

    async def handler(websocket: Any) -> None:
        clients.add(websocket)
        print(f"client connected ({len(clients)} active)", flush=True)
        try:
            await websocket.send(latest)
            await websocket.wait_closed()
        except Exception:
            pass
        finally:
            clients.discard(websocket)
            print(f"client disconnected ({len(clients)} active)", flush=True)

    async def broadcast_loop() -> None:
        nonlocal latest
        while True:
            await asyncio.sleep(interval)
            try:
                latest = json.dumps(source.sample(), ensure_ascii=True, separators=(",", ":"))
            except Exception as exc:  # keep the bridge alive on a transient sensor error
                print(f"warning: telemetry sample skipped: {exc}", file=sys.stderr)
                continue
            for websocket in list(clients):
                if not await _safe_send(websocket, latest):
                    clients.discard(websocket)

    async with ws_serve(
        handler,
        HOST,
        port,
        ping_interval=20,
        ping_timeout=20,
        max_size=1_048_576,
    ):
        print("QAT Stream Studio telemetry bridge", flush=True)
        print(f"  WebSocket : ws://{HOST}:{port} (loopback only)", flush=True)
        if source.demo:
            print("  Mode      : DEMO - synthetic values; no machine data is read", flush=True)
        else:
            print("  Mode      : LIVE - local read-only; qat doctor read once at startup", flush=True)
        print("  Stop      : Ctrl+C", flush=True)

        broadcaster = asyncio.create_task(broadcast_loop())
        try:
            await asyncio.Future()
        finally:
            broadcaster.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await broadcaster


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="telemetry_ws.py",
        description=(
            "Local WebSocket telemetry for stream-studio/hud.html. "
            "Binds 127.0.0.1:8765 only; makes no outbound network calls."
        ),
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="emit clearly labelled synthetic telemetry; reads no qat or machine state",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"loopback port (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=DEFAULT_INTERVAL,
        help=f"seconds between telemetry samples (default: {DEFAULT_INTERVAL})",
    )
    parser.add_argument(
        "--qat-exe",
        default=DEFAULT_QAT_EXE,
        metavar="PATH",
        help=(
            "qat executable to call once with 'doctor --json' "
            f"(default: {DEFAULT_QAT_EXE} on PATH; local builds: target/release/qat.exe)"
        ),
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="print one telemetry payload as JSON and exit (does not start a server)",
    )
    return parser


def use_utf8_stdio() -> None:
    """Keep non-ASCII hostnames and messages readable on Windows terminals."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def main(argv: list[str] | None = None) -> int:
    use_utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if not 0.5 <= args.interval <= 60:
        parser.error("--interval must be between 0.5 and 60 seconds")

    ws_serve = None if args.once else _load_ws_serve()
    source = TelemetrySource(qat_exe=args.qat_exe, demo=args.demo)

    for event in source.events:
        if event.get("level") in ("warn", "error"):
            print(f"notice: {event['message']}", file=sys.stderr)
    if args.demo:
        print("notice: DEMO mode - all telemetry is synthetic; no machine data is read", file=sys.stderr)

    if args.once:
        print(json.dumps(source.sample(blocking_cpu=True), ensure_ascii=True, indent=2))
        return 0

    try:
        asyncio.run(serve_forever(source, args.port, args.interval, ws_serve))
    except OSError as exc:
        if getattr(exc, "errno", None) in (errno.EADDRINUSE, 10048):
            print(
                f"error: ws://{HOST}:{args.port} is already in use. "
                "Stop the other process or pass a different --port.",
                file=sys.stderr,
            )
            return 2
        print(f"error: could not start WebSocket server: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nStopped.", flush=True)
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
