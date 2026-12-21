#!/usr/bin/env python3
"""Generate QAT's Silicon & Benchmark Verdict Card from local evidence.

Stdlib-only and read-only with respect to the host: this script invokes
``qat doctor --json`` (never ``--fix``), reads the recorded qat-brain T0
latency evidence, and writes only the SVG and Markdown paths requested on the
command line. No network access and no third-party packages.

Example:

    python scripts/verdict_card.py \
        --out docs/assets/qat-verdict.svg \
        --md docs/SILICON_TELEMETRY.md
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any


MISSING = "not measured / unavailable"

# The four-colour verdict-card palette. Everything in the SVG uses these
# colours (with opacity) so the card stays on-palette on any renderer.
BG = "#040507"
RED = "#C8281E"
CYAN = "#00E5FF"
INK = "#D9DCE1"

SANS = "'Segoe UI', 'Inter', 'Helvetica Neue', Arial, sans-serif"
MONO = "'Cascadia Mono', 'Consolas', 'SFMono-Regular', Menlo, monospace"


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------


def esc(value: Any) -> str:
    """XML/HTML-escape a value for text or a double-quoted attribute."""
    return html.escape("" if value is None else str(value), quote=True)


def fmt_num(value: Any) -> str:
    """Format a JSON number exactly as recorded, with thousands separators."""
    if value is None or isinstance(value, bool):
        return MISSING
    if isinstance(value, int):
        return f"{value:,}"
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return MISSING
        return f"{value:,}"
    return str(value)


def fmt_ns(value: Any) -> str:
    if value is None or isinstance(value, bool):
        return MISSING
    return f"{fmt_num(value)} ns"


def fmt_bool(value: Any) -> str:
    if value is None:
        return MISSING
    return "true" if value else "false"


def get_path(obj: Any, *keys: str, default: Any = None) -> Any:
    current = obj
    for key in keys:
        if not isinstance(current, dict):
            return default
        current = current.get(key)
        if current is None:
            return default
    return current


def first_nonempty(*values: Any) -> Any:
    for value in values:
        if value is not None and str(value).strip():
            return value
    return None


def wrap_text(text: Any, width: int, max_lines: int = 2) -> list[str]:
    """Word-wrap for SVG text; deliberately simple and deterministic."""
    words = str(text).split()
    if not words:
        return [""]
    lines: list[str] = []
    current = ""
    for word in words:
        candidate = word if not current else f"{current} {word}"
        if len(candidate) <= width:
            current = candidate
            continue
        if current:
            lines.append(current)
        current = word
        while len(current) > width and len(lines) < max_lines - 1:
            lines.append(current[:width])
            current = current[width:]
    if current:
        lines.append(current)
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        lines[-1] = lines[-1][: max(0, width - 1)].rstrip() + "…"
    return lines or [""]


def fit_font(text: str, max_width: float, base: float, *, mono: bool = False,
             minimum: float = 8.4) -> float:
    """Shrink a single line just enough to fit a measured-by-estimate width."""
    per_char = 0.60 if mono else 0.55
    estimate = max(1, len(text)) * per_char
    return max(minimum, min(base, max_width / estimate))


def display_path(repo: Path, target: Path | str | None) -> str:
    if target is None:
        return MISSING
    try:
        resolved = Path(target).resolve()
        return resolved.relative_to(repo.resolve()).as_posix()
    except Exception:
        return str(target).replace("\\", "/")


# ---------------------------------------------------------------------------
# Reading evidence
# ---------------------------------------------------------------------------


def run_command(argv: list[str], cwd: Path, timeout: int) -> tuple[int | None, str, str]:
    try:
        completed = subprocess.run(
            argv,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return completed.returncode, completed.stdout or "", completed.stderr or ""
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, "", f"{type(exc).__name__}: {exc}"


def parse_json_object(text: str) -> Any:
    """Return the first JSON value found in a stream of text, or None."""
    if not text:
        return None
    stripped = text.strip()
    try:
        return json.loads(stripped)
    except Exception:
        pass
    decoder = json.JSONDecoder()
    for index, char in enumerate(text):
        if char != "{":
            continue
        try:
            value, _ = decoder.raw_decode(text[index:])
            return value
        except Exception:
            continue
    return None


def find_qat(repo: Path, override: str | None) -> Path | None:
    if override:
        candidate = Path(override)
        if not candidate.is_absolute():
            candidate = repo / candidate
        return candidate if candidate.exists() else None
    candidates = [
        repo / "target" / "release" / "qat.exe",
        repo / "target" / "release" / "qat",
        repo / "target" / "debug" / "qat.exe",
        repo / "target" / "debug" / "qat",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    found = shutil.which("qat") or shutil.which("qat.exe")
    return Path(found) if found else None


def _text_checks_to_doc(text: str) -> dict[str, Any]:
    """Parse the human-readable `qat doctor` output into the JSON-ish shape."""
    doc: dict[str, Any] = {
        "checks": [],
        "hardware": {},
        "runtime": {"local_backend": {}},
        "wsl2": {},
        "linux_ring0": {},
        "warnings": [],
        "_text_mode": True,
    }
    version = re.search(r"^QAT\s+(\S+)\s+doctor\s*$", text, re.MULTILINE)
    if version:
        doc["version"] = version.group(1)
    generated = re.search(r"^generated:\s*(\S+)", text, re.MULTILINE)
    if generated:
        doc["generated_utc"] = generated.group(1)

    in_warnings = False
    for line in text.splitlines():
        check = re.match(r"^\s+\[(OK|WARN|FAIL)\s*\]\s+(\S+)\s*(.*)$", line)
        if check:
            state, name, detail = check.groups()
            parsed_detail: Any = detail.strip()
            if parsed_detail.startswith("{"):
                parsed_detail = parse_json_object(parsed_detail) or parsed_detail
            doc["checks"].append(
                {
                    "name": name,
                    "ok": state == "OK",
                    "detail": parsed_detail,
                    "required": False,
                }
            )
            if name == "wsl2" and isinstance(parsed_detail, dict):
                doc["wsl2"] = parsed_detail
            continue
        if line.strip() == "WARNINGS":
            in_warnings = True
            continue
        if in_warnings:
            stripped = line.strip()
            if stripped.startswith("- "):
                doc["warnings"].append(stripped[2:].strip())
            elif stripped:
                in_warnings = False
        gpu = re.match(r"^\s*GPUs:\s*(.*)$", line)
        if gpu:
            items = [item.strip() for item in gpu.group(1).split(";") if item.strip()]
            doc["hardware"]["gpus"] = items
            continue
        npu = re.match(r"^\s*NPUs:\s*(.*)$", line)
        if npu:
            items = [item.strip() for item in npu.group(1).split(";") if item.strip()]
            doc["hardware"]["npus"] = items
            continue

    lb = doc["runtime"]["local_backend"]
    ort = re.search(r"local ORT:\s*available=(true|false)", text)
    if ort:
        lb["ort_runtime_available"] = ort.group(1) == "true"
    dm = re.search(
        r"DirectML:\s*build=(true|false)\s+active=(true|false)\s+cpu_fallback=(true|false)",
        text,
    )
    if dm:
        lb["directml_build_supported"] = dm.group(1) == "true"
        lb["directml_active"] = dm.group(2) == "true"
        lb["cpu_fallback_used"] = dm.group(3) == "true"
        doc["hardware"]["directml_build_supported"] = dm.group(1) == "true"
    ring0 = re.search(
        r"^LINUX / RING-0\s*\n\s*status:\s*(\S+)\s*[—–-]\s*(.+)$",
        text,
        re.MULTILINE,
    )
    if ring0:
        doc["linux_ring0"] = {"status": ring0.group(1), "reason": ring0.group(2).strip()}
    return doc


def read_doctor(repo: Path, qat: Path | None, timeout: int) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    meta: dict[str, Any] = {
        "mode": "unavailable",
        "command": "qat doctor",
        "exit_code": None,
        "error": None,
    }
    if qat is None:
        meta["error"] = "qat executable not found"
        return None, meta
    rc, out, err = run_command([str(qat), "doctor", "--json"], repo, timeout)
    if rc == 0:
        parsed = parse_json_object(out)
        if isinstance(parsed, dict) and any(key in parsed for key in ("hardware", "checks", "runtime")):
            meta.update({"mode": "json", "exit_code": rc, "error": None})
            return parsed, meta
        meta["error"] = "qat doctor --json did not return a JSON report"
    else:
        meta["error"] = (err or out or f"exit {rc}").strip().splitlines()[-1:][0] if (err or out) else f"exit {rc}"
    # Documented fallback: parse the human-readable doctor output.
    rc_text, out_text, err_text = run_command([str(qat), "doctor"], repo, timeout)
    if rc_text == 0 and out_text.strip():
        parsed = _text_checks_to_doc(out_text)
        meta.update({"mode": "text", "exit_code": rc_text, "error": None})
        return parsed, meta
    if not meta["error"]:
        meta["error"] = (err_text or out_text).strip() or "qat doctor produced no usable output"
    return None, meta


def parse_latency_report(text: str) -> dict[str, Any] | None:
    decoder = json.JSONDecoder()
    index = 0
    while index < len(text):
        if text[index] != "{":
            index += 1
            continue
        try:
            value, end = decoder.raw_decode(text[index:])
        except Exception:
            index += 1
            continue
        if (
            isinstance(value, dict)
            and isinstance(value.get("decide_parsed_request"), dict)
            and isinstance(value.get("decide_json_parse_plus_decide"), dict)
        ):
            return value
        index += end
    return None


def read_latency_evidence(repo: Path, log_path: Path, timeout: int) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Read the recorded latency log, or run the built example if it is absent."""
    meta: dict[str, Any] = {
        "mode": "unavailable",
        "path": log_path,
        "recorded_at": None,
        "exit_code": None,
        "header_host": None,
        "header_cpu": None,
        "header_os": None,
        "header_rustc": None,
        "error": None,
    }
    if log_path.exists():
        try:
            text = log_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            text = ""
            meta["error"] = f"could not read latency log: {exc}"
        recorded = re.search(r"^recorded_at:\s*(.+)$", text, re.MULTILINE)
        if recorded:
            meta["recorded_at"] = recorded.group(1).strip()
        exit_code = re.search(r"^exit_code:\s*(\d+)", text, re.MULTILINE)
        if exit_code:
            meta["exit_code"] = int(exit_code.group(1))
        for line in text.splitlines():
            if not line.startswith("host:"):
                continue
            for part in line[len("host:"):].split(";"):
                key, _, value = part.partition(":")
                key = key.strip().lower()
                value = value.strip()
                if key == "host":
                    meta["header_host"] = value
                elif key == "cpu":
                    meta["header_cpu"] = value
                elif key == "os":
                    meta["header_os"] = value
                elif key == "rustc":
                    meta["header_rustc"] = value
        report = parse_latency_report(text)
        if report is not None:
            meta["mode"] = "log"
            return report, meta
        if not meta["error"]:
            meta["error"] = "latency log did not contain a complete JSON report"

    # Fallback: the release example, if a built binary is present (no build is
    # ever launched from this read-only generator).
    candidates = [
        repo / "target" / "release" / "examples" / "measure_latency.exe",
        repo / "target" / "release" / "examples" / "measure_latency",
        repo / "target" / "debug" / "examples" / "measure_latency.exe",
        repo / "target" / "debug" / "examples" / "measure_latency",
    ]
    fixture = repo / "crates" / "qat-brain" / "fixtures" / "allow.json"
    for example in candidates:
        if not example.is_file():
            continue
        argv = [str(example)]
        if fixture.is_file():
            argv.append(str(fixture))
        rc, out, err = run_command(argv, repo, max(timeout, 120))
        report = parse_latency_report(out) if rc == 0 else None
        if report is not None:
            meta.update(
                {
                    "mode": "example",
                    "path": example,
                    "exit_code": rc,
                    "header_host": get_path(report, "host", "hostname"),
                    "error": None,
                }
            )
            return report, meta
        meta["error"] = (err or out or f"measure_latency exited {rc}").strip().splitlines()[-1:][0]
    return None, meta


def read_windows_cpu_name() -> str | None:
    """Best-effort real CPU name from the local Windows registry (read-only)."""
    if os.name != "nt":
        return None
    try:
        import winreg  # type: ignore

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        ) as key:
            value, _ = winreg.QueryValueEx(key, "ProcessorNameString")
        cleaned = " ".join(str(value).split())
        return cleaned or None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Normalising the two evidence sources into one shared report context
# ---------------------------------------------------------------------------


def build_context(repo: Path, qat: Path | None, latency_log: Path, timeout: int) -> dict[str, Any]:
    started = dt.datetime.now(dt.timezone.utc)
    doctor, doctor_meta = read_doctor(repo, qat, timeout)
    latency, latency_meta = read_latency_evidence(repo, latency_log, timeout)
    doc = doctor or {}
    lat = latency or {}
    hw = doc.get("hardware") if isinstance(doc.get("hardware"), dict) else {}
    runtime = doc.get("runtime") if isinstance(doc.get("runtime"), dict) else {}
    local_backend = runtime.get("local_backend") if isinstance(runtime.get("local_backend"), dict) else {}

    # ---- host + date ------------------------------------------------------
    latency_host = get_path(lat, "host", "hostname") or latency_meta.get("header_host")
    host = first_nonempty(latency_host, platform.node()) or MISSING
    doctor_generated = doc.get("generated_utc") or None
    latency_measured = lat.get("measured_at_utc") or latency_meta.get("recorded_at") or None
    date_source = doctor_generated or latency_measured or started.strftime("%Y-%m-%dT%H:%M:%SZ")
    date_utc = str(date_source)[:10]

    # ---- latency statistics ----------------------------------------------
    parsed_node = lat.get("decide_parsed_request") if isinstance(lat.get("decide_parsed_request"), dict) else {}
    json_node = lat.get("decide_json_parse_plus_decide") if isinstance(lat.get("decide_json_parse_plus_decide"), dict) else {}

    def stat_block(node: dict[str, Any]) -> dict[str, Any]:
        per = node.get("per_decision_ns") if isinstance(node.get("per_decision_ns"), dict) else {}
        return {key: per.get(key) for key in ("min", "median", "mean", "p95", "p99", "max")}

    parsed_stats = stat_block(parsed_node)
    json_stats = stat_block(json_node)
    latency_ready = parsed_stats.get("median") is not None and json_stats.get("median") is not None
    iterations = parsed_node.get("iterations")
    if iterations is None:
        iterations = json_node.get("iterations")
    warmup = lat.get("warmup_iterations")
    harness = lat.get("harness") or (
        display_path(repo, latency_meta.get("path")) if latency_meta.get("mode") == "example" else None
    )
    fixture = lat.get("fixture")

    # ---- CPU name ---------------------------------------------------------
    header_cpu = latency_meta.get("header_cpu")
    registry_cpu = None if header_cpu else read_windows_cpu_name()
    platform_cpu = None
    if not header_cpu and not registry_cpu:
        try:
            candidate = platform.processor().strip()
            platform_cpu = candidate if candidate and candidate.lower() != "unknown" else None
        except Exception:
            platform_cpu = None
    cpu_name = first_nonempty(header_cpu, registry_cpu, platform_cpu)
    if header_cpu:
        cpu_note = "qat-brain T0 timing host · latency log header"
    elif registry_cpu:
        cpu_note = "host CPU · Windows registry ProcessorNameString"
    elif platform_cpu:
        cpu_note = "host CPU · platform.processor()"
    else:
        cpu_note = MISSING
    cpu_measured = bool(cpu_name) and latency_ready
    cpu_status = "MEASURED" if cpu_measured else ("DETECTED" if cpu_name else MISSING.upper())
    cpu_value = fmt_ns(parsed_stats.get("median")) if latency_ready else MISSING
    cpu_right = f"{fmt_num(iterations)} iterations" if iterations is not None else MISSING

    # ---- GPU / NPU --------------------------------------------------------
    gpu_list = hw.get("gpus") if isinstance(hw.get("gpus"), list) else None
    npu_list = hw.get("npus") if isinstance(hw.get("npus"), list) else None
    gpu_names = " · ".join(str(item) for item in gpu_list) if gpu_list else ("none reported" if gpu_list == [] else MISSING)
    npu_names = " · ".join(str(item) for item in npu_list) if npu_list else ("none reported" if npu_list == [] else MISSING)

    directml_build = first_nonempty(
        local_backend.get("directml_build_supported"), hw.get("directml_build_supported")
    )
    directml_attempted = local_backend.get("directml_attempted")
    directml_active = local_backend.get("directml_active")
    cpu_fallback_used = local_backend.get("cpu_fallback_used")
    intel_npu_candidate = hw.get("intel_npu_candidate")
    intel_arc_igpu = hw.get("intel_arc_igpu")
    nvidia_cuda_candidate = hw.get("nvidia_cuda_candidate")

    if gpu_list is None:
        gpu_status = MISSING.upper()
    elif not gpu_list:
        gpu_status = "NOT DETECTED"
    elif directml_active is True:
        gpu_status = "DETECTED · DIRECTML ACTIVE"
    elif directml_attempted is True:
        gpu_status = "DETECTED · NOT ACTIVE"
    else:
        gpu_status = "DETECTED · NOT EXERCISED"

    if npu_list is None:
        npu_status = MISSING.upper()
    elif not npu_list:
        npu_status = "NOT DETECTED"
    else:
        npu_status = "DETECTED · NOT EXERCISED"

    directml_parts = [("build", directml_build), ("attempted", directml_attempted), ("active", directml_active)]
    if any(value is not None for _, value in directml_parts):
        gpu_note = "DirectML · " + " · ".join(f"{key}={fmt_bool(value)}" for key, value in directml_parts)
    else:
        gpu_note = MISSING

    if intel_npu_candidate is not None and npu_list is not None:
        npu_note = f"intel_npu_candidate: {fmt_bool(intel_npu_candidate)} · {len(npu_list)} listed by doctor"
    elif npu_list:
        npu_note = "reported by qat doctor"
    else:
        npu_note = MISSING

    gpu_right = f"DIRECTML ACTIVE: {fmt_bool(directml_active)}" if directml_active is not None else MISSING
    npu_right = "NOT EXERCISED" if npu_list else MISSING

    # ---- ONNX Runtime / models / backends ---------------------------------
    model_keys = [
        ("embedding", "embedding"),
        ("anomaly", "anomaly"),
        ("whisper_encoder", "whisper encoder"),
        ("whisper_decoder", "whisper decoder"),
    ]
    model_states: dict[str, str] = {}
    for key, label in model_keys:
        node = local_backend.get(key)
        if isinstance(node, dict) and node.get("state"):
            model_states[label] = str(node["state"]).strip().lower()
    models_known = bool(model_states)
    loaded_names = [label for label, state in model_states.items() if state == "loaded"]
    absent_names = [label for label, state in model_states.items() if state == "absent"]
    failed_names = [label for label, state in model_states.items() if state == "failed"]
    if models_known:
        loaded_text = f"{len(loaded_names)} / {len(model_states)} loaded"
        if not loaded_names and len(absent_names) == len(model_states):
            models_sub = "absent · " + ", ".join(absent_names)
        else:
            chunks: list[str] = []
            if loaded_names:
                chunks.append("loaded · " + ", ".join(loaded_names))
            if absent_names:
                chunks.append("absent · " + ", ".join(absent_names))
            if failed_names:
                chunks.append("failed · " + ", ".join(failed_names))
            models_sub = "; ".join(chunks) if chunks else MISSING
    else:
        loaded_text = MISSING
        models_sub = MISSING

    ort_available = local_backend.get("ort_runtime_available")
    ort_status = "available" if ort_available is True else ("unavailable" if ort_available is False else MISSING)
    ort_version = local_backend.get("ort_version")
    ort_error = local_backend.get("ort_runtime_error")
    if ort_version:
        ort_sub = str(ort_version)
    elif ort_error:
        ort_sub = f"ort_runtime_error: {ort_error}"
    else:
        ort_sub = MISSING

    if directml_active is True:
        directml_value = "active"
    elif directml_attempted is True:
        directml_value = "attempted · inactive"
    elif directml_build is True:
        directml_value = "supported · not attempted"
    elif directml_build is False:
        directml_value = "not supported"
    else:
        directml_value = MISSING
    dm_known = [
        ("build", directml_build),
        ("attempted", directml_attempted),
        ("active", directml_active),
        ("cpu_fallback", cpu_fallback_used),
    ]
    if any(value is not None for _, value in dm_known):
        directml_sub = " · ".join(f"{key}={fmt_bool(value)}" for key, value in dm_known)
    else:
        directml_sub = MISSING

    embedding_backend = local_backend.get("embedding_backend")
    anomaly_backend = local_backend.get("anomaly_backend")
    whisper_available = local_backend.get("whisper_available")

    if models_known and ort_available is not None:
        onnx_note = f"ORT {ort_status} · {loaded_text} · no GPU/NPU inference measured."
    else:
        onnx_note = f"ONNX state is {MISSING}."

    # ---- WSL2 / Ring-0 ----------------------------------------------------
    wsl = doc.get("wsl2") if isinstance(doc.get("wsl2"), dict) else {}
    ring0 = doc.get("linux_ring0") if isinstance(doc.get("linux_ring0"), dict) else {}
    wsl_state = wsl.get("state")
    wsl_exit = wsl.get("exit_code")
    wsl_reason = wsl.get("reason")
    wsl_value = (
        f"{wsl_state} · exit code {wsl_exit}"
        if wsl_state is not None and wsl_exit is not None
        else (str(wsl_state) if wsl_state is not None else MISSING)
    )
    ring0_status = ring0.get("status")
    ring0_value = str(ring0_status) if ring0_status else MISSING.upper()
    ring0_reason = ring0.get("reason") or MISSING
    warnings = doc.get("warnings") if isinstance(doc.get("warnings"), list) else []
    warning_lines = [str(item) for item in warnings if str(item).strip()]

    # ---- doctor checks ----------------------------------------------------
    checks = doc.get("checks") if isinstance(doc.get("checks"), list) else []
    if checks:
        checks_total = len(checks)
        checks_ok = sum(1 for c in checks if isinstance(c, dict) and c.get("ok") is True)
        warning_checks = [str(c.get("name")) for c in checks if isinstance(c, dict) and c.get("ok") is not True]
        checks_summary = f"{checks_ok}/{checks_total} checks ok"
        if warning_checks:
            checks_summary += " · warning: " + ", ".join(warning_checks)
    else:
        checks_total = None
        checks_ok = None
        warning_checks = []
        checks_summary = MISSING

    # ---- source labels ----------------------------------------------------
    qat_exe_display = display_path(repo, qat) if qat else "qat"
    if doctor_meta["mode"] == "json":
        doctor_command = f"{qat_exe_display} doctor --json"
    elif doctor_meta["mode"] == "text":
        doctor_command = f"{qat_exe_display} doctor (text fallback)"
    else:
        doctor_command = f"{qat_exe_display} doctor"

    latency_log_display = display_path(repo, latency_log)
    if latency_meta["mode"] == "example" and latency_meta.get("path"):
        latency_command = display_path(repo, latency_meta["path"])
    else:
        latency_command = latency_log_display
    latency_exit = latency_meta.get("exit_code")

    if doctor:
        doctor_detail = " · ".join(
            [
                f"generated_utc {doctor_generated or MISSING}",
                f"QAT {doc.get('version') or MISSING}",
                f"doctor ok={fmt_bool(doc.get('ok'))}",
                checks_summary,
            ]
        )
        if doctor_meta["mode"] == "text":
            doctor_detail = "text output fallback · " + doctor_detail
    else:
        doctor_detail = f"qat doctor {MISSING}"

    latency_detail = " · ".join(
        [
            f"measured_at_utc {latency_measured or MISSING}",
            f"exit_code {latency_exit if latency_exit is not None else MISSING}",
            f"harness {harness or MISSING}",
        ]
    )
    hash_line = " · ".join(
        [
            f"fixture {fixture or MISSING}",
            f"decision_hash {lat.get('decision_hash') or MISSING}",
            f"verdict {lat.get('verdict') or MISSING}",
        ]
    )

    # ---- assemble ---------------------------------------------------------
    ctx: dict[str, Any] = {
        "generated_at_utc": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": str(host),
        "date_utc": date_utc,
        "qat_version": str(doc.get("version") or MISSING),
        "doctor_generated_utc": doctor_generated or MISSING,
        "latency_measured_utc": latency_measured or MISSING,
        "doctor_mode": doctor_meta["mode"],
        "doctor_error": doctor_meta.get("error"),
        "latency_mode": latency_meta["mode"],
        "latency_error": latency_meta.get("error"),
        "cpu": {
            "name": cpu_name or MISSING,
            "status": cpu_status,
            "tone": "cyan",
            "note": cpu_note,
            "label": "T0 MEDIAN · PARSED REQUEST",
            "value": cpu_value,
            "value_suffix": " ns" if latency_ready else "",
            "right": cpu_right,
        },
        "gpu": {
            "name": gpu_names,
            "status": gpu_status,
            "tone": "red",
            "note": gpu_note,
            "label": "GPU INFERENCE",
            "value": "not measured",
            "value_suffix": "",
            "right": gpu_right,
            "count": len(gpu_list) if gpu_list is not None else None,
            "intel_arc_igpu": intel_arc_igpu,
            "nvidia_cuda_candidate": nvidia_cuda_candidate,
        },
        "npu": {
            "name": npu_names,
            "status": npu_status,
            "tone": "red",
            "note": npu_note,
            "label": "NPU INFERENCE",
            "value": "not measured",
            "value_suffix": "",
            "right": npu_right,
            "count": len(npu_list) if npu_list is not None else None,
            "intel_npu_candidate": intel_npu_candidate,
        },
        "latency": {
            "available": latency_ready,
            "parsed": parsed_stats,
            "json": json_stats,
            "iterations": iterations,
            "warmup": warmup,
            "measured": latency_measured or MISSING,
            "profile": lat.get("profile") or MISSING,
            "tier": lat.get("tier") or MISSING,
            "policy": lat.get("policy_version") or MISSING,
            "crate": lat.get("crate_version") or MISSING,
            "fixture": fixture or MISSING,
            "verdict": lat.get("verdict") or MISSING,
            "hash": lat.get("decision_hash") or MISSING,
            "harness": harness or MISSING,
            "note": lat.get("note") or "Per-decision timing excludes fixture file I/O. Values are nanoseconds on this host and run only.",
        },
        "onnx": {
            "ort_available": ort_available,
            "ort_status": ort_status,
            "ort_sub": ort_sub,
            "models_known": models_known,
            "loaded_names": loaded_names,
            "absent_names": absent_names,
            "failed_names": failed_names,
            "model_states": model_states,
            "loaded_text": loaded_text,
            "models_sub": models_sub,
            "embedding_backend": str(embedding_backend) if embedding_backend else MISSING,
            "anomaly_backend": str(anomaly_backend) if anomaly_backend else MISSING,
            "whisper_available": whisper_available,
            "directml_value": directml_value,
            "directml_sub": directml_sub,
            "directml_build": directml_build,
            "directml_attempted": directml_attempted,
            "directml_active": directml_active,
            "cpu_fallback_used": cpu_fallback_used,
            "note": onnx_note,
        },
        "wsl": {
            "state": wsl_state or MISSING,
            "exit_code": wsl_exit,
            "value": wsl_value,
            "reason": wsl_reason or MISSING,
            "ring0_status": ring0_value,
            "ring0_reason": ring0_reason,
            "warnings": warning_lines,
        },
        "checks": {
            "total": checks_total,
            "ok": checks_ok,
            "summary": checks_summary,
            "warning_names": warning_checks,
        },
        "sources": {
            "doctor_command": doctor_command,
            "doctor_detail": doctor_detail,
            "doctor_generated": doctor_generated or MISSING,
            "latency_command": latency_command,
            "latency_detail": latency_detail,
            "latency_hash_line": hash_line,
            "latency_exit": latency_exit,
            "latency_path": latency_log_display,
        },
    }
    return ctx


# ---------------------------------------------------------------------------
# SVG rendering
# ---------------------------------------------------------------------------


def svg_text(x: float, y: float, value: Any, *, size: float = 12, fill: str = INK,
             opacity: float | None = None, weight: int | None = None,
             anchor: str | None = None, mono: bool = False,
             spacing: float | None = None) -> str:
    attrs = [
        f'x="{x:g}"',
        f'y="{y:g}"',
        f'font-size="{size:g}"',
        f'fill="{fill}"',
        f'font-family="{MONO if mono else SANS}"',
    ]
    if opacity is not None:
        attrs.append(f'fill-opacity="{opacity:g}"')
    if weight is not None:
        attrs.append(f'font-weight="{weight}"')
    if anchor is not None:
        attrs.append(f'text-anchor="{anchor}"')
    if spacing is not None:
        attrs.append(f'letter-spacing="{spacing:g}"')
    return f'<text {" ".join(attrs)}>{esc(value)}</text>'


def svg_pill(right_x: float, top_y: float, label: str, *, tone: str = CYAN) -> str:
    width = max(62.0, len(label) * 6.15 + 24.0)
    x = right_x - width
    text_fill = CYAN if tone == CYAN else INK
    return (
        f'<g><rect x="{x:.1f}" y="{top_y:.1f}" width="{width:.1f}" height="23" rx="11.5" '
        f'fill="{tone}" fill-opacity="0.10" stroke="{tone}" stroke-opacity="0.72" stroke-width="1"/>'
        f'<text x="{x + width / 2:.1f}" y="{top_y + 15.6:.1f}" text-anchor="middle" '
        f'font-family="{MONO}" font-size="9.2" font-weight="700" letter-spacing="0.7" '
        f'fill="{text_fill}">{esc(label)}</text></g>'
    )


def star_points(cx: float, cy: float, outer: float, inner: float, points: int = 7,
                rotation: float = -90.0) -> str:
    coords = []
    for index in range(points * 2):
        radius = outer if index % 2 == 0 else inner
        angle = math.radians(rotation + index * 180.0 / points)
        coords.append(f"{cx + radius * math.cos(angle):.2f},{cy + radius * math.sin(angle):.2f}")
    return " ".join(coords)


def render_card(card: dict[str, Any], index: str, left: float, top: float,
                width: float, height: float) -> list[str]:
    parts: list[str] = []
    inner = width - 52
    accent = CYAN if card["tone"] == "cyan" else RED
    parts.append(
        f'<rect x="{left:g}" y="{top:g}" width="{width:g}" height="{height:g}" rx="14" '
        f'fill="{INK}" fill-opacity="0.028" stroke="{INK}" stroke-opacity="0.14" stroke-width="1"/>'
    )
    parts.append(
        f'<rect x="{left + 26:g}" y="{top + 1:g}" width="{width - 52:g}" height="2" rx="1" '
        f'fill="{accent}" fill-opacity="{0.9 if accent == CYAN else 0.85:g}"/>'
    )
    parts.append(
        svg_text(left + 26, top + 41, f"{index} / {card['kind']}", size=11.5, fill=CYAN,
                 weight=700, mono=True, spacing=1.6)
    )
    parts.append(svg_pill(left + width - 26, top + 23, card["status"], tone=accent))

    name_lines = wrap_text(card["name"], 34, max_lines=2)
    longest = max(len(line) for line in name_lines)
    name_size = 22.0 if longest <= 34 else max(15.0, 22.0 * 34.0 / longest)
    name_y = top + 86
    for offset, line in enumerate(name_lines):
        parts.append(
            svg_text(left + 26, name_y + offset * 27, line, size=name_size, fill=INK, weight=700)
        )
    sub_y = name_y + (len(name_lines) - 1) * 27 + 25
    sub_size = fit_font(card["note"], inner, 10.6, mono=True, minimum=8.2)
    parts.append(
        svg_text(left + 26, sub_y, card["note"], size=sub_size, fill=INK, opacity=0.58, mono=True)
    )

    divider_y = top + height - 85
    parts.append(
        f'<line x1="{left + 26:g}" y1="{divider_y:g}" x2="{left + width - 26:g}" y2="{divider_y:g}" '
        f'stroke="{INK}" stroke-opacity="0.12" stroke-width="1"/>'
    )
    parts.append(
        svg_text(left + 26, divider_y + 23, card["label"], size=9.5, fill=INK, opacity=0.5,
                 mono=True, spacing=1.25)
    )
    value = card["value"]
    value_size = 27.0 if len(value) <= 11 else max(18.0, min(22.0, inner / (len(value) * 0.58)))
    if value_size <= 18.0:
        value_size = min(value_size, 17.0)
    value_baseline = top + height - 24
    parts.append(
        svg_text(left + 26, value_baseline, value, size=value_size,
                 fill=CYAN if card["tone"] == "cyan" else INK, weight=700)
    )
    right_text = card["right"]
    right_size = fit_font(right_text, 210, 10.4, mono=True, minimum=8.0)
    parts.append(
        svg_text(left + width - 26, value_baseline - 1, right_text, size=right_size,
                 fill=INK, opacity=0.55, anchor="end", mono=True)
    )
    return parts


def render_svg(ctx: dict[str, Any]) -> str:
    W, H = 1600, 1400
    lat = ctx["latency"]
    onnx = ctx["onnx"]
    wsl = ctx["wsl"]
    src = ctx["sources"]
    host = ctx["host"]
    date = ctx["date_utc"]
    version = ctx["qat_version"]

    parts: list[str] = []
    parts.append(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<!-- QAT Silicon & Benchmark Verdict Card. Generated from local evidence by scripts/verdict_card.py at {esc(ctx["generated_at_utc"])}. Single-host measurement, not a benchmark claim. -->\n'
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
        'role="img" aria-labelledby="qat-vc-title qat-vc-desc" '
        f'data-host="{esc(host)}" data-utc-date="{esc(date)}" '
        f'data-doctor-generated-utc="{esc(ctx["doctor_generated_utc"])}" '
        f'data-latency-measured-utc="{esc(ctx["latency_measured_utc"])}" '
        f'data-t0-parsed-median-ns="{esc(lat["parsed"].get("median") if lat["parsed"].get("median") is not None else "")}" '
        f'data-t0-json-median-ns="{esc(lat["json"].get("median") if lat["json"].get("median") is not None else "")}">'
    )

    title = f"QAT — Silicon & Benchmark Verdict Card — {host} — {date} UTC"
    desc = (
        f"Single-host measurement, not a benchmark claim. Host {host}, UTC date {date}. "
        f"CPU: {ctx['cpu']['name']} ({ctx['cpu']['status']}). "
        f"GPU: {ctx['gpu']['name']} ({ctx['gpu']['status']}). "
        f"NPU: {ctx['npu']['name']} ({ctx['npu']['status']}). "
        f"ONNX Runtime: {onnx['ort_status']}; ONNX models: {onnx['loaded_text']}. "
        f"qat-brain T0 parsed-request median: {fmt_ns(lat['parsed'].get('median'))}; "
        f"JSON parse + decide median: {fmt_ns(lat['json'].get('median'))}. "
        f"WSL2: {wsl['value']}; Linux Ring-0: {wsl['ring0_status']}. "
        f"Sources: {src['doctor_command']} and {src['latency_command']}."
    )
    parts.append(f'<title id="qat-vc-title">{esc(title)}</title>')
    parts.append(f'<desc id="qat-vc-desc">{esc(desc)}</desc>')

    # ---- defs / background ------------------------------------------------
    parts.append(
        "<defs>"
        '<pattern id="qat-grid" width="48" height="48" patternUnits="userSpaceOnUse">'
        f'<path d="M48 0H0V48" fill="none" stroke="{INK}" stroke-opacity="0.045" stroke-width="1"/>'
        "</pattern>"
        '<radialGradient id="qat-glow-cyan" cx="90%" cy="0%" r="72%">'
        f'<stop offset="0%" stop-color="{CYAN}" stop-opacity="0.13"/>'
        f'<stop offset="48%" stop-color="{CYAN}" stop-opacity="0.035"/>'
        f'<stop offset="100%" stop-color="{CYAN}" stop-opacity="0"/>'
        "</radialGradient>"
        '<radialGradient id="qat-glow-red" cx="0%" cy="92%" r="70%">'
        f'<stop offset="0%" stop-color="{RED}" stop-opacity="0.12"/>'
        f'<stop offset="55%" stop-color="{RED}" stop-opacity="0.03"/>'
        f'<stop offset="100%" stop-color="{RED}" stop-opacity="0"/>'
        "</radialGradient>"
        "</defs>"
    )
    parts.append(f'<rect width="{W}" height="{H}" fill="{BG}"/>')
    parts.append(f'<rect width="{W}" height="{H}" fill="url(#qat-grid)"/>')
    parts.append(f'<rect width="{W}" height="{H}" fill="url(#qat-glow-cyan)"/>')
    parts.append(f'<rect width="{W}" height="{H}" fill="url(#qat-glow-red)"/>')

    # ---- header -----------------------------------------------------------
    # QAT emblem: obsidian tile, slim cyan blade, platinum seven-point star
    # with a crimson inner star (an original geometric mark).
    parts.append(
        f'<rect x="64" y="46" width="58" height="58" rx="13" fill="{INK}" fill-opacity="0.035" '
        f'stroke="{INK}" stroke-opacity="0.22" stroke-width="1"/>'
    )
    parts.append(
        f'<path d="M78 95 L108 54" fill="none" stroke="{CYAN}" stroke-width="2.4" '
        'stroke-linecap="round" stroke-opacity="0.9"/>'
    )
    parts.append(
        f'<polygon points="{star_points(93, 75, 18.5, 7.6)}" fill="{INK}" fill-opacity="0.95"/>'
    )
    parts.append(f'<polygon points="{star_points(93, 75, 9.6, 3.9)}" fill="{RED}"/>')
    parts.append(svg_text(139, 85, "QAT", size=35, fill=INK, weight=700, spacing=6))
    parts.append(
        svg_text(140, 107, "AGENT FLIGHT RECORDER · HOST EVIDENCE", size=10.4, fill=INK,
                 opacity=0.55, mono=True, spacing=1.7)
    )
    parts.append(
        svg_text(1536, 76, f"HOST / {host}", size=13, fill=INK, weight=700, anchor="end",
                 mono=True, spacing=1.0)
    )
    version_badge = f"QAT v{version}" if version != MISSING else f"QAT version {MISSING}"
    parts.append(
        svg_text(1536, 99, f"UTC {date} · {version_badge} · EVIDENCE CARD", size=10.2,
                 fill=INK, opacity=0.55, anchor="end", mono=True, spacing=0.8)
    )
    parts.append(
        f'<line x1="64" y1="126" x2="1536" y2="126" stroke="{INK}" stroke-opacity="0.14" stroke-width="1"/>'
    )

    # ---- hero -------------------------------------------------------------
    parts.append(f'<rect x="64" y="153" width="26" height="2" fill="{CYAN}"/>')
    parts.append(
        svg_text(100, 167, "SILICON & BENCHMARK VERDICT CARD", size=12, fill=CYAN,
                 weight=700, mono=True, spacing=2.1)
    )
    parts.append(
        '<text x="64" y="229" font-family="' + SANS + '" font-size="58" font-weight="700" '
        f'fill="{INK}" letter-spacing="-0.8">What this host <tspan fill="{CYAN}">measured.</tspan></text>'
    )
    parts.append(
        svg_text(
            64, 265,
            "qat doctor silicon + runtime state, and qat-brain T0 latency from one host.",
            size=16, fill=INK, opacity=0.78,
        )
    )
    parts.append(
        svg_text(64, 291, "single-host measurement, not a benchmark claim.", size=13.5,
                 fill=INK, opacity=0.64)
    )

    # measurement seal
    parts.append(
        f'<rect x="1208" y="156" width="328" height="124" rx="12" fill="{INK}" fill-opacity="0.028" '
        f'stroke="{CYAN}" stroke-opacity="0.5" stroke-width="1"/>'
    )
    parts.append(svg_text(1232, 183, "MEASUREMENT SEAL", size=9.2, fill=CYAN, weight=700,
                          mono=True, spacing=1.8))
    parts.append(svg_text(1232, 214, "SINGLE-HOST RESULT", size=16, fill=INK, weight=700,
                          spacing=0.5))
    parts.append(svg_text(1232, 238, "NOT A BENCHMARK CLAIM", size=16, fill=INK, weight=700,
                          spacing=0.5))
    parts.append(svg_text(1232, 262, "1 HOST · 2 LOCAL SOURCES · 0 RANKINGS", size=9.2,
                          fill=INK, opacity=0.56, mono=True, spacing=0.8))
    parts.append(
        f'<polygon points="{star_points(1494, 185, 11, 4.6)}" fill="{CYAN}" fill-opacity="0.9"/>'
    )
    parts.append(f'<circle cx="1494" cy="185" r="2.3" fill="{RED}"/>')

    # ---- section 01: silicon cards ---------------------------------------
    parts.append(svg_text(64, 337, "01 — SILICON", size=11, fill=CYAN, weight=700, mono=True,
                          spacing=1.8))
    parts.append(svg_text(190, 337, "HOST HARDWARE AS REPORTED BY qat doctor", size=10.2,
                          fill=INK, opacity=0.45, mono=True, spacing=1.0))
    section_right = (
        f"CPU: {ctx['cpu']['status']} · "
        f"GPU: {ctx['gpu']['status'].replace(' · ', ', ')} · "
        f"NPU: {ctx['npu']['status'].replace(' · ', ', ')}"
    )
    sec_size = fit_font(section_right, 760, 10.0, mono=True, minimum=7.8)
    parts.append(svg_text(1536, 337, section_right, size=sec_size, fill=INK, opacity=0.45,
                          anchor="end", mono=True, spacing=0.7))

    card_top, card_h, card_w = 352, 232, 476
    for index, key, left in (("01", "cpu", 64), ("02", "gpu", 562), ("03", "npu", 1060)):
        card = dict(ctx[key])
        card["kind"] = key.upper()
        parts.extend(render_card(card, index, left, card_top, card_w, card_h))

    # ---- section 04: qat-brain T0 latency ---------------------------------
    lx, ltop, lw, lh = 64, 616, 884, 344
    parts.append(
        f'<rect x="{lx}" y="{ltop}" width="{lw}" height="{lh}" rx="14" fill="{INK}" fill-opacity="0.028" '
        f'stroke="{INK}" stroke-opacity="0.14" stroke-width="1"/>'
    )
    parts.append(
        f'<rect x="{lx + 26}" y="{ltop + 1}" width="{lw - 52}" height="2" rx="1" fill="{CYAN}" fill-opacity="0.9"/>'
    )
    parts.append(svg_text(lx + 28, ltop + 34, "04 / QAT-BRAIN T0 LATENCY", size=11.5, fill=CYAN,
                          weight=700, mono=True, spacing=1.8))
    parts.append(svg_pill(lx + lw - 26, ltop + 17, "MEASURED" if lat["available"] else MISSING.upper(),
                          tone=CYAN if lat["available"] else RED))

    if lat["available"]:
        blocks = [
            (lg_x := lx + 28, "DECIDE · PARSED REQUEST", lat["parsed"]),
            (lx + 434, "DECIDE_JSON · PARSE + DECIDE", lat["json"]),
        ]
        for block_x, block_label, stats in blocks:
            parts.append(svg_text(block_x, ltop + 76, block_label, size=10.2, fill=INK,
                                  opacity=0.52, mono=True, spacing=1.1))
            median = stats.get("median")
            if median is not None:
                parts.append(
                    f'<text x="{block_x}" y="{ltop + 134}" font-family="{SANS}" font-size="46" '
                    f'font-weight="700" fill="{CYAN}">{esc(fmt_num(median))}'
                    f'<tspan font-size="18" font-weight="600" fill="{INK}" fill-opacity="0.62" dx="8">ns</tspan></text>'
                )
            else:
                parts.append(svg_text(block_x, ltop + 126, MISSING, size=22, fill=INK, opacity=0.6))
            sub = f"p95 {fmt_ns(stats.get('p95'))} · p99 {fmt_ns(stats.get('p99'))}"
            parts.append(svg_text(block_x, ltop + 160, sub, size=12.2, fill=INK, opacity=0.66,
                                  mono=True))
        parts.append(
            f'<line x1="{lx + 410}" y1="{ltop + 62}" x2="{lx + 410}" y2="{ltop + 170}" '
            f'stroke="{INK}" stroke-opacity="0.12" stroke-width="1"/>'
        )
    else:
        parts.append(svg_text(lx + 28, ltop + 112, MISSING, size=26, fill=INK, opacity=0.6))
        parts.append(svg_text(lx + 28, ltop + 140, "qat-brain T0 latency was not recorded for this card.",
                              size=12.5, fill=INK, opacity=0.55))

    # statistics table
    if lat["available"]:
        table_top = ltop + 190
        columns = [
            ("PATH", lx + 28, "start"),
            ("MIN", lx + 358, "end"),
            ("MEDIAN", lx + 462, "end"),
            ("MEAN", lx + 602, "end"),
            ("P95", lx + 690, "end"),
            ("P99", lx + 772, "end"),
            ("MAX", lx + 856, "end"),
        ]
        for label, xpos, anchor in columns:
            parts.append(
                svg_text(xpos, table_top, label, size=9.0, fill=INK, opacity=0.42, anchor=anchor,
                         mono=True, spacing=0.9)
            )
        parts.append(
            f'<line x1="{lx + 28}" y1="{table_top + 8}" x2="{lx + lw - 28}" y2="{table_top + 8}" '
            f'stroke="{INK}" stroke-opacity="0.12" stroke-width="1"/>'
        )
        rows = [
            ("decide · parsed request", lat["parsed"]),
            ("decide_json · parse + decide", lat["json"]),
        ]
        for rindex, (row_label, stats) in enumerate(rows):
            row_y = table_top + 32 + rindex * 26
            parts.append(svg_text(lx + 28, row_y, row_label, size=12, fill=INK, opacity=0.82))
            for key, xpos in (("min", lx + 358), ("median", lx + 462), ("mean", lx + 602),
                              ("p95", lx + 690), ("p99", lx + 772), ("max", lx + 856)):
                parts.append(
                    svg_text(xpos, row_y, fmt_num(stats.get(key)), size=11.2,
                             fill=CYAN if key == "median" else INK,
                             opacity=0.95 if key == "median" else 0.72,
                             weight=700 if key == "median" else None,
                             anchor="end", mono=True)
                )
        parts.append(
            f'<line x1="{lx + 28}" y1="{table_top + 70}" x2="{lx + lw - 28}" y2="{table_top + 70}" '
            f'stroke="{INK}" stroke-opacity="0.12" stroke-width="1"/>'
        )
        meta1 = (
            f"{lat['profile']} · tier {lat['tier']} · policy {lat['policy']} · crate {lat['crate']} · "
            f"fixture {Path(str(lat['fixture'])).name if lat['fixture'] != MISSING else MISSING} · "
            f"{fmt_num(lat['iterations'])} iterations · {fmt_num(lat['warmup'])} warmup"
        )
        meta2 = (
            f"measured_at_utc {lat['measured']} · verdict {lat['verdict']} · decision_hash {lat['hash']}"
        )
        meta2_size = fit_font(meta2, lw - 56, 10.3, mono=True)
        meta3 = str(lat["note"])
        meta3_size = fit_font(meta3, lw - 56, 10.3, mono=True)
        parts.append(svg_text(lx + 28, table_top + 94, meta1, size=10.3, fill=INK, opacity=0.55,
                              mono=True))
        parts.append(svg_text(lx + 28, table_top + 115, meta2, size=meta2_size, fill=INK, opacity=0.55,
                              mono=True))
        parts.append(svg_text(lx + 28, table_top + 136, meta3, size=meta3_size,
                              fill=INK, opacity=0.55, mono=True))
    else:
        parts.append(
            svg_text(lx + 28, ltop + 208, f"Latency log: {lat['harness']} · {MISSING}.",
                     size=11, fill=INK, opacity=0.5, mono=True)
        )
        parts.append(
            svg_text(lx + 28, ltop + 232, f"measured_at_utc {lat['measured']}", size=10.3,
                     fill=INK, opacity=0.5, mono=True)
        )

    # ---- section 05: ONNX / ORT / DirectML --------------------------------
    rx, rtop, rw, rh = 972, 616, 564, 344
    parts.append(
        f'<rect x="{rx}" y="{rtop}" width="{rw}" height="{rh}" rx="14" fill="{INK}" fill-opacity="0.028" '
        f'stroke="{INK}" stroke-opacity="0.14" stroke-width="1"/>'
    )
    parts.append(
        f'<rect x="{rx + 26}" y="{rtop + 1}" width="{rw - 52}" height="2" rx="1" fill="{CYAN}" fill-opacity="0.9"/>'
    )
    parts.append(svg_text(rx + 28, rtop + 34, "05 / ONNX · ORT · DIRECTML", size=11.5, fill=CYAN,
                          weight=700, mono=True, spacing=1.8))
    parts.append(svg_pill(rx + rw - 26, rtop + 17, f"ORT {onnx['ort_status'].upper()}",
                          tone=CYAN if onnx["ort_available"] is True else RED))

    left = rx + 28
    right = rx + rw - 28
    inner_w = right - left

    def row_label(y: float, label: str) -> None:
        parts.append(svg_text(left, y, label, size=9.4, fill=INK, opacity=0.46, mono=True,
                              spacing=1.2))

    def row_value(y: float, value: str, *, color: str = INK, size: float = 14.6) -> None:
        parts.append(svg_text(right, y, value, size=size, fill=color, weight=700, anchor="end"))

    def row_sub(y: float, text: str, *, base: float = 10.2) -> None:
        size = fit_font(text, inner_w, base, mono=True, minimum=8.2)
        parts.append(svg_text(left, y, text, size=size, fill=INK, opacity=0.57, mono=True))

    def row_rule(y: float) -> None:
        parts.append(
            f'<line x1="{left}" y1="{y}" x2="{right}" y2="{y}" stroke="{INK}" stroke-opacity="0.11" stroke-width="1"/>'
        )

    row_label(rtop + 74, "ONNX RUNTIME")
    row_value(rtop + 74, onnx["ort_status"], color=CYAN if onnx["ort_available"] is True else INK)
    row_sub(rtop + 93, onnx["ort_sub"])
    row_rule(rtop + 105)

    row_label(rtop + 127, "ONNX MODELS")
    row_value(rtop + 127, onnx["loaded_text"])
    row_sub(rtop + 146, onnx["models_sub"])
    row_rule(rtop + 158)

    row_label(rtop + 180, "BACKENDS IN USE")
    row_sub(rtop + 199, f"embedding  {onnx['embedding_backend']}")
    row_sub(rtop + 217, f"anomaly    {onnx['anomaly_backend']}")
    row_rule(rtop + 229)

    row_label(rtop + 251, "DIRECTML")
    row_value(rtop + 251, onnx["directml_value"])
    row_sub(rtop + 270, onnx["directml_sub"])
    row_rule(rtop + 282)

    note_size = fit_font(onnx["note"], inner_w, 10.6, minimum=8.4)
    parts.append(
        svg_text(left, rtop + 309, onnx["note"], size=note_size, fill=INK, opacity=0.62, mono=True)
    )

    # ---- section 06: WSL2 / Ring-0 ----------------------------------------
    wx, wtop, ww, wh = 64, 982, 1472, 176
    parts.append(
        f'<rect x="{wx}" y="{wtop}" width="{ww}" height="{wh}" rx="14" fill="{RED}" fill-opacity="0.055" '
        f'stroke="{RED}" stroke-opacity="0.38" stroke-width="1"/>'
    )
    parts.append(
        f'<rect x="{wx}" y="{wtop + 28}" width="3" height="{wh - 56}" rx="1.5" fill="{RED}" fill-opacity="0.9"/>'
    )
    parts.append(svg_text(wx + 28, wtop + 32, "06 / LINUX · WSL2 · RING-0", size=11.5, fill=CYAN,
                          weight=700, mono=True, spacing=1.8))
    ring0_size = 38 if len(wsl["ring0_status"]) <= 12 else 24
    parts.append(
        '<text x="' + str(wx + 28) + '" y="' + str(wtop + 93) + '" font-family="' + SANS + '" '
        f'font-size="{ring0_size}" font-weight="700" fill="{INK}">WSL2 / RING-0 — '
        f'<tspan fill="{RED}" letter-spacing="1.2">{esc(wsl["ring0_status"])}</tspan></text>'
    )
    parts.append(
        svg_text(wx + 28, wtop + 123,
                 "Not verified on this host. No Linux or Ring-0 runtime result is claimed.",
                 size=12.2, fill=INK, opacity=0.62)
    )

    wleft = 700
    wright = 1508
    winner = wright - wleft
    wsl_label = "WSL2"
    parts.append(svg_text(wleft, wtop + 35, wsl_label, size=10.2, fill=INK, opacity=0.48,
                          weight=700, mono=True, spacing=1.4))
    parts.append(svg_text(wleft + 84, wtop + 35, wsl["value"], size=13.6, fill=INK, weight=700))
    parts.append(svg_text(wleft, wtop + 56, wsl["reason"], size=11.6, fill=INK, opacity=0.64))

    parts.append(svg_text(wleft, wtop + 91, "linux_ring0", size=10.2, fill=INK, opacity=0.48,
                          weight=700, mono=True, spacing=1.0))
    parts.append(svg_text(wleft + 108, wtop + 91, wsl["ring0_status"], size=13.6, fill=RED,
                          weight=700))
    parts.append(svg_text(wleft, wtop + 112, wsl["ring0_reason"], size=11.6, fill=INK, opacity=0.64))

    warn_y = wtop + 138
    for warning in wsl["warnings"][:1]:
        wrapped = wrap_text(warning, 104, max_lines=2)
        for line_index, line in enumerate(wrapped):
            wsize = fit_font(line, winner, 10.8, minimum=8.5)
            parts.append(svg_text(wleft, warn_y + line_index * 17, line, size=wsize, fill=INK,
                                  opacity=0.5))
    if not wsl["warnings"]:
        parts.append(svg_text(wleft, warn_y, f"Doctor warning: {MISSING}", size=10.8, fill=INK,
                              opacity=0.5))

    # ---- sources + how to read -------------------------------------------
    sx, stop, sw, sh = 64, 1178, 1472, 160
    parts.append(
        f'<rect x="{sx}" y="{stop}" width="{sw}" height="{sh}" rx="14" fill="{INK}" fill-opacity="0.022" '
        f'stroke="{INK}" stroke-opacity="0.12" stroke-width="1"/>'
    )
    parts.append(svg_text(sx + 28, stop + 29, "SOURCES · LOCAL EVIDENCE", size=11, fill=CYAN,
                          weight=700, mono=True, spacing=1.8))
    parts.append(svg_text(sx + 28, stop + 59, "01", size=10.5, fill=CYAN, weight=700, mono=True))
    dcmd_size = fit_font(src["doctor_command"], 790, 12.2, mono=True, minimum=9.0)
    parts.append(svg_text(sx + 58, stop + 59, src["doctor_command"], size=dcmd_size, fill=INK,
                          weight=700, mono=True))
    ddetail = src["doctor_detail"]
    ddetail_size = fit_font(ddetail, 840, 10.0, mono=True, minimum=7.8)
    parts.append(svg_text(sx + 58, stop + 80, ddetail, size=ddetail_size, fill=INK, opacity=0.55,
                          mono=True))

    parts.append(svg_text(sx + 28, stop + 111, "02", size=10.5, fill=CYAN, weight=700, mono=True))
    lcmd_size = fit_font(src["latency_command"], 790, 12.2, mono=True, minimum=9.0)
    parts.append(svg_text(sx + 58, stop + 111, src["latency_command"], size=lcmd_size, fill=INK,
                          weight=700, mono=True))
    parts.append(svg_text(sx + 58, stop + 132, src["latency_detail"], size=9.8, fill=INK,
                          opacity=0.55, mono=True))
    parts.append(svg_text(sx + 58, stop + 151, src["latency_hash_line"], size=9.8, fill=INK,
                          opacity=0.55, mono=True))

    parts.append(
        f'<line x1="980" y1="{stop + 22}" x2="980" y2="{stop + sh - 22}" stroke="{INK}" '
        'stroke-opacity="0.11" stroke-width="1"/>'
    )
    hx = 1006
    parts.append(svg_text(hx, stop + 29, "HOW TO READ", size=11, fill=CYAN, weight=700,
                          mono=True, spacing=1.8))
    devices_note = (
        "GPU/NPU detected, not exercised. GPU/NPU inference: not measured."
        if ctx["gpu"].get("count") and ctx["npu"].get("count") and onnx.get("directml_active") is not True
        else "Device exercise and inference: see the cards above; missing values are not inferred."
    )
    onnx_note_line = (
        "ONNX models absent. ONNX Runtime present. Fallback backends active."
        if onnx["models_known"] and not onnx["loaded_names"] and onnx["ort_available"] is True
        else "ONNX and ORT state: see the rows above; missing values are not inferred."
    )
    read_lines = [
        "Per-decision nanoseconds; fixture file I/O excluded. This host and this run only.",
        devices_note,
        onnx_note_line,
        f"Missing values print as {MISSING}. No cross-host ranking.",
        "single-host measurement, not a benchmark claim.",
    ]
    for li, line in enumerate(read_lines):
        ly = stop + 57 + li * 21
        fsize = fit_font(line, 480, 11.2, minimum=8.8)
        parts.append(f'<rect x="{hx}" y="{ly - 7.5:.1f}" width="4" height="4" fill="{CYAN}" fill-opacity="0.8"/>')
        parts.append(svg_text(hx + 13, ly, line, size=fsize,
                              fill=CYAN if li == len(read_lines) - 1 else INK,
                              opacity=1.0 if li == len(read_lines) - 1 else 0.68,
                              weight=700 if li == len(read_lines) - 1 else None))

    # ---- footer -----------------------------------------------------------
    parts.append(
        f'<line x1="64" y1="1349" x2="1536" y2="1349" stroke="{INK}" stroke-opacity="0.10" stroke-width="1"/>'
    )
    parts.append(svg_text(64, 1375, "QAT", size=13, fill=CYAN, weight=700, mono=True, spacing=2.4))
    parts.append(
        svg_text(112, 1375, "AGENT FLIGHT RECORDER · Agents act. QAT proves. From Jordan, with proof.",
                 size=10.2, fill=INK, opacity=0.5, mono=True, spacing=0.4)
    )
    footer_right = f"Generated {ctx['generated_at_utc']} · single-host measurement, not a benchmark claim"
    parts.append(svg_text(1536, 1375, footer_right, size=9.6, fill=INK, opacity=0.48,
                          anchor="end", mono=True))

    parts.append("</svg>")
    return "\n".join(parts) + "\n"


# ---------------------------------------------------------------------------
# Markdown rendering
# ---------------------------------------------------------------------------


def md_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def md_table(headers: list[str], rows: list[list[Any]], align: list[str] | None = None) -> str:
    lines = ["| " + " | ".join(headers) + " |"]
    lines.append("|" + "|".join(align or ["---"] * len(headers)) + "|")
    for row in rows:
        lines.append("| " + " | ".join(md_cell(cell) for cell in row) + " |")
    return "\n".join(lines)


def render_markdown(ctx: dict[str, Any]) -> str:
    lat = ctx["latency"]
    onnx = ctx["onnx"]
    wsl = ctx["wsl"]
    src = ctx["sources"]
    cpu, gpu, npu = ctx["cpu"], ctx["gpu"], ctx["npu"]
    lines: list[str] = []
    lines.append("# QAT — Silicon & Benchmark Verdict Card")
    lines.append("")
    lines.append(
        f"![QAT Silicon & Benchmark Verdict Card — {md_cell(ctx['host'])} — {md_cell(ctx['date_utc'])} UTC]"
        "(assets/qat-verdict.svg)"
    )
    lines.append("")
    lines.append(
        f"**Host:** `{ctx['host']}` · **UTC date:** `{ctx['date_utc']}` · "
        f"**QAT:** `{ctx['qat_version']}`"
    )
    lines.append("")
    lines.append(
        "**Verdict basis:** single-host measurement, not a benchmark claim. Every value below is read "
        "from local evidence on this host; unknown or missing values are printed as "
        f"`{MISSING}`."
    )
    lines.append("")
    lines.append(
        f"**Source:** `{src['doctor_command']}` (host / runtime) and `{src['latency_command']}` "
        "(qat-brain T0 latency); full fields in [Evidence sources](#evidence-sources)."
    )
    lines.append("")

    lines.append("## Silicon")
    lines.append("")
    lines.append(
        md_table(
            ["Component", "Reported by host", "State", "Evidence note"],
            [
                ["**CPU**", cpu["name"], cpu["status"], cpu["note"]],
                ["**GPU**", gpu["name"], gpu["status"], gpu["note"]],
                ["**NPU**", npu["name"], npu["status"], npu["note"]],
            ],
        )
    )
    lines.append("")
    if gpu["count"]:
        gpu_detail = (
            "detected in doctor hardware output; DirectML reports active; no GPU inference throughput recorded."
            if onnx.get("directml_active") is True
            else "detected in doctor hardware output, not exercised by a recorded inference run."
        )
    elif gpu["count"] == 0:
        gpu_detail = "not detected in doctor hardware output."
    else:
        gpu_detail = f"doctor hardware state is {MISSING}."
    if npu["count"]:
        npu_detail = "detected in doctor hardware output, not exercised by a recorded inference run."
    elif npu["count"] == 0:
        npu_detail = "not detected in doctor hardware output."
    else:
        npu_detail = f"doctor hardware state is {MISSING}."
    lines.append(f"- GPU inference: **{gpu['value']}** — {gpu_detail}")
    lines.append(f"- NPU inference: **{npu['value']}** — {npu_detail}")
    if gpu["count"] is not None:
        extra = f"gpu count: {gpu['count']}"
        if gpu.get("intel_arc_igpu") is not None:
            extra += f" · intel_arc_igpu={fmt_bool(gpu['intel_arc_igpu'])}"
        if gpu.get("nvidia_cuda_candidate") is not None:
            extra += f" · nvidia_cuda_candidate={fmt_bool(gpu['nvidia_cuda_candidate'])}"
        lines.append(f"- GPU metadata: {extra}.")
    if npu["count"] is not None:
        extra = f"npu count: {npu['count']}"
        if npu.get("intel_npu_candidate") is not None:
            extra += f" · intel_npu_candidate={fmt_bool(npu['intel_npu_candidate'])}"
        lines.append(f"- NPU metadata: {extra}.")
    lines.append("")

    lines.append("## ONNX, ORT & runtime state")
    lines.append("")
    rows: list[list[Any]] = [
        ["ONNX Runtime", f"`{onnx['ort_status']}`", onnx["ort_sub"]],
        ["ONNX models", f"`{onnx['loaded_text']}`", onnx["models_sub"]],
        ["Embedding backend", f"`{onnx['embedding_backend']}`", "doctor field `embedding_backend`"],
        ["Anomaly backend", f"`{onnx['anomaly_backend']}`", "doctor field `anomaly_backend`"],
        [
            "Whisper",
            "unavailable" if onnx.get("whisper_available") is False else (
                "available" if onnx.get("whisper_available") is True else MISSING
            ),
            f"`whisper_available={fmt_bool(onnx.get('whisper_available'))}`",
        ],
        ["DirectML", f"`{onnx['directml_value']}`", onnx["directml_sub"]],
        [
            "GPU / NPU inference",
            f"`{gpu['value']}` / `{npu['value']}`",
            "no GPU/NPU inference result is present in these sources",
        ],
    ]
    lines.append(md_table(["Item", "Value", "Detail"], rows))
    lines.append("")
    lines.append(f"{onnx['note']}")
    lines.append("")

    lines.append("## qat-brain T0 latency")
    lines.append("")
    if lat["available"]:
        stat_rows = []
        for label, stats in (
            ("`decide` — parsed request", lat["parsed"]),
            ("`decide_json` — parse + decide", lat["json"]),
        ):
            stat_rows.append(
                [
                    label,
                    fmt_num(stats.get("min")),
                    f"**{fmt_num(stats.get('median'))}**",
                    fmt_num(stats.get("mean")),
                    fmt_num(stats.get("p95")),
                    fmt_num(stats.get("p99")),
                    fmt_num(stats.get("max")),
                ]
            )
        lines.append(
            md_table(
                ["Decision path", "min (ns)", "median (ns)", "mean (ns)", "p95 (ns)", "p99 (ns)", "max (ns)"],
                stat_rows,
                ["---", "---:", "---:", "---:", "---:", "---:", "---:"],
            )
        )
        lines.append("")
        lines.append(
            f"- **Run:** `{lat['profile']}` profile · tier `{lat['tier']}` · policy `{lat['policy']}` · "
            f"crate `{lat['crate']}` · {fmt_num(lat['iterations'])} iterations · "
            f"{fmt_num(lat['warmup'])} warmup · verdict `{lat['verdict']}` · fixture `{lat['fixture']}`."
        )
        lines.append(
            f"- **Measured:** `{lat['measured']}` · harness `{lat['harness']}` · "
            f"decision hash `{lat['hash']}`."
        )
        lines.append(f"- **Method note:** {lat['note']}")
    else:
        lines.append(
            f"qat-brain T0 latency is **{MISSING}**. No valid latency log was found and no built "
            "`measure_latency` example produced a report. No latency figure is claimed."
        )
        if lat["harness"] != MISSING:
            lines.append("")
            lines.append(f"- Latency evidence examined: `{lat['harness']}`")
    lines.append("")

    lines.append("## WSL2 / Ring-0")
    lines.append("")
    lines.append(
        md_table(
            ["Check", "State", "Detail"],
            [
                ["WSL2", f"`{wsl['value']}`", wsl["reason"]],
                ["Linux Ring-0", f"**{wsl['ring0_status']}**", wsl["ring0_reason"]],
            ],
        )
    )
    lines.append("")
    for warning in wsl["warnings"]:
        lines.append(f"> {warning}")
        lines.append("")
    if not wsl["warnings"]:
        lines.append(f"Doctor warning: {MISSING}.")
        lines.append("")

    lines.append("## Evidence sources")
    lines.append("")
    lines.append(
        md_table(
            ["#", "Source", "Captured", "Detail"],
            [
                [
                    "01",
                    f"`{src['doctor_command']}`",
                    f"`{ctx['doctor_generated_utc']}`",
                    src["doctor_detail"],
                ],
                [
                    "02",
                    f"`{src['latency_command']}`",
                    f"`{ctx['latency_measured_utc']}`",
                    f"{src['latency_detail']} · {src['latency_hash_line']}",
                ],
            ],
        )
    )
    lines.append("")
    lines.append(
        "**Reproduce:** `python scripts/verdict_card.py --out docs/assets/qat-verdict.svg "
        "--md docs/SILICON_TELEMETRY.md`"
    )
    lines.append("")
    lines.append(
        "**Scope:** Single-host measurement, not a benchmark claim. Missing values are printed as "
        f"`{MISSING}`. No cross-host ranking or benchmark score is claimed."
    )
    lines.append("")
    lines.append(
        f"Generated {ctx['generated_at_utc']} by `scripts/verdict_card.py` from the sources above."
    )
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def resolve_cli_path(repo: Path, value: str) -> Path:
    candidate = Path(value)
    return candidate if candidate.is_absolute() else repo / candidate


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Generate the QAT Silicon & Benchmark Verdict Card from local evidence "
            "(qat doctor + qat-brain latency log). Read-only: writes only --out and --md."
        )
    )
    parser.add_argument("--out", default="docs/assets/qat-verdict.svg",
                        help="SVG output path (repo-relative unless absolute).")
    parser.add_argument("--md", default="docs/SILICON_TELEMETRY.md",
                        help="Markdown output path (repo-relative unless absolute).")
    parser.add_argument("--qat", default=None,
                        help="Path to qat executable (default: target/release/qat.exe or qat on PATH).")
    parser.add_argument("--latency-log", default=".state/evidence/qat-brain-latency.log",
                        help="qat-brain latency evidence log (repo-relative unless absolute).")
    parser.add_argument("--repo", default=None, help="QAT repo root (default: parent of scripts/).")
    parser.add_argument("--timeout", type=int, default=90,
                        help="Timeout in seconds for qat doctor / measure_latency (default: 90).")
    parser.add_argument("--quiet", action="store_true", help="Suppress the stdout summary.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve() if args.repo else Path(__file__).resolve().parent.parent
    out_path = resolve_cli_path(repo, args.out)
    md_path = resolve_cli_path(repo, args.md)
    latency_log = resolve_cli_path(repo, args.latency_log)
    qat = find_qat(repo, args.qat)

    ctx = build_context(repo, qat, latency_log, args.timeout)
    svg_text_out = render_svg(ctx)
    md_text_out = render_markdown(ctx)

    # Fail closed: never write an SVG that is not well-formed XML.
    ET.fromstring(svg_text_out)
    write_text(out_path, svg_text_out)
    write_text(md_path, md_text_out)

    if not args.quiet:
        lat = ctx["latency"]
        print(f"QAT verdict card  -> {out_path}")
        print(f"QAT silicon notes -> {md_path}")
        print(f"host={ctx['host']}  utc_date={ctx['date_utc']}  doctor={ctx['doctor_mode']}  latency={ctx['latency_mode']}")
        print(
            "T0 median: parsed={}  parse+decide={}".format(
                fmt_ns(lat["parsed"].get("median")),
                fmt_ns(lat["json"].get("median")),
            )
        )
        print(
            f"wsl2={ctx['wsl']['value']}  ring0={ctx['wsl']['ring0_status']}  "
            f"ONNX models={ctx['onnx']['loaded_text']}  ORT={ctx['onnx']['ort_status']}"
        )
        if ctx.get("doctor_error"):
            print(f"note: doctor fallback reason: {ctx['doctor_error']}", file=sys.stderr)
        if ctx.get("latency_error"):
            print(f"note: latency fallback reason: {ctx['latency_error']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
