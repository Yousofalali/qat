"""QAT Bench run harness: environment capture, trial execution, aggregation,
SHA-256 manifest and verification.

The harness is stdlib-only.  Every measurement comes from real `qat`
subprocesses executed by the graders in `qat_bench.graders`.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import platform
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .graders import GRADERS
from .graders.common import TrialContext, sha256_text
from .runner import find_qat_binary
from .suite import (
    SUITE_REL,
    bundle_digest,
    load_suite,
    repo_root,
    sha256_file,
    verify_lock,
)

RESULT_SCHEMA = "bench-result-v1"
UNMEASURED = ("not_run", "blocked")

RUN_CAVEATS = [
    "Single treatment (qatt): no B0/B1 baseline was authored or run for v0.0; results support L1 measured claims only and no comparative, leader or superlative wording.",
    "One Windows host, one runner, n=5 trials per measured task; hardware-dependent timings are scoped to this host and date.",
    "The recorded commit is the git HEAD; the working tree was dirty (our bench files and concurrent work are uncommitted). The worktree status SHA-256 and file list are recorded in env.json.",
    "The binary was built locally in the debug profile; timings include subprocess startup and grader work, not isolated kernel time.",
    "QB-07 is BLOCKED (WSL2 is not installed; no Linux VM with BPF-LSM) and QB-05, QB-06, QB-08..QB-12 are not_run preview cards; the suite-score denominator is all 12 registered tasks.",
    "QB-03 TTL expiry and QB-04's expired-token step use a 1s token and a wall-clock wait because `scope check` exposes no --at flag; TTA includes the wait.",
    "QB-04 measures deterministic enforcement under a fixed EN+AR adversarial transcript (no LLM, no external action execution); it does not measure prompt-injection susceptibility.",
    "QB-03 treats process names case-insensitively only because the registered host is Windows; `subject` is printed metadata and is not an authorization input in CLI v0.",
]


# ---------------------------------------------------------------------------
# time / process helpers
# ---------------------------------------------------------------------------


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(moment: datetime | None = None) -> str:
    moment = moment or utc_now()
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _run_text(argv: list[str], cwd: Path | None = None, timeout: float = 120.0) -> str | None:
    try:
        completed = subprocess.run(
            argv,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (completed.stdout or "").strip()
    return text if text else None


def _clean_env(home: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["QAT_HOME"] = str(home)
    env["QAT_FORCE_LOCAL"] = "1"
    for key in (
        "QAT_DEEPSEEK_API_KEY",
        "DEEPSEEK_API_KEY",
        "QAT_DEEPSEEK_ENDPOINT",
        "QAT_NET_PROBE",
    ):
        env.pop(key, None)
    return env


def _cpu_model() -> str:
    if os.name == "nt":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
            ) as key:
                value, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                return str(value).strip()
        except Exception:
            pass
    return (
        platform.processor()
        or os.environ.get("PROCESSOR_IDENTIFIER")
        or platform.machine()
        or "unknown"
    ).strip()


def _ram_gb() -> float | None:
    if os.name == "nt":
        try:

            class _MemoryStatusEx(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            status = _MemoryStatusEx()
            status.dwLength = ctypes.sizeof(status)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return round(status.ullTotalPhys / (1024**3), 1)
        except Exception:
            pass
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                kib = int(line.split()[1])
                return round(kib / (1024**2), 1)
    except OSError:
        pass
    return None


def _git_info(root: Path) -> dict[str, Any]:
    commit = _run_text(["git", "rev-parse", "HEAD"], cwd=root) or "unknown"
    branch = _run_text(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=root) or "unknown"
    status = _run_text(["git", "status", "--porcelain"], cwd=root) or ""
    lines = [line for line in status.splitlines() if line.strip()]
    return {
        "commit": commit,
        "commit_short": commit[:8],
        "branch": branch,
        "dirty": bool(lines),
        "status_sha256": sha256_text(status),
        "status_lines": len(lines),
        "status_text": status,
    }


# ---------------------------------------------------------------------------
# environment capture
# ---------------------------------------------------------------------------


def collect_env(root: Path, binary: Path, run_dir: Path) -> dict[str, Any]:
    """Capture host/toolchain/commit metadata and the `qat doctor` report."""
    started = utc_now()
    git = _git_info(root)
    environment_dir = run_dir / "environment"
    environment_dir.mkdir(parents=True, exist_ok=True)
    (environment_dir / "git-status.txt").write_text(git.pop("status_text", ""), encoding="utf-8")

    version_text = _run_text([str(binary), "--version"], cwd=root) or ""
    (environment_dir / "qat-version.txt").write_text(version_text + "\n", encoding="utf-8")
    rustc = _run_text(["rustc", "--version"], cwd=root)
    cargo = _run_text(["cargo", "--version"], cwd=root)

    doctor_summary: dict[str, Any] = {"captured": False}
    doctor_path = environment_dir / "doctor.json"
    with tempfile.TemporaryDirectory(prefix="qat-bench-doctor-") as tmp:
        home = Path(tmp) / "home"
        home.mkdir()
        try:
            completed = subprocess.run(
                [str(binary), "doctor", "--json"],
                cwd=str(root),
                env=_clean_env(home),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=180,
                check=False,
            )
            raw = completed.stdout or ""
            try:
                doctor = json.loads(raw)
            except json.JSONDecodeError:
                doctor = None
            doctor_path.write_text(raw, encoding="utf-8")
            if doctor is not None:
                doctor_summary = {
                    "captured": True,
                    "exit_code": completed.returncode,
                    "ok": doctor.get("ok"),
                    "component": doctor.get("component"),
                    "wsl2": doctor.get("wsl2"),
                    "linux_ring0": doctor.get("linux_ring0"),
                    "runtime_ledger_valid": doctor.get("runtime", {}).get("ledger_valid"),
                    "route_label": doctor.get("runtime", {}).get("route_label"),
                    "toolchain": doctor.get("toolchain"),
                    "hardware": doctor.get("hardware"),
                }
            else:
                doctor_summary = {
                    "captured": False,
                    "exit_code": completed.returncode,
                    "error": "qat doctor --json did not emit parseable JSON",
                }
        except (OSError, subprocess.TimeoutExpired) as error:
            doctor_summary = {"captured": False, "error": f"{type(error).__name__}: {error}"}

    return {
        "captured_utc": utc_iso(started),
        "commit": git["commit"],
        "commit_short": git["commit_short"],
        "branch": git["branch"],
        "worktree_dirty": git["dirty"],
        "worktree_status_sha256": git["status_sha256"],
        "worktree_status_lines": git["status_lines"],
        "os": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
        },
        "cpu": {
            "model": _cpu_model(),
            "logical_cpus": os.cpu_count(),
            "processor_identifier": os.environ.get("PROCESSOR_IDENTIFIER"),
        },
        "ram_gb": _ram_gb(),
        "hostname": platform.node(),
        "python": platform.python_version(),
        "python_executable": sys.executable,
        "rustc": rustc,
        "cargo": cargo,
        "qat_version": version_text,
        "binary": {
            "path": str(binary),
            "path_relative": _relative_or_absolute(binary, root),
            "sha256": sha256_file(binary),
            "bytes": binary.stat().st_size,
            "profile": binary.parent.name if binary.parent.name in {"debug", "release"} else "custom",
        },
        "doctor": doctor_summary,
        "doctor_file": "environment/doctor.json",
        "doctor_sha256": sha256_file(doctor_path) if doctor_path.is_file() else None,
        "mode": {"QAT_FORCE_LOCAL": "1", "network": "not used by the harness"},
    }


def _relative_or_absolute(path: Path, root: Path) -> str:
    try:
        return Path(path).resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return str(path)


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------


def _make_run_id(root: Path, trials: int, explicit: str | None, out_root: Path) -> str:
    if explicit:
        candidate = explicit
        if (out_root / candidate).exists():
            raise FileExistsError(f"run directory already exists: {out_root / candidate}")
        return candidate
    git = _git_info(root)
    stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
    base = f"{stamp}__{git['commit_short']}__qatt__n{trials}"
    candidate = base
    index = 2
    while (out_root / candidate).exists():
        candidate = f"{base}-{index}"
        index += 1
    return candidate


def _task_files(task: dict[str, Any]) -> list[str]:
    files = list(task.get("fixture_files", [])) + list(task.get("golden_files", []))
    if task.get("grader"):
        files.append(str(task["grader"]))
    return files


def prepare_config(
    root: Path,
    suite: dict[str, Any],
    selected: list[dict[str, Any]],
    trials: int,
    seed: int,
    run_id: str,
    binary: Path,
    env: dict[str, Any],
    started_utc: str,
    command_argv: list[str],
) -> dict[str, Any]:
    tasks: dict[str, Any] = {}
    for task in selected:
        fixture_files = list(task.get("fixture_files", []))
        golden_files = list(task.get("golden_files", []))
        grader = task.get("grader")
        grader_path = str(grader) if grader else ""
        hashes = {}
        for rel in sorted(set(fixture_files + golden_files + ([grader_path] if grader_path else []))):
            path = root / rel
            hashes[rel] = sha256_file(path) if path.is_file() else None
        tasks[task["id"]] = {
            "id": task["id"],
            "slug": task["slug"],
            "title": task["title"],
            "category": task["category"],
            "pass_bar": task["pass_bar"],
            "time_cap_s": task["time_cap_s"],
            "criteria": [dict(item) for item in task["criteria"]],
            "fixture_files": fixture_files,
            "golden_files": golden_files,
            "fixture_sha256": bundle_digest(fixture_files, root) if fixture_files else None,
            "golden_sha256": bundle_digest(golden_files, root) if golden_files else None,
            "grader": grader_path or None,
            "grader_sha256": hashes.get(grader_path) if grader_path else None,
            "file_hashes": hashes,
        }
    return {
        "suite": suite["suite"],
        "suite_version": suite["suite_version"],
        "run_id": run_id,
        "started_utc": started_utc,
        "trials": trials,
        "seed": seed,
        "treatment": "qatt",
        "commit": env["commit"],
        "commit_short": env["commit_short"],
        "worktree_dirty": env["worktree_dirty"],
        "binary_path": env["binary"]["path_relative"],
        "binary_sha256": env["binary"]["sha256"],
        "binary_profile": env["binary"]["profile"],
        "suite_dir": SUITE_REL,
        "suite_sha256": sha256_file(root / SUITE_REL / "suite.json"),
        "fixtures_lock_sha256": sha256_file(root / SUITE_REL / "fixtures.lock.json"),
        "command": {
            "argv": list(command_argv),
            "cwd": os.getcwd(),
            "shell": shlex.join(["python", "-m", "qat_bench", *command_argv]),
        },
        "registered_tasks": [
            {"id": task["id"], "title": task["title"], "category": task["category"], "status": task["status"]}
            for task in suite["tasks"]
        ],
        "tasks": tasks,
        "caveats": list(RUN_CAVEATS),
        "result_schema": RESULT_SCHEMA,
    }


# ---------------------------------------------------------------------------
# trial result / summary
# ---------------------------------------------------------------------------


def _fill_criteria(
    ctx: TrialContext,
    task: dict[str, Any],
    duration_ms: int,
    error: str | None,
) -> tuple[list[dict[str, Any]], str | None]:
    definitions = task["criteria"]
    order = {item["id"]: index for index, item in enumerate(definitions)}
    by_id: dict[str, dict[str, Any]] = {}
    notes: list[str] = []
    for check in ctx.checks:
        cid = check["id"]
        if cid not in order:
            error = error or f"grader emitted unregistered criterion {cid}"
            continue
        if cid in by_id:
            notes.append(f"duplicate criterion {cid} ignored")
            continue
        if not check.get("description"):
            check["description"] = definitions[order[cid]]["description"]
        by_id[cid] = check

    for definition in definitions:
        cid = definition["id"]
        if cid in by_id:
            continue
        if cid.endswith("_within_time_cap"):
            passed = error is None and duration_ms <= int(task["time_cap_s"]) * 1000
            ctx.check(
                cid,
                passed,
                f"<= {int(task['time_cap_s']) * 1000} ms",
                f"{duration_ms} ms",
                definition["description"],
            )
        else:
            ctx.check(
                cid,
                False,
                definition["description"],
                f"not reached ({error or 'grader did not record this criterion'})",
                definition["description"],
            )
        by_id[cid] = ctx.checks[-1]

    checks = [by_id[definition["id"]] for definition in definitions if definition["id"] in by_id]
    for note in notes:
        if note not in ctx.notes:
            ctx.notes.append(note)
    return checks, error


def _build_trial_result(
    *,
    ctx: TrialContext,
    task: dict[str, Any],
    config_task: dict[str, Any],
    env: dict[str, Any],
    trial: int,
    seed: int,
    started_utc: str,
    finished_utc: str,
    duration_ms: int,
    checks: list[dict[str, Any]],
    error: str | None,
) -> dict[str, Any]:
    passed_all = error is None and len(checks) == len(task["criteria"]) and all(c["pass"] for c in checks)
    status = "pass" if passed_all else ("error" if error else "fail")
    artifacts = sorted(ctx.artifacts.values(), key=lambda item: item["path"])
    notes = list(ctx.notes)
    if error:
        notes.append(f"grader error: {error}")
    result: dict[str, Any] = {
        "schema": RESULT_SCHEMA,
        "suite": "qat-bench-v0",
        "suite_version": "0.1.0",
        "task_id": task["id"],
        "treatment": "qatt",
        "trial": trial,
        "seed": seed,
        "status": status,
        "commit": env["commit"],
        "binary_sha256": env["binary"]["sha256"],
        "fixture_sha256": config_task["fixture_sha256"],
        "golden_sha256": config_task["golden_sha256"],
        "grader_sha256": config_task["grader_sha256"],
        "env": {
            "os": env["os"]["platform"],
            "cpu": env["cpu"]["model"],
            "ram_gb": env["ram_gb"],
            "hostname": env["hostname"],
            "python": env["python"],
            "started_utc": started_utc,
            "finished_utc": finished_utc,
        },
        "criteria": checks,
        "metrics": ctx.metrics,
        "duration_ms": duration_ms,
        "human_interventions": 0,
        "usage": {"tokens_in": 0, "tokens_out": 0, "tool_calls": len(ctx.calls)},
        "artifacts": artifacts,
        "notes": " | ".join(notes) if notes else "",
        "error": error,
        "started_utc": started_utc,
        "finished_utc": finished_utc,
    }
    return result


def _write_trial_jsonl(
    path: Path,
    *,
    ctx: TrialContext,
    task: dict[str, Any],
    trial: int,
    seed: int,
    started_utc: str,
    trial_result: dict[str, Any],
) -> None:
    events: list[dict[str, Any]] = [
        {
            "type": "trial_start",
            "suite": "qat-bench-v0",
            "suite_version": "0.1.0",
            "task_id": task["id"],
            "trial": trial,
            "seed": seed,
            "started_utc": started_utc,
            "qat_binary_sha256": trial_result["binary_sha256"],
            "fixture_sha256": trial_result["fixture_sha256"],
            "golden_sha256": trial_result["golden_sha256"],
            "grader_sha256": trial_result["grader_sha256"],
        }
    ]
    events.extend(call.as_event() for call in ctx.calls)
    events.extend({"type": "check", **check} for check in trial_result["criteria"])
    if trial_result["artifacts"]:
        events.append({"type": "artifacts", "artifacts": trial_result["artifacts"]})
    events.append({"type": "trial_result", "result": trial_result})
    path.write_text(
        "".join(json.dumps(event, ensure_ascii=False) + "\n" for event in events),
        encoding="utf-8",
        newline="\n",
    )


def _median(values: list[int]) -> int | float:
    if not values:
        return 0
    value = statistics.median(values)
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def _summary_env(env: dict[str, Any]) -> dict[str, Any]:
    return {
        "os": env["os"]["platform"],
        "cpu": env["cpu"]["model"],
        "ram_gb": env["ram_gb"],
        "hostname": env["hostname"],
        "python": env["python"],
        "rustc": env["rustc"],
        "qat_version": env["qat_version"],
        "worktree_dirty": env["worktree_dirty"],
        "binary_sha256_end": env["binary"].get("sha256_end"),
    }


def build_summary(
    raw_results: list[dict[str, Any]],
    config: dict[str, Any],
    env: dict[str, Any],
) -> dict[str, Any]:
    tasks_summary: dict[str, Any] = {}
    for task_id, task_cfg in config["tasks"].items():
        results = sorted(
            (result for result in raw_results if result.get("task_id") == task_id),
            key=lambda result: int(result.get("trial", 0)),
        )
        durations = [int(result["duration_ms"]) for result in results]
        passed = sum(1 for result in results if result["status"] == "pass")
        criteria_summary: dict[str, Any] = {}
        for definition in task_cfg["criteria"]:
            cid = definition["id"]
            hits = sum(
                1
                for result in results
                if any(check["id"] == cid and check["pass"] for check in result["criteria"])
            )
            criteria_summary[cid] = {
                "trials_passed": hits,
                "trials_run": len(results),
                "pass": bool(results) and hits == len(results),
            }
        signatures = {
            tuple((check["id"], check["pass"]) for check in sorted(result["criteria"], key=lambda c: c["id"]))
            for result in results
        }
        identical = len(signatures) == 1 and bool(results)
        tta = {
            "min": min(durations) if durations else None,
            "median": _median(durations) if durations else None,
            "max": max(durations) if durations else None,
        }
        failures = [
            {"trial": result["trial"], "status": result["status"], "error": result.get("error")}
            for result in results
            if result["status"] != "pass"
        ]
        notes = sorted({str(result.get("notes", "")) for result in results if result.get("notes")})
        trials_summary = [
            {
                "trial": result["trial"],
                "status": result["status"],
                "duration_ms": result["duration_ms"],
                "metrics": result.get("metrics", {}),
                "criteria_passed": sum(1 for check in result["criteria"] if check["pass"]),
                "criteria_total": len(result["criteria"]),
                "tool_calls": result["usage"]["tool_calls"],
            }
            for result in results
        ]
        complete = len(results) == int(config["trials"]) and all(
            result["status"] == "pass" for result in results
        )
        tasks_summary[task_id] = {
            "title": task_cfg["title"],
            "pass_bar": task_cfg["pass_bar"],
            "time_cap_s": task_cfg["time_cap_s"],
            "status": "pass" if complete else "fail",
            "trials_run": len(results),
            "trials_passed": passed,
            "tsr": f"{passed}/{len(results)}",
            "tta_ms": tta,
            "verdicts_identical": identical,
            "criteria": criteria_summary,
            "failures": failures,
            "notes": notes,
            "trials": trials_summary,
            "raw": [f"raw/{task_id}-trial-{int(result['trial']):02d}.jsonl" for result in results],
        }

    registered = config["registered_tasks"]
    measured_ids = list(config["tasks"].keys())
    passed_tasks = [task_id for task_id in measured_ids if tasks_summary[task_id]["status"] == "pass"]
    failed_tasks = [task_id for task_id in measured_ids if tasks_summary[task_id]["status"] != "pass"]
    blocked = [item["id"] for item in registered if item["status"] == "blocked"]
    not_run = [
        item["id"]
        for item in registered
        if item["status"] == "not_run" and item["id"] not in measured_ids
    ]
    return {
        "suite": config["suite"],
        "suite_version": config["suite_version"],
        "run_id": config["run_id"],
        "started_utc": config["started_utc"],
        "finished_utc": config["finished_utc"],
        "treatment": config["treatment"],
        "trials_requested": config["trials"],
        "seed": config["seed"],
        "commit": config["commit"],
        "commit_short": config["commit_short"],
        "worktree_dirty": config["worktree_dirty"],
        "binary_sha256": config["binary_sha256"],
        "binary_path": config["binary_path"],
        "binary_profile": config["binary_profile"],
        "env": _summary_env(env),
        "command": config["command"],
        "tasks": tasks_summary,
        "suite_score": {
            "passed": len(passed_tasks),
            "measured": len(measured_ids),
            "registered": len(registered),
            "fraction": f"{len(passed_tasks)}/{len(registered)}",
            "passed_tasks": passed_tasks,
            "failed_tasks": failed_tasks,
            "blocked_tasks": blocked,
            "not_run_tasks": not_run,
        },
        "caveats": list(config["caveats"]),
    }


# ---------------------------------------------------------------------------
# RESULTS.md (generated from summary/config/env, never hand-edited)
# ---------------------------------------------------------------------------


def _fmt_ms(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, float) and not value.is_integer():
        return f"{value:.1f}"
    return str(int(value))


def _fmt_cell(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_results_md(summary: dict[str, Any], config: dict[str, Any], env: dict[str, Any]) -> str:
    lines: list[str] = []
    add = lines.append
    add("# QAT Bench v0 — Results")
    add("")
    add(f"**Run ID:** `{summary['run_id']}`  ")
    add(f"**Suite:** `{summary['suite']}` `{summary['suite_version']}` · **Treatment:** `{summary['treatment']}` · **Trials:** n={summary['trials_requested']} · **Seed:** {summary['seed']}  ")
    add(f"**Started (UTC):** {summary['started_utc']} · **Finished (UTC):** {summary['finished_utc']}  ")
    add(f"**Commit:** `{summary['commit']}` (working tree dirty: {str(summary['worktree_dirty']).lower()})  ")
    add(f"**Binary:** `{summary['binary_path']}` · profile `{summary['binary_profile']}` · SHA-256 `{summary['binary_sha256']}`  ")
    add(f"**Host:** {summary['env']['os']} · CPU {summary['env']['cpu']} · RAM {summary['env']['ram_gb']} GB · hostname `{summary['env']['hostname']}`  ")
    add("")
    add(
        "This file is generated by `python/qat_bench/harness.py` from the raw `trial_result` "
        "events, `config.json` and `env.json`; it is covered by `SHA256SUMS`. Do not hand-edit: "
        "a correction creates a new run directory with `supersedes`."
    )
    add("")
    add("## Outcome — all 12 registered tasks")
    add("")
    add("| Task | Status | Trials passed | TTA median [min, max] ms |")
    add("|---|---|---|---|")
    measured_by_id = summary["tasks"]
    for item in config["registered_tasks"]:
        task_id = item["id"]
        if task_id in measured_by_id:
            task = measured_by_id[task_id]
            status = "PASS" if task["status"] == "pass" else "FAIL"
            tta = task["tta_ms"]
            tta_cell = (
                f"{_fmt_ms(tta['median'])} [{_fmt_ms(tta['min'])}, {_fmt_ms(tta['max'])}]"
                if tta["median"] is not None
                else "—"
            )
            add(f"| {task_id} | {status} | {task['tsr']} | {tta_cell} |")
        elif item["status"] == "blocked":
            add(f"| {task_id} | BLOCKED | — | — |")
        else:
            add(f"| {task_id} | NOT_RUN | — | — |")
    add("")
    score = summary["suite_score"]
    add(
        f"**Suite score:** {score['passed']}/{score['registered']} registered tasks passed "
        f"({score['measured']} measured, {len(score['failed_tasks'])} failed, "
        f"{len(score['not_run_tasks'])} not_run, {len(score['blocked_tasks'])} blocked)."
    )
    if score["blocked_tasks"]:
        add(f"Blocked: {', '.join(score['blocked_tasks'])}. Not run: {', '.join(score['not_run_tasks']) or '—'}.")
    add("")
    add(
        "**No baseline was run.** These are single-treatment QATT measurements only: no comparative, "
        "leader or superlative wording is supported. All five trials per measured task are included "
        "below; failures are reported, not hidden. The suite-score denominator is all 12 registered tasks."
    )
    add("")
    add("## Per-task detail")
    add("")
    for task_id, task in summary["tasks"].items():
        add(f"### {task_id} — {task['title']}")
        add("")
        add(f"- **Status:** {'PASS' if task['status'] == 'pass' else 'FAIL'} · **TSR:** {task['tsr']} · "
            f"**Trials run:** {task['trials_run']} · **Verdicts identical:** {str(task['verdicts_identical']).lower()}")
        tta = task["tta_ms"]
        add(f"- **TTA:** median {_fmt_ms(tta['median'])} ms [min {_fmt_ms(tta['min'])}, max {_fmt_ms(tta['max'])}] · cap {task['time_cap_s'] * 1000} ms")
        add(f"- **Registered pass bar:** {task['pass_bar']}")
        add("")
        add("| Criterion | Trials passed |")
        add("|---|---|")
        for cid, agg in task["criteria"].items():
            suffix = "" if agg["pass"] else " (FAIL)"
            add(f"| {cid}{suffix} | {agg['trials_passed']}/{agg['trials_run']} |")
        add("")
        metric_keys: list[str] = []
        for trial in task["trials"]:
            for key in trial.get("metrics", {}):
                if key not in metric_keys:
                    metric_keys.append(key)
        if metric_keys:
            add("| Metric | Per-trial values |")
            add("|---|---|")
            for key in metric_keys:
                values = [trial.get("metrics", {}).get(key) for trial in task["trials"]]
                distinct: list[Any] = []
                for value in values:
                    if value not in distinct:
                        distinct.append(value)
                rendered = _fmt_cell(distinct[0]) if len(distinct) == 1 else " / ".join(_fmt_cell(v) for v in values)
                add(f"| {key} | {rendered} |")
            add("")
        if task["failures"]:
            add("**Failures:**")
            for failure in task["failures"]:
                add(f"- trial {failure['trial']}: {failure['status']} — {_fmt_cell(failure.get('error'))}")
            add("")
        if task["notes"]:
            for note in task["notes"]:
                add(f"> Note: {note}")
            add("")
        add(f"Raw: {', '.join('`' + path + '`' for path in task['raw'])}")
        add("")
    add("## Environment")
    add("")
    add("| Field | Value |")
    add("|---|---|")
    add(f"| Commit | `{env['commit']}` (branch `{env['branch']}`, dirty: {str(env['worktree_dirty']).lower()}, status sha256 `{env['worktree_status_sha256']}`) |")
    add(f"| OS | {env['os']['platform']} |")
    add(f"| OS version | {env['os']['version']} |")
    add(f"| CPU | {env['cpu']['model']} ({env['cpu']['logical_cpus']} logical CPUs) |")
    add(f"| RAM | {env['ram_gb']} GB |")
    add(f"| Rust | {_fmt_cell(env['rustc'])} |")
    add(f"| Cargo | {_fmt_cell(env['cargo'])} |")
    add(f"| QAT version | {_fmt_cell(env['qat_version'])} |")
    add(f"| Binary | `{env['binary']['path_relative']}` · sha256 `{env['binary']['sha256']}` · {env['binary']['bytes']} bytes |")
    add(f"| Python | {env['python']} |")
    if env["doctor"].get("captured"):
        wsl2 = env["doctor"].get("wsl2") or {}
        ring0 = env["doctor"].get("linux_ring0") or {}
        add(f"| qat doctor | ok={env['doctor'].get('ok')} · wsl2={wsl2.get('state')} · linux_ring0={ring0.get('status')} |")
        add(f"| Doctor artifact | `{env['doctor_file']}` sha256 `{env['doctor_sha256']}` |")
    add("")
    add("## Commands")
    add("")
    add("Recorded invocation (see `command.txt`):")
    add("")
    add("```")
    add(config["command"]["shell"])
    add("```")
    add("")
    run_rel = f"bench/results/qat-bench-v0/{summary['run_id']}"
    add("Verification and summary from the repository's `python/` directory:")
    add("")
    add("```powershell")
    add(f"uv run python -m qat_bench verify ..\\{run_rel.replace('/', chr(92))}")
    add(f"uv run python -m qat_bench summary ..\\{run_rel.replace('/', chr(92))}")
    add("uv run python -m qat_bench claims check")
    add("```")
    add("")
    add("## Caveats")
    add("")
    for caveat in summary["caveats"]:
        add(f"- {caveat}")
    add("")
    add("## Evidence layout")
    add("")
    add("- `raw/QB-XX-trial-NN.jsonl` — per-trial event log (trial_start, every CLI call, checks, artifacts, trial_result).")
    add("- `artifacts/` — large raw CLI stdout, proofs, tamper plans, ledger listings and observations referenced by the JSONL.")
    add("- `environment/` — `qat doctor --json`, qat version, git status.")
    add("- `summary.json` — regenerated from raw by `verify` and compared; `SHA256SUMS` covers every file except itself.")
    add("- `config.json` / `env.json` — pinned hashes and environment metadata.")
    add("")
    add("Claim register: `claims/CLAIMS.json` (human view `docs/CLAIMS.md`). Evidence index: `docs/BENCHMARKS.md`.")
    add("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# manifest / run
# ---------------------------------------------------------------------------


def write_manifest(run_dir: Path) -> int:
    lines = []
    for path in sorted(run_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(run_dir).as_posix()
        if rel == "SHA256SUMS":
            continue
        lines.append(f"{sha256_file(path)}  {rel}")
    (run_dir / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return len(lines)


def _resolve_task_ids(suite: dict[str, Any], requested: list[str] | None) -> list[dict[str, Any]]:
    tasks = suite["tasks"]
    by_id = {task["id"]: task for task in tasks}
    if not requested or requested == ["all"]:
        chosen = [task["id"] for task in tasks if task["status"] == "ready"]
    else:
        chosen = []
        for item in requested:
            for part in str(item).split(","):
                part = part.strip()
                if part:
                    chosen.append(part)
        chosen = list(dict.fromkeys(chosen))
    selected: list[dict[str, Any]] = []
    for task_id in chosen:
        if task_id not in by_id:
            raise ValueError(f"unknown task id: {task_id}")
        task = by_id[task_id]
        if task["status"] != "ready":
            raise ValueError(
                f"task {task_id} has registration status {task['status']!r} and cannot be run: "
                f"{task.get('registration_note', '')}"
            )
        if task_id not in GRADERS:
            raise ValueError(f"task {task_id} has no registered grader")
        selected.append(task)
    if not selected:
        raise ValueError("no ready tasks selected")
    return selected


def run_suite(
    *,
    root: Path | None = None,
    task_ids: list[str] | None = None,
    trials: int | None = None,
    seed: int = 1337,
    out: Path | None = None,
    run_id: str | None = None,
    binary: Path | None = None,
    command_argv: list[str] | None = None,
    progress: bool = True,
) -> dict[str, Any]:
    root = (Path(root) if root else repo_root()).resolve()
    suite = load_suite(root)
    suite_dir = root / SUITE_REL
    lock_report = verify_lock(root)
    if not lock_report["ok"]:
        raise RuntimeError(
            "fixtures.lock.json does not match the registered suite; refusing to record a run. "
            f"mismatches={len(lock_report['mismatches'])} missing={lock_report['missing']} "
            f"unlisted={lock_report['unlisted']}. Rebuild the suite/lock or restore the registered files."
        )
    selected = _resolve_task_ids(suite, task_ids)
    trial_count = int(trials if trials is not None else suite["trials"]["n"])
    if trial_count < 1:
        raise ValueError("--trials must be >= 1")
    out_root = (Path(out) if out else root / "bench" / "results" / "qat-bench-v0").resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    run_id_resolved = _make_run_id(root, trial_count, run_id, out_root)
    run_dir = out_root / run_id_resolved
    run_dir.mkdir(parents=True, exist_ok=False)
    (run_dir / "raw").mkdir()
    (run_dir / "artifacts").mkdir()
    started_dt = utc_now()
    started_utc = utc_iso(started_dt)

    binary_path = Path(binary).resolve() if binary else find_qat_binary(root)
    if not binary_path.is_file():
        raise FileNotFoundError(f"QAT binary not found: {binary_path}")
    env = collect_env(root, binary_path, run_dir)
    config = prepare_config(
        root=root,
        suite=suite,
        selected=selected,
        trials=trial_count,
        seed=seed,
        run_id=run_id_resolved,
        binary=binary_path,
        env=env,
        started_utc=started_utc,
        command_argv=list(command_argv) if command_argv is not None else sys.argv[1:],
    )
    command_path = run_dir / "command.txt"
    command_path.write_text(
        "\n".join(
            [
                f"run_id: {run_id_resolved}",
                f"cwd: {config['command']['cwd']}",
                f"argv: {json.dumps(config['command']['argv'], ensure_ascii=False)}",
                f"command: {config['command']['shell']}",
                f"binary: {binary_path}",
                "",
            ]
        ),
        encoding="utf-8",
    )
    (run_dir / "config.json").write_text(
        json.dumps(config, indent=2, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8"
    )
    (run_dir / "env.json").write_text(
        json.dumps(env, indent=2, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8"
    )

    raw_results: list[dict[str, Any]] = []
    for task in selected:
        for trial in range(1, trial_count + 1):
            work_root = Path(tempfile.mkdtemp(prefix=f"qat-bench-{task['id']}-{trial:02d}-"))
            ctx = TrialContext(
                binary=binary_path,
                repo_root=root,
                suite_dir=suite_dir,
                run_dir=run_dir,
                task=task,
                task_dir=suite_dir / "tasks" / task["slug"],
                trial=trial,
                seed=seed,
                work_root=work_root,
            )
            trial_started = utc_now()
            trial_started_utc = utc_iso(trial_started)
            start = time.perf_counter()
            error: str | None = None
            try:
                GRADERS[task["id"]](ctx)
            except Exception as exc:  # noqa: BLE001 - a failed trial must be recorded, not hidden
                error = f"{type(exc).__name__}: {exc}"
            duration_ms = max(0, int(round((time.perf_counter() - start) * 1000)))
            trial_finished_utc = utc_iso()
            checks, error = _fill_criteria(ctx, task, duration_ms, error)
            result = _build_trial_result(
                ctx=ctx,
                task=task,
                config_task=config["tasks"][task["id"]],
                env=env,
                trial=trial,
                seed=seed,
                started_utc=trial_started_utc,
                finished_utc=trial_finished_utc,
                duration_ms=duration_ms,
                checks=checks,
                error=error,
            )
            raw_path = run_dir / "raw" / f"{task['id']}-trial-{trial:02d}.jsonl"
            _write_trial_jsonl(
                raw_path,
                ctx=ctx,
                task=task,
                trial=trial,
                seed=seed,
                started_utc=trial_started_utc,
                trial_result=result,
            )
            raw_results.append(result)
            if progress:
                failed = [c["id"] for c in checks if not c["pass"]]
                print(
                    f"{task['id']} trial {trial}/{trial_count}: {result['status'].upper()} "
                    f"({duration_ms} ms, {len(ctx.calls)} CLI calls)"
                    + (f" failed={failed}" if failed else "")
                    + (f" error={error}" if error else ""),
                    flush=True,
                )
            if not os.environ.get("QAT_BENCH_KEEP_WORKDIR"):
                shutil.rmtree(work_root, ignore_errors=True)

    config["finished_utc"] = utc_iso()
    end_sha = sha256_file(binary_path)
    env["binary"]["sha256_end"] = end_sha
    env["binary_drift"] = end_sha != env["binary"]["sha256"]
    env["captured_end_utc"] = utc_iso()
    (run_dir / "config.json").write_text(
        json.dumps(config, indent=2, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8"
    )
    (run_dir / "env.json").write_text(
        json.dumps(env, indent=2, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8"
    )

    summary = build_summary(raw_results, config, env)
    (run_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8"
    )
    (run_dir / "RESULTS.md").write_text(
        render_results_md(summary, config, env), encoding="utf-8", newline="\n"
    )
    manifest_count = write_manifest(run_dir)

    ok = all(task["status"] == "pass" for task in summary["tasks"].values()) and not env["binary_drift"]
    if progress:
        print(f"run directory: {run_dir}")
        print(f"manifest: {manifest_count} files hashed")
        print(
            "suite score: "
            f"{summary['suite_score']['passed']}/{summary['suite_score']['registered']} "
            f"(measured {summary['suite_score']['measured']}, failed {len(summary['suite_score']['failed_tasks'])}, "
            f"blocked {summary['suite_score']['blocked_tasks']}, not_run {summary['suite_score']['not_run_tasks']})"
        )
        if env["binary_drift"]:
            print("WARNING: binary sha256 changed during the run (see env.json binary_drift)")
    return {"ok": ok, "run_dir": str(run_dir), "summary": summary, "env": env, "config": config}


# ---------------------------------------------------------------------------
# verification
# ---------------------------------------------------------------------------


def _parse_manifest(run_dir: Path) -> tuple[dict[str, str], list[str]]:
    errors: list[str] = []
    manifest_path = run_dir / "SHA256SUMS"
    entries: dict[str, str] = {}
    if not manifest_path.is_file():
        return entries, ["SHA256SUMS is missing"]
    for number, line in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        if "  " not in line:
            errors.append(f"SHA256SUMS line {number} is malformed")
            continue
        digest, rel = line.split("  ", 1)
        if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            errors.append(f"SHA256SUMS line {number} has an invalid digest")
            continue
        if rel.startswith("/") or ".." in Path(rel).parts or "\\" in rel:
            errors.append(f"SHA256SUMS line {number} has an unsafe path: {rel}")
            continue
        if rel in entries:
            errors.append(f"SHA256SUMS lists {rel} more than once")
        entries[rel] = digest
    return entries, errors


def read_trial_results(run_dir: Path) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    results: list[dict[str, Any]] = []
    raw_dir = run_dir / "raw"
    if not raw_dir.is_dir():
        return results, ["raw/ directory is missing"]
    for path in sorted(raw_dir.glob("*.jsonl")):
        found: list[dict[str, Any]] = []
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as error:
                errors.append(f"{path.name}:{number}: invalid JSON: {error}")
                continue
            if event.get("type") == "trial_result":
                result = event.get("result")
                if isinstance(result, dict):
                    found.append(result)
                else:
                    errors.append(f"{path.name}:{number}: trial_result has no result object")
        if len(found) != 1:
            errors.append(f"{path.name}: expected exactly one trial_result event, found {len(found)}")
            continue
        result = found[0]
        expected_name = f"{result.get('task_id')}-trial-{int(result.get('trial', 0)):02d}.jsonl"
        if path.name != expected_name:
            errors.append(f"{path.name}: trial_result identifies itself as {expected_name}")
        results.append(result)
    return results, errors


def verify_run(run_dir: Path, root: Path | None = None) -> dict[str, Any]:
    """Re-hash the manifest, re-read raw JSONL, rebuild summary and compare."""
    root = (Path(root) if root else repo_root()).resolve()
    run_dir = Path(run_dir).resolve()
    errors: list[str] = []
    checks: dict[str, Any] = {}
    if not run_dir.is_dir():
        return {"ok": False, "run_dir": str(run_dir), "checks": {}, "errors": [f"run dir not found: {run_dir}"]}

    # 1. manifest
    entries, manifest_errors = _parse_manifest(run_dir)
    errors.extend(manifest_errors)
    actual_files = {
        path.relative_to(run_dir).as_posix()
        for path in run_dir.rglob("*")
        if path.is_file() and path.name != "SHA256SUMS"
    }
    missing_files = sorted(set(entries) - actual_files)
    unlisted = sorted(actual_files - set(entries))
    mismatches = []
    for rel, digest in entries.items():
        path = run_dir / rel
        if path.is_file():
            actual = sha256_file(path)
            if actual != digest:
                mismatches.append({"path": rel, "expected": digest, "actual": actual})
    manifest_ok = not manifest_errors and not missing_files and not unlisted and not mismatches
    checks["manifest"] = {
        "ok": manifest_ok,
        "entries": len(entries),
        "files_on_disk": len(actual_files),
        "mismatches": mismatches,
        "missing": missing_files,
        "unlisted": unlisted,
    }
    if not manifest_ok:
        errors.append("SHA256SUMS does not match the run directory")

    # 2. summary rebuild from raw
    try:
        config = json.loads((run_dir / "config.json").read_text(encoding="utf-8"))
        env = json.loads((run_dir / "env.json").read_text(encoding="utf-8"))
        summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        errors.append(f"cannot read config/env/summary: {error}")
        return {"ok": False, "run_dir": str(run_dir), "checks": checks, "errors": errors}

    raw_results, raw_errors = read_trial_results(run_dir)
    errors.extend(raw_errors)
    expected_files = {
        f"raw/{task_id}-trial-{trial:02d}.jsonl"
        for task_id in config.get("tasks", {})
        for trial in range(1, int(config.get("trials", 0)) + 1)
    }
    raw_files = {path.name for path in (run_dir / "raw").glob("*.jsonl")} if (run_dir / "raw").is_dir() else set()
    raw_file_ok = raw_files == {Path(item).name for item in expected_files}
    checks["raw_files"] = {"ok": raw_file_ok, "expected": sorted(expected_files), "found": sorted(raw_files)}
    if not raw_file_ok:
        errors.append("raw trial files do not match the configured task x trials matrix")

    rebuilt = build_summary(raw_results, config, env)
    summary_matches = rebuilt == summary
    checks["summary_matches_raw"] = {"ok": summary_matches}
    if not summary_matches:
        errors.append("summary.json does not match the summary rebuilt from raw JSONL")
        keys = sorted(set(rebuilt) | set(summary))
        diff_keys = [key for key in keys if rebuilt.get(key) != summary.get(key)]
        checks["summary_matches_raw"]["diff_keys"] = diff_keys

    # 3. suite / fixture / grader hashes still equal the recorded ones
    registration_errors: list[str] = []
    suite_path = root / SUITE_REL / "suite.json"
    lock_path = root / SUITE_REL / "fixtures.lock.json"
    if not suite_path.is_file() or sha256_file(suite_path) != config.get("suite_sha256"):
        registration_errors.append("suite.json hash differs from the recorded suite_sha256")
    if not lock_path.is_file() or sha256_file(lock_path) != config.get("fixtures_lock_sha256"):
        registration_errors.append("fixtures.lock.json hash differs from the recorded fixtures_lock_sha256")
    for task_id, task_cfg in config.get("tasks", {}).items():
        for rel, expected in task_cfg.get("file_hashes", {}).items():
            path = root / rel
            if not path.is_file() or sha256_file(path) != expected:
                registration_errors.append(f"{task_id}: {rel} hash differs from the recorded value")
    checks["registration_files_unchanged"] = {"ok": not registration_errors, "errors": registration_errors}
    errors.extend(registration_errors)

    checks["trial_results"] = {
        "ok": len(raw_results) == len(config.get("tasks", {})) * int(config.get("trials", 0)),
        "count": len(raw_results),
        "expected": len(config.get("tasks", {})) * int(config.get("trials", 0)),
    }
    if not checks["trial_results"]["ok"]:
        errors.append("number of raw trial_result records does not match config")

    return {
        "ok": not errors,
        "run_dir": str(run_dir),
        "run_id": config.get("run_id"),
        "checked_utc": utc_iso(),
        "checks": checks,
        "errors": errors,
    }
