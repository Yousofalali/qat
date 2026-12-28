#!/usr/bin/env python3
"""10-minute targeted reproducer for the v3.1-dev approval/evidence wave.

Run from the repository root:

    python repro/v31_verify.py --out-dir repro/v31-out

It runs the focused v3.1 suites (not the entire workspace), captures every raw
stdout/stderr log, hashes each log, and writes summary.json + SUMMARY.md.
The longer full-workspace regression remains `cargo test --workspace`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]

PYTHON_SUITES = [
    ("webauthn-rp", ["tools/qat-webauthn-rp/tests"]),
    ("remote-effect", ["tools/qat-remote-effect/tests"]),
    ("gateway+remote-binding+post-seal+MCP", ["tools/qat-gateway/tests"]),
    ("scitt-shaped", ["tools/qat-scitt/tests"]),
    ("otel-shaped", ["tools/qat-otel/tests"]),
    ("intoto-shaped", ["tools/qat-intoto/tests"]),
    ("qat-vm", ["tools/qat-vm"]),
]

RUST_STEPS = [
    ("rust-approval-crate", ["cargo", "test", "-p", "qat-approval"]),
    ("rust-aegis-lib", ["cargo", "test", "-p", "qat-aegis", "--lib"]),
    ("rust-anchor-live-tsa", ["cargo", "test", "-p", "qat-cli", "--test", "anchor"]),
    ("rust-cli-approval-tests", ["cargo", "test", "-p", "qat-cli", "--lib", "approval::tests"]),
    ("rust-cli-anchor-tests", ["cargo", "test", "-p", "qat-cli", "--lib", "anchor::tests"]),
]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_step(
    name: str,
    command: list[str],
    out_dir: Path,
    *,
    timeout: int,
    env: dict[str, str],
) -> dict[str, Any]:
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command,
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        stdout, stderr, code, timed_out = completed.stdout, completed.stderr, completed.returncode, False
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        stderr = (exc.stderr or "") + f"\n[TIMEOUT after {timeout}s]\n"
        code, timed_out = 124, True
    duration = round(time.monotonic() - started, 3)
    log_path = out_dir / f"{name}.log"
    log_path.write_text(
        f"$ {' '.join(command)}\n--- STDOUT ---\n{stdout}\n--- STDERR ---\n{stderr}\n",
        encoding="utf-8",
    )
    return {
        "name": name,
        "command": command,
        "exit_code": code,
        "ok": code == 0 and not timed_out,
        "timed_out": timed_out,
        "duration_s": duration,
        "log": str(log_path),
        "log_sha256": sha256_file(log_path),
        "stdout_tail": "\n".join(stdout.splitlines()[-12:]),
        "stderr_tail": "\n".join(stderr.splitlines()[-12:]),
    }


def git_value(args: list[str]) -> str | None:
    try:
        return subprocess.check_output(args, cwd=REPO_ROOT, text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=REPO_ROOT / "repro" / "v31-out")
    parser.add_argument("--skip-rust", action="store_true", help="Run only Python suites")
    parser.add_argument("--skip-qat-vm", action="store_true", help="Skip slow QEMU VM suite")
    parser.add_argument("--step-timeout", type=int, default=1200)
    args = parser.parse_args(argv)
    out_dir = args.out_dir.expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.setdefault("PYTHONIOENCODING", "utf-8")
    if not env.get("QAT_BIN"):
        binary = REPO_ROOT / "target" / "debug" / ("qat.exe" if sys.platform == "win32" else "qat")
        if binary.is_file():
            env["QAT_BIN"] = str(binary)

    summary: dict[str, Any] = {
        "schema": "qat-repro.v31-targeted/1",
        "status": "experimental-prototype-v3.1-dev",
        "started_utc": utc_now(),
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "cwd": str(Path.cwd()),
        "repo_root": str(REPO_ROOT),
        "git_head": git_value(["git", "rev-parse", "HEAD"]),
        "git_branch": git_value(["git", "rev-parse", "--abbrev-ref", "HEAD"]),
        "git_status_porcelain": git_value(["git", "status", "--porcelain=v1"]),
        "steps": [],
    }
    started = time.monotonic()
    if not args.skip_rust:
        for name, command in RUST_STEPS:
            summary["steps"].append(
                run_step(name, command, out_dir, timeout=args.step_timeout, env=env)
            )
    for name, extra in PYTHON_SUITES:
        if name == "qat-vm" and args.skip_qat_vm:
            continue
        command = [sys.executable, "-m", "unittest", "discover", "-s", extra[0], "-v"]
        summary["steps"].append(
            run_step(f"python-{name}", command, out_dir, timeout=args.step_timeout, env=env)
        )
    summary["finished_utc"] = utc_now()
    summary["duration_s"] = round(time.monotonic() - started, 3)
    summary["passed"] = sum(1 for step in summary["steps"] if step["ok"])
    summary["failed"] = sum(1 for step in summary["steps"] if not step["ok"])
    summary["verdict"] = "PASS" if summary["failed"] == 0 else "FAIL"
    draft_note = (
        "Workspace dirty at run time; rerun from a clean checkout before citing as a clean-tag reproduction."
        if summary["git_status_porcelain"]
        else "Clean worktree at run time."
    )
    summary["clean_worktree"] = not bool(summary["git_status_porcelain"])
    summary["note"] = draft_note + " Project-run targeted harness; not a third-party audit."
    (out_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    lines = [
        "# QAT v3.1-dev targeted reproducer",
        "",
        f"- Verdict: **{summary['verdict']}** — {summary['passed']} passed, {summary['failed']} failed",
        f"- Commit: `{summary['git_head']}` on `{summary['git_branch']}` (clean: {summary['clean_worktree']})",
        f"- Platform: {summary['platform']}; Python {summary['python']}",
        f"- Duration: {summary['duration_s']}s",
        f"- {draft_note}",
        "- Scope: targeted v3.1 suites + real MCP path; not external audit. Full workspace regression is separate.",
        "",
        "| Step | Exit | Duration (s) | Log SHA-256 |",
        "|---|---:|---:|---|",
    ]
    for step in summary["steps"]:
        lines.append(
            f"| {step['name']} | {step['exit_code']} | {step['duration_s']} | `{step['log_sha256']}` |"
        )
    lines += ["", f"Raw logs and `summary.json` are in `{out_dir}`.", ""]
    (out_dir / "SUMMARY.md").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
