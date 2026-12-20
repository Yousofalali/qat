"""Shared helpers for the QAT Bench v0 graders.

Graders are deterministic Python: they drive the real `qat` CLI through
subprocesses, own the fixtures/goldens, and record every CLI call, check and
artifact into the trial context.  No LLM judge is involved.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

INLINE_STDOUT_LIMIT = 6000
INLINE_STDERR_LIMIT = 3000


class GraderError(RuntimeError):
    """Raised when a trial cannot be graded (bad invocation, fixture drift, ...)."""


class CliFailure(GraderError):
    """Raised when a CLI invocation returns an unexpected exit code or output."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


@dataclass
class CliCall:
    n: int
    argv: list[str]
    exit_code: int
    duration_ms: int
    stdout: str
    stderr: str
    stdout_sha256: str
    stderr_sha256: str
    stdout_artifact: str | None = None
    stderr_artifact: str | None = None

    def as_event(self) -> dict[str, Any]:
        event: dict[str, Any] = {
            "type": "cli",
            "n": self.n,
            "argv": self.argv,
            "exit_code": self.exit_code,
            "duration_ms": self.duration_ms,
            "stdout_sha256": self.stdout_sha256,
            "stdout_bytes": len(self.stdout.encode("utf-8")),
            "stderr_sha256": self.stderr_sha256,
            "stderr_bytes": len(self.stderr.encode("utf-8")),
        }
        if self.stdout_artifact is not None:
            event["stdout_artifact"] = self.stdout_artifact
            event["stdout_preview"] = self.stdout[:300]
        else:
            event["stdout"] = self.stdout
        if self.stderr_artifact is not None:
            event["stderr_artifact"] = self.stderr_artifact
            event["stderr_preview"] = self.stderr[:300]
        else:
            event["stderr"] = self.stderr
        return event


@dataclass
class TrialContext:
    binary: Path
    repo_root: Path
    suite_dir: Path
    run_dir: Path
    task: dict[str, Any]
    task_dir: Path
    trial: int
    seed: int
    work_root: Path
    artifact_rel_dir: str = ""
    calls: list[CliCall] = field(default_factory=list)
    checks: list[dict[str, Any]] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    artifacts: dict[str, dict[str, Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.artifact_rel_dir:
            self.artifact_rel_dir = f"artifacts/{self.task['id']}/trial-{self.trial:02d}"
        (self.run_dir / self.artifact_rel_dir).mkdir(parents=True, exist_ok=True)
        self.task_dir = Path(self.task_dir)

    # ---- paths / env -----------------------------------------------------
    @property
    def task_id(self) -> str:
        return str(self.task["id"])

    def new_home(self, name: str) -> Path:
        """Create an isolated QAT_HOME directory for one lane inside this trial."""
        safe = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in name)
        path = self.work_root / f"home-{safe}"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def _env(self, home: Path) -> dict[str, str]:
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

    # ---- artifacts -------------------------------------------------------
    def _record_artifact(self, rel: str, data: bytes, description: str) -> None:
        self.artifacts[rel] = {
            "path": rel,
            "sha256": sha256_bytes(data),
            "bytes": len(data),
            "description": description,
        }

    def save_bytes(self, name: str, data: bytes, description: str = "") -> str:
        rel = f"{self.artifact_rel_dir}/{name}"
        path = self.run_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        self._record_artifact(rel, data, description or name)
        return rel

    def save_text(self, name: str, text: str, description: str = "") -> str:
        return self.save_bytes(name, text.encode("utf-8"), description or name)

    def save_json(self, name: str, value: Any, description: str = "") -> str:
        text = json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
        return self.save_text(name, text, description or name)

    def register_artifact(self, path: Path, description: str = "") -> str:
        """Register a file already written below the run directory."""
        path = Path(path)
        try:
            rel = path.resolve().relative_to(self.run_dir.resolve()).as_posix()
        except ValueError as error:
            raise GraderError(f"artifact is outside the run directory: {path}") from error
        data = path.read_bytes()
        self._record_artifact(rel, data, description or path.name)
        return rel

    def artifact_path(self, name: str) -> Path:
        return self.run_dir / self.artifact_rel_dir / name

    # ---- CLI -------------------------------------------------------------
    def qat(
        self,
        home: Path,
        args: Sequence[str],
        *,
        expect: Sequence[int] | None = (0,),
        timeout: float = 180.0,
        label: str | None = None,
    ) -> CliCall:
        """Run the real QAT CLI once, record it, and optionally assert its exit code."""
        argv = [str(item) for item in args]
        n = len(self.calls) + 1
        started = time.perf_counter()
        try:
            completed = subprocess.run(
                [str(self.binary), *argv],
                env=self._env(home),
                cwd=str(self.repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise CliFailure(f"qat {' '.join(argv)} timed out after {timeout}s") from error
        duration_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        slug = label or "stdout"

        stdout_artifact = None
        if len(stdout) > INLINE_STDOUT_LIMIT:
            name = f"call-{n:02d}-{slug}.stdout.txt"
            stdout_artifact = self.save_text(
                name, stdout, f"stdout of CLI call {n}: qat {' '.join(argv[:3])}"
            )

        stderr_artifact = None
        if len(stderr) > INLINE_STDERR_LIMIT:
            name = f"call-{n:02d}-{slug}.stderr.txt"
            stderr_artifact = self.save_text(
                name, stderr, f"stderr of CLI call {n}: qat {' '.join(argv[:3])}"
            )

        call = CliCall(
            n=n,
            argv=argv,
            exit_code=completed.returncode,
            duration_ms=duration_ms,
            stdout=stdout,
            stderr=stderr,
            stdout_sha256=sha256_text(stdout),
            stderr_sha256=sha256_text(stderr),
            stdout_artifact=stdout_artifact,
            stderr_artifact=stderr_artifact,
        )
        self.calls.append(call)

        if expect is not None and completed.returncode not in expect:
            raise CliFailure(
                f"qat {' '.join(argv)} exited {completed.returncode}, expected {list(expect)}; "
                f"stderr={stderr[:500]!r}; stdout={stdout[:500]!r}"
            )
        return call

    def qat_json(
        self,
        home: Path,
        args: Sequence[str],
        *,
        expect: Sequence[int] | None = (0,),
        timeout: float = 180.0,
        label: str | None = None,
    ) -> tuple[CliCall, Any]:
        call = self.qat(home, args, expect=expect, timeout=timeout, label=label)
        try:
            parsed = json.loads(call.stdout)
        except json.JSONDecodeError as error:
            raise CliFailure(
                f"qat {' '.join(args)} did not emit parseable JSON: {error}; "
                f"stdout={call.stdout[:500]!r}; stderr={call.stderr[:500]!r}"
            ) from error
        return call, parsed

    # ---- checks ----------------------------------------------------------
    def check(
        self,
        cid: str,
        passed: bool,
        expected: Any,
        observed: Any,
        description: str = "",
    ) -> bool:
        entry = {
            "id": cid,
            "description": description,
            "expected": expected if isinstance(expected, str) else json.dumps(expected, ensure_ascii=False),
            "observed": observed if isinstance(observed, str) else json.dumps(observed, ensure_ascii=False),
            "pass": bool(passed),
        }
        self.checks.append(entry)
        return bool(passed)


class LoopbackGuard:
    """A loopback-only TCP listener that counts accepted connections."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.05)
        host, port = self._sock.getsockname()
        self.address = f"{host}:{port}"
        self.connections = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="qat-bench-loopback-guard", daemon=True)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                connection, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.connections += 1
            try:
                connection.close()
            except OSError:
                pass

    def __enter__(self) -> "LoopbackGuard":
        self._thread.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        try:
            self._sock.close()
        except OSError:
            pass
