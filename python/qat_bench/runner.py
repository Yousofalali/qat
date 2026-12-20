"""Small subprocess harness shared by QAT Bench tests and future task graders."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence


def find_qat_binary(repo_root: Path | None = None) -> Path:
    """Locate the built `qat` CLI without guessing a package manager."""
    explicit = os.environ.get("QAT_BIN")
    if explicit:
        candidate = Path(explicit)
        if candidate.is_file():
            return candidate
        raise FileNotFoundError(f"QAT_BIN does not point to a file: {candidate}")

    root = repo_root or Path(__file__).resolve().parents[2]
    names = ["qat.exe", "qat"] if os.name == "nt" else ["qat", "qat.exe"]
    for profile in ("debug", "release"):
        for name in names:
            candidate = root / "target" / profile / name
            if candidate.is_file():
                return candidate
    raise FileNotFoundError(
        "QAT CLI binary not found; build it first with `cargo build -p qat-cli` "
        "or set QAT_BIN"
    )


@dataclass
class QatRunner:
    """Run one CLI invocation with an isolated QAT_HOME and offline router."""

    binary: Path
    home: Path
    extra_env: Mapping[str, str] = field(default_factory=dict)

    def env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["QAT_HOME"] = str(self.home)
        env["QAT_FORCE_LOCAL"] = "1"
        for key in (
            "QAT_DEEPSEEK_API_KEY",
            "DEEPSEEK_API_KEY",
            "QAT_DEEPSEEK_ENDPOINT",
            "QAT_NET_PROBE",
        ):
            env.pop(key, None)
        env.update(self.extra_env)
        return env

    def run(
        self,
        args: Sequence[str],
        *,
        expect: int | None = 0,
        timeout: float = 120.0,
    ) -> subprocess.CompletedProcess[str]:
        completed = subprocess.run(
            [str(self.binary), *args],
            env=self.env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        if expect is not None and completed.returncode != expect:
            raise AssertionError(
                f"qat {' '.join(args)} exited {completed.returncode}, expected {expect}\n"
                f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
            )
        return completed

    def json(self, args: Sequence[str], *, expect: int | None = 0) -> Any:
        completed = self.run(args, expect=expect)
        try:
            return json.loads(completed.stdout)
        except json.JSONDecodeError as error:
            raise AssertionError(
                f"qat {' '.join(args)} did not emit JSON: {error}\n{completed.stdout}"
            ) from error

    def start(self, args: Sequence[str]) -> subprocess.Popen[str]:
        return subprocess.Popen(
            [str(self.binary), *args],
            env=self.env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )


def first_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()
    return ""
