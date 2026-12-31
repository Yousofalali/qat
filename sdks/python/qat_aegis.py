"""Thin Python client for the QAT Aegis CLI (preview).

This is a convenience SDK around the signed `qat` binary: it does not
independently re-implement verification. For an independent implementation,
start from the spec and conformance vectors; for browser verification, open the
Proof Theatre. The wrapper makes `verify`, `compose`, `demo` and `run` usable
from Python with parsed JSON and typed errors.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Iterable, Sequence


class QatAegisError(RuntimeError):
    """Raised when the QAT CLI fails in a way the caller must handle."""

    def __init__(self, message: str, exit_code: int = -1, stdout: str = "", stderr: str = ""):
        super().__init__(message)
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr


def find_qat() -> str:
    """Locate the qat binary: QAT_BIN, repo target/debug, or PATH."""
    env = os.environ.get("QAT_BIN")
    if env:
        if not Path(env).is_file():
            raise QatAegisError(f"QAT_BIN does not exist: {env}")
        return env
    suffix = ".exe" if os.name == "nt" else ""
    repo = Path(__file__).resolve().parents[2]
    candidate = repo / "target" / "debug" / f"qat{suffix}"
    if candidate.is_file():
        return str(candidate)
    found = shutil.which("qat")
    if found:
        return found
    raise QatAegisError("qat binary not found; set QAT_BIN or build with `cargo build -p qat-cli --bin qat`")


def _parse_json(stdout: str) -> dict[str, Any]:
    try:
        return json.loads(stdout)
    except json.JSONDecodeError:
        start = stdout.find("{")
        if start >= 0:
            try:
                return json.loads(stdout[start:])
            except json.JSONDecodeError:
                pass
        raise QatAegisError(f"qat did not return JSON: {stdout[:400]!r}")


class AegisClient:
    """Client for `qat aegis` / `qat-oracle`-style JSON output.

    Example:
        client = AegisClient()
        report = client.verify("examples/aegis-demo/allowed.aegis.json")
        assert report["valid"]
    """

    def __init__(self, qat_bin: str | None = None, timeout: int = 180):
        self.qat_bin = qat_bin or find_qat()
        self.timeout = timeout

    def _call(self, args: Sequence[str], *, allow_exit: Iterable[int] = (0,)) -> dict[str, Any]:
        proc = subprocess.run(
            [self.qat_bin, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=self.timeout,
        )
        allowed = set(allow_exit)
        if proc.returncode not in allowed:
            raise QatAegisError(
                f"qat {' '.join(args[:3])} failed with exit {proc.returncode}",
                exit_code=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
            )
        return _parse_json(proc.stdout)

    def demo(self, out: str | os.PathLike[str] | None = None) -> dict[str, Any]:
        """Run the zero-setup two-transaction demo and return its JSON report."""
        args = ["aegis", "demo", "--json"]
        if out is not None:
            args += ["--out", str(out)]
        return self._call(args)

    def verify(self, bundle: str | os.PathLike[str], public_key: str | None = None) -> dict[str, Any]:
        """Verify an `.aegis.json` bundle offline.

        Returns the report even when `valid` is false (exit 1) so callers can
        inspect the named failing checks. Raises only on unparseable output.
        """
        args = ["aegis", "verify", "--json", str(bundle)]
        if public_key:
            args += ["--public-key", public_key]
        return self._call(args, allow_exit=(0, 1))

    def compose(
        self,
        bundles: Sequence[str | os.PathLike[str]],
        policy: str | os.PathLike[str] | None = None,
        out: str | os.PathLike[str] | None = None,
    ) -> dict[str, Any]:
        """Compose multiple committed bundles and return the composition report."""
        if not bundles:
            raise ValueError("at least one bundle is required")
        args = ["aegis", "compose", "--json"]
        if policy is not None:
            args += ["--policy", str(policy)]
        if out is not None:
            args += ["--out", str(out)]
        args += [str(bundle) for bundle in bundles]
        return self._call(args, allow_exit=(0, 2))

    def run(
        self,
        workspace: str | os.PathLike[str],
        command: Sequence[str],
        *,
        policy: str | os.PathLike[str] | None = None,
        commit: bool = False,
        confine: str = "required",
        timeout_ms: int = 30000,
        preview: bool = False,
        home: str | os.PathLike[str] | None = None,
        proof_out: str | os.PathLike[str] | None = None,
        bundle_out: str | os.PathLike[str] | None = None,
    ) -> dict[str, Any]:
        """Run one Aegis transaction and return the JSON outcome.

        A blocked or failed result (exit 2) is returned with `ok: false`; a
        process/config error raises. `command` is passed after `--`.
        """
        if not command:
            raise ValueError("command must not be empty")
        args = ["aegis", "run", "--workspace", str(workspace), "--confine", confine,
                "--timeout-ms", str(timeout_ms), "--json"]
        if policy is not None:
            args += ["--policy", str(policy)]
        if commit:
            args.append("--commit")
        if preview:
            args.append("--preview")
        if home is not None:
            args += ["--home", str(home)]
        if proof_out is not None:
            args += ["--proof-out", str(proof_out)]
        if bundle_out is not None:
            args += ["--bundle-out", str(bundle_out)]
        args += ["--", *command]
        return self._call(args, allow_exit=(0, 2))


def verify(bundle: str | os.PathLike[str], public_key: str | None = None) -> dict[str, Any]:
    """Module-level convenience wrapper."""
    return AegisClient().verify(bundle, public_key)


def compose(bundles: Sequence[str | os.PathLike[str]], **kwargs: Any) -> dict[str, Any]:
    """Module-level convenience wrapper."""
    return AegisClient().compose(bundles, **kwargs)
