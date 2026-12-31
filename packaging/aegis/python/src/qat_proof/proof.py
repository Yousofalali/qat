"""Offline ``.qat-proof`` verification and binary diagnostics.

Both helpers shell out to the signed ``qat`` binary; neither re-implements
signature or ledger checks.
"""
from __future__ import annotations

import json
import os
import subprocess
from typing import Any, Optional

from ._locate import find_qat
from ._sdk.qat_aegis import QatAegisError

_ALLOW_INVALID = (0, 1)


def _parse_json(stdout: str) -> Optional[dict[str, Any]]:
    try:
        value = json.loads(stdout)
    except json.JSONDecodeError:
        start = stdout.find("{")
        if start < 0:
            return None
        try:
            value = json.loads(stdout[start:])
        except json.JSONDecodeError:
            return None
    return value if isinstance(value, dict) else None


def verify_proof(
    proof: str | os.PathLike[str],
    public_key: Optional[str] = None,
    *,
    qat_bin: Optional[str] = None,
    timeout: int = 120,
) -> dict[str, Any]:
    """Verify a ``.qat-proof`` file offline and return the JSON report.

    Returns the report for both an accepted proof (exit 0) and a rejected one
    (exit 1, ``ok: false`` with an ``error`` field). Raises
    :class:`QatAegisError` when qat cannot be started or does not return JSON.
    """
    args = ["proof", "verify", str(proof)]
    if public_key:
        args += ["--public-key", str(public_key)]
    qat = qat_bin or find_qat()
    try:
        proc = subprocess.run(
            [qat, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise QatAegisError(f"could not run qat: {exc}") from exc
    report = _parse_json(proc.stdout)
    if proc.returncode not in _ALLOW_INVALID or report is None:
        raise QatAegisError(
            f"qat proof verify failed with exit {proc.returncode}",
            exit_code=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )
    return report


def doctor(qat_bin: Optional[str] = None, *, timeout: int = 30) -> dict[str, Any]:
    """Check that the resolved qat binary runs and exposes ``qat aegis``."""
    qat = qat_bin or find_qat()

    def run(args: list[str]) -> tuple[int, str, str]:
        try:
            proc = subprocess.run(
                [qat, *args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()
        except (OSError, subprocess.TimeoutExpired) as exc:
            return 127, "", str(exc)

    version_code, version_out, version_err = run(["--version"])
    help_code, help_out, help_err = run(["aegis", "--help"])
    aegis_supported = help_code == 0 and "aegis" in (help_out + help_err).lower()
    return {
        "qat_bin": qat,
        "version": version_out or version_err,
        "version_ok": version_code == 0,
        "aegis_supported": aegis_supported,
        "aegis_help_exit": help_code,
        "ok": version_code == 0 and aegis_supported,
    }

