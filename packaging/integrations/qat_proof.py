"""Signed ledger records and proof export for the framework adapters.

The adapters call the local ``qat`` binary. They do not sign records
themselves. ``append_record`` runs ``qat ledger append``. ``seal_proof`` runs
``qat replay --proof`` and then ``qat proof verify``. A missing binary or a
failed verify raises ``QatProofError``.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Sequence, Union

__all__ = ["QatProofError", "append_record", "qat_command", "seal_proof"]


class QatProofError(RuntimeError):
    """A signed record or proof could not be written or verified."""


def qat_command(qat_cmd: Optional[Union[str, os.PathLike, Sequence[str]]] = None) -> list:
    if qat_cmd is None:
        return [os.environ.get("QAT_BIN") or "qat"]
    if isinstance(qat_cmd, (str, os.PathLike)):
        return [os.fspath(qat_cmd)]
    return list(qat_cmd)


def _run(cmd: Sequence[str], timeout: float) -> subprocess.CompletedProcess:
    try:
        completed = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise QatProofError(f"qat command failed: {exc}") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise QatProofError(
            f"qat exited {completed.returncode}: {detail or 'no output'}"
        )
    return completed


def append_record(
    label: str,
    attributes: Mapping[str, Any],
    *,
    qat_cmd: Optional[Union[str, os.PathLike, Sequence[str]]] = None,
    timeout: float = 15.0,
) -> Dict[str, Any]:
    """Append one observed skill-artifact node and return the JSON node."""
    cmd = [
        *qat_command(qat_cmd),
        "ledger",
        "append",
        "--kind",
        "skill-artifact",
        "--label",
        label[:200],
        "--evidence",
        "observed",
        "--json",
    ]
    for key, value in attributes.items():
        if value is None:
            continue
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
        cmd.extend(["--attribute", f"{key}={encoded}"])
    completed = _run(cmd, timeout)
    try:
        node = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise QatProofError("qat ledger append did not return JSON") from exc
    if not isinstance(node, dict) or not node.get("id") or not node.get("signature"):
        raise QatProofError("qat ledger append returned an unsigned node")
    return node


def seal_proof(
    path: Union[str, os.PathLike],
    *,
    qat_cmd: Optional[Union[str, os.PathLike, Sequence[str]]] = None,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Export the current ledger as a proof and verify it offline."""
    proof = Path(path)
    proof.parent.mkdir(parents=True, exist_ok=True)
    command = qat_command(qat_cmd)
    _run([*command, "replay", "--proof", str(proof)], timeout)
    verified = _run([*command, "proof", "verify", str(proof)], timeout)
    try:
        report = json.loads(verified.stdout)
    except json.JSONDecodeError as exc:
        raise QatProofError("qat proof verify did not return JSON") from exc
    if not isinstance(report, dict) or report.get("ok") is not True:
        raise QatProofError("qat proof verify did not accept the exported proof")
    report["path"] = str(proof)
    return report
