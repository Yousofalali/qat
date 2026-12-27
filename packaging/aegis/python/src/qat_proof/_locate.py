"""Locate the signed ``qat`` binary for the packaged client and CLI."""
from __future__ import annotations

import os
import shutil
from pathlib import Path

from ._sdk.qat_aegis import QatAegisError


def find_qat() -> str:
    """Return a path to the qat binary.

    Order: ``QAT_BIN`` (must exist) -> ``target/debug`` or ``target/release`` of
    the nearest enclosing Cargo workspace -> ``qat`` on ``PATH``. This package
    never downloads a binary and never invokes a shell.
    """
    env = os.environ.get("QAT_BIN")
    if env:
        if not Path(env).is_file():
            raise QatAegisError(f"QAT_BIN does not exist: {env}")
        return env
    suffix = ".exe" if os.name == "nt" else ""
    for parent in Path(__file__).resolve().parents:
        if (parent / "Cargo.toml").is_file():
            for profile in ("debug", "release"):
                candidate = parent / "target" / profile / f"qat{suffix}"
                if candidate.is_file():
                    return str(candidate)
            break
    found = shutil.which("qat")
    if found:
        return found
    raise QatAegisError(
        "qat binary not found; install qat, put it on PATH, or set QAT_BIN "
        "(build with `cargo build -p qat-cli --bin qat`)"
    )

