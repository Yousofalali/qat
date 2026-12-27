"""qat-proof: thin Python client and CLI for QAT Aegis offline verification.

This distribution does not re-implement verification. It wraps the signed
``qat`` binary: ``qat aegis verify|compose|demo`` for ``.aegis.json`` bundles
and ``qat proof verify`` for ``.qat-proof`` files.

The SDK client is vendored byte-for-byte from ``sdks/python/qat_aegis.py`` under
``qat_proof._sdk`` (see ``_sdk/SYNC.json``). This module adds a release-aware
binary locator and module-level helpers around the unchanged SDK.
"""
from __future__ import annotations

import os
from typing import Any, Sequence

from ._locate import find_qat
from ._sdk.qat_aegis import AegisClient as _SdkAegisClient
from ._sdk.qat_aegis import QatAegisError
from .proof import doctor, verify_proof

__version__ = "2.5.1"

__all__ = [
    "AegisClient",
    "QatAegisError",
    "find_qat",
    "verify",
    "compose",
    "demo",
    "verify_proof",
    "doctor",
    "__version__",
]


class AegisClient(_SdkAegisClient):
    """Thin client for ``qat aegis`` JSON output.

    Identical API to :class:`sdks.python.qat_aegis.AegisClient`, but binary
    resolution uses :func:`qat_proof.find_qat` (adds the release build profile
    and walks up from the installed package to a Cargo workspace, if any).
    """

    def __init__(self, qat_bin: str | None = None, timeout: int = 180):
        super().__init__(qat_bin=qat_bin or find_qat(), timeout=timeout)


def verify(
    bundle: str | os.PathLike[str], public_key: str | None = None
) -> dict[str, Any]:
    """Verify an ``.aegis.json`` bundle; returns the report for valid and invalid."""
    return AegisClient().verify(bundle, public_key)


def compose(
    bundles: Sequence[str | os.PathLike[str]], **kwargs: Any
) -> dict[str, Any]:
    """Compose committed bundles; returns the report for allow and block."""
    return AegisClient().compose(bundles, **kwargs)


def demo(out: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Run the zero-setup two-transaction demo and return its JSON report."""
    return AegisClient().demo(out)
