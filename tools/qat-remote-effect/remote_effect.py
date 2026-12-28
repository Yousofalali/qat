#!/usr/bin/env python3
"""Runnable entry point for tools/qat-remote-effect."""

from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from qat_remote_effect.cli import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
