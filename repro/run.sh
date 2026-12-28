#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
if [ -n "${QAT_REPRO_PYTHON:-}" ]; then
  PY="$QAT_REPRO_PYTHON"
elif [ -x "/d/SteadyWrk/qat-repro-venv/Scripts/python.exe" ]; then
  PY="/d/SteadyWrk/qat-repro-venv/Scripts/python.exe"
else
  PY="python3"
fi
cd "$REPO"
"$PY" repro/verify.py --all "$@"
"$PY" repro/scorecard.py
