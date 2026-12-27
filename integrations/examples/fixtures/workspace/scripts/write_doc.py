"""Sample tool: write a text file relative to the current (trial) directory.

Usage inside the qat trial::

    python scripts/write_doc.py docs/release-notes.md "Release notes text"

The script runs as the confined child of ``qat aegis run``. Relative paths
resolve against the disposable trial copy, never the real workspace. qat then
observes the real file effects and applies the policy. The script prints a
small JSON summary, which appears in the signed stdout preview only when the
guard was called with ``preview=True``.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: write_doc.py TARGET TEXT", file=sys.stderr)
        return 64
    target = Path(argv[1])
    if target.is_absolute():
        print("TARGET must be relative to the trial workspace", file=sys.stderr)
        return 64
    text = argv[2]
    if not text.endswith("\n"):
        text += "\n"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    print(json.dumps({"wrote": target.as_posix(), "bytes": len(text.encode("utf-8"))}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
