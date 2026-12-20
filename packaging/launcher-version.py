#!/usr/bin/env python3
"""Keep npm and PyPI launcher versions equal to the workspace version.

The workspace version lives in the repository root Cargo.toml. This script
writes that version into the launcher manifests. It does not publish.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CARGO = ROOT / "Cargo.toml"
NPM = ROOT / "packaging" / "npm" / "package.json"
PYPROJECT = ROOT / "packaging" / "pypi" / "pyproject.toml"
PY_VERSION = ROOT / "packaging" / "pypi" / "qat_proxy" / "VERSION"


def workspace_version() -> str:
    text = CARGO.read_text(encoding="utf-8")
    match = re.search(r'(?m)^version = "([^"]+)"', text)
    if not match:
        raise SystemExit("could not read workspace version from Cargo.toml")
    return match.group(1)


def main() -> int:
    version = workspace_version()
    package = json.loads(NPM.read_text(encoding="utf-8"))
    package["version"] = version
    NPM.write_text(json.dumps(package, indent=2) + "\n", encoding="utf-8")

    pyproject = PYPROJECT.read_text(encoding="utf-8")
    updated, count = re.subn(
        r'(?m)^version = "[^"]+"',
        f'version = "{version}"',
        pyproject,
        count=1,
    )
    if count != 1:
        raise SystemExit("could not update packaging/pypi/pyproject.toml version")
    PYPROJECT.write_text(updated, encoding="utf-8")
    PY_VERSION.write_text(version + "\n", encoding="utf-8")
    print(version)
    return 0


if __name__ == "__main__":
    sys.exit(main())
