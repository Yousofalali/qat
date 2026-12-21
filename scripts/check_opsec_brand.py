#!/usr/bin/env python3
"""Fail if OPSEC, identity, or brand-typo strings reappear in the repository.

The forbidden tokens are assembled from fragments so this file is not itself a
hit. The scan covers every tracked file, including PNG metadata and proof JSON.

    python3 scripts/check_opsec_brand.py

Exit codes: 0 = clean; 1 = one or more hits; 2 = usage or git error.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Fragments keep the scanner source free of the literals it forbids.
_CITY = "Aq" + "aba"
_CITY_AR = "\u0627\u0644\u0639\u0642\u0628\u0629"
_SHORT = "Al" + "malkawi"
_SHORT_ALT = "Mel" + "kawi"
_GIVEN_ALT = "Yu" + "suf"
_BRAND_TYPO = "STEADY" + "WORK"
_HOST = "pages" + ".dev"
_LAT = "29." + "532"
_LON_A = "35." + "006"
_LON_B = "35." + "007"

PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("city", re.compile(_CITY, re.IGNORECASE)),
    ("city-ar", re.compile(_CITY_AR)),
    ("short-name", re.compile(_SHORT, re.IGNORECASE)),
    ("short-name-alt", re.compile(_SHORT_ALT, re.IGNORECASE)),
    ("given-alt", re.compile(r"\b" + _GIVEN_ALT + r"\b", re.IGNORECASE)),
    ("brand-typo", re.compile(_BRAND_TYPO, re.IGNORECASE)),
    ("preview-host", re.compile(re.escape(_HOST), re.IGNORECASE)),
    ("coord-lat", re.compile(re.escape(_LAT))),
    ("coord-lon", re.compile(re.escape(_LON_A))),
    ("coord-lon-alt", re.compile(re.escape(_LON_B))),
)


def tracked_files(root: Path) -> list[str]:
    proc = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=root,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode("utf-8", errors="replace").strip() or "git ls-files failed")
    return [p for p in proc.stdout.decode("utf-8", errors="replace").split("\0") if p]


def decode(data: bytes) -> str:
    if b"\0" in data[:4096] and not data.startswith(b"\x89PNG"):
        # Proof bundles and text stay UTF-8. Other binaries are scanned as latin-1
        # so embedded metadata cannot hide a forbidden token.
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return data.decode("latin-1")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def scan_text(text: str) -> list[tuple[int, str, str]]:
    hits: list[tuple[int, str, str]] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        for name, pattern in PATTERNS:
            if pattern.search(line):
                hits.append((line_no, name, line.strip()[:200]))
                break
    return hits


def scan_repo(root: Path) -> list[str]:
    findings: list[str] = []
    for rel in tracked_files(root):
        path = root / rel
        if not path.is_file():
            continue
        text = decode(path.read_bytes())
        for line_no, name, snippet in scan_text(text):
            findings.append(f"{rel}:{line_no}: {name}: {snippet}")
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=str(ROOT), help="repository root (default: parent of scripts/)")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    try:
        findings = scan_repo(root)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if findings:
        print(f"opsec-brand guard: FAIL ({len(findings)} hit(s))", file=sys.stderr)
        for item in findings:
            print(f"  - {item}", file=sys.stderr)
        return 1
    print("opsec-brand guard: OK (0 hits)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
