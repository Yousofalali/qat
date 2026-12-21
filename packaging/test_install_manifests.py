#!/usr/bin/env python3
"""Check install manifests against the published v2.4.0 SHA256SUMS.txt."""

from __future__ import annotations

import hashlib
import json
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SUMS_URL = "https://github.com/Yousofalali/qat/releases/download/v2.4.0/SHA256SUMS.txt"
LINUX = "qat-v2.4.0-linux-x64.tar.gz"
WINDOWS = "qat-v2.4.0-windows-x64.zip"
LINUX_SHA = "ff9a065e3ff9a7fc47b22877d1de33a2298016dbcb166bf44ee54b0b7393662d"
WINDOWS_SHA = "caaa58f68d721529a42e41bbc66c2beb007f858d7c1244278c02fdd86e99b5a2"


def published_sums() -> dict[str, str]:
    with urllib.request.urlopen(SUMS_URL, timeout=30) as response:
        text = response.read().decode("utf-8")
    sums = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            sums[parts[-1].lstrip("*")] = parts[0].lower()
    return sums


def main() -> None:
    sums = published_sums()
    assert sums[LINUX] == LINUX_SHA, sums.get(LINUX)
    assert sums[WINDOWS] == WINDOWS_SHA, sums.get(WINDOWS)

    dockerfile = (ROOT / "docker" / "Dockerfile").read_text(encoding="utf-8")
    assert LINUX_SHA in dockerfile
    assert "sha256sum -c" in dockerfile
    assert "USER qat" in dockerfile
    assert "TARGETARCH" in dockerfile
    assert "FROM ubuntu:24.04" in dockerfile

    formula = (ROOT / "homebrew" / "qat.rb").read_text(encoding="utf-8")
    assert LINUX_SHA in formula
    assert "https://qat.steadywrk.app" in formula
    assert "macOS and arm64 release assets are not published" in formula

    scoop = json.loads((ROOT / "scoop" / "qat.json").read_text(encoding="utf-8"))
    assert scoop["version"] == "2.4.0"
    assert scoop["architecture"]["64bit"]["hash"] == WINDOWS_SHA
    assert scoop["depends"] == "extras/vcredist2022"

    installer = (ROOT / "winget" / "Yousofalali.QAT.installer.yaml").read_text(encoding="utf-8")
    assert WINDOWS_SHA.upper() in installer
    assert "qat-v2.4.0-windows-x64.zip" in installer
    assert "Microsoft.VCRedist.2015+.x64" in installer

    # Download the Linux tarball and confirm the pinned digest.
    url = f"https://github.com/Yousofalali/qat/releases/download/v2.4.0/{LINUX}"
    digest = hashlib.sha256()
    with urllib.request.urlopen(url, timeout=120) as response:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    assert digest.hexdigest() == LINUX_SHA
    print("install manifests match published v2.4.0 checksums")


if __name__ == "__main__":
    main()
