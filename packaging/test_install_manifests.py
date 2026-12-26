#!/usr/bin/env python3
"""Check the install files against the latest published release.

The Dockerfiles and the Homebrew, Scoop and winget files name one release and
pin the SHA-256 of its archives. Those digests exist only once the release is
published, so the files are moved afterwards::

    python3 packaging/test_install_manifests.py --write

Without ``--write`` nothing is changed. The run fails when a file names another
release than the latest one, or pins a digest that the ``SHA256SUMS.txt`` of
that release does not carry.

Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RELEASES = "https://github.com/Yousofalali/qat/releases"
RELEASE_API = "https://api.github.com/repos/Yousofalali/qat/releases/latest"
LINUX = "linux-x64.tar.gz"
WINDOWS = "windows-x64.zip"

# Every install file, with the archives whose digests it pins, in order.
FILES = {
    "Dockerfile": [LINUX],
    "packaging/docker/Dockerfile": [LINUX],
    "packaging/homebrew/qat.rb": [LINUX],
    "packaging/scoop/qat.json": [WINDOWS],
    "packaging/winget/Yousofalali.QAT.installer.yaml": [WINDOWS],
    "packaging/winget/Yousofalali.QAT.locale.en-US.yaml": [],
    "packaging/winget/Yousofalali.QAT.yaml": [],
    "packaging/INSTALL_MANIFESTS.md": [LINUX, WINDOWS],
}

# Where these files name the QAT version. The winget schema version and the tag
# of the base image are other versions and do not match.
VERSION_RE = re.compile(
    r"(ARG QAT_VERSION=|\bqat:|\bqat-v|/download/v|\bQAT v|\bversion \"|\"version\": \"|PackageVersion: )"
    r"(\d+\.\d+\.\d+)"
)
DIGEST_RE = re.compile(r"\b(?:[0-9a-f]{64}|[0-9A-F]{64})\b")


def fetch(url: str, *, authenticated: bool = False):
    headers = {"User-Agent": "qat-install-files/1.0"}
    if authenticated:
        headers["Accept"] = "application/vnd.github+json"
        token = os.environ.get("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    return urllib.request.urlopen(request, timeout=120)


def latest_release() -> str:
    """`x.y.z` of the latest published release."""
    with fetch(RELEASE_API, authenticated=True) as response:
        tag = json.loads(response.read().decode("utf-8")).get("tag_name", "")
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise SystemExit(f"{RELEASE_API} did not return a release tag: {tag!r}")
    return tag[1:]


def published_digests(version: str) -> dict[str, str]:
    with fetch(f"{RELEASES}/download/v{version}/SHA256SUMS.txt") as response:
        lines = response.read().decode("utf-8").splitlines()
    sums = {name.lstrip("*"): digest.lower() for digest, name in (line.split() for line in lines if line.strip())}
    return {kind: sums[f"qat-v{version}-{kind}"] for kind in (LINUX, WINDOWS)}


def moved(text: str, kinds: list[str], version: str, digests: dict[str, str]) -> str:
    """The same file for another release."""
    pins = DIGEST_RE.findall(text)
    if len(pins) != len(kinds):
        raise SystemExit(f"expected {len(kinds)} pinned digest(s), found {len(pins)}")
    wanted = iter(kinds)

    def digest(match: re.Match[str]) -> str:
        new = digests[next(wanted)]
        return new.upper() if match[0].isupper() else new

    return VERSION_RE.sub(lambda match: match[1] + version, DIGEST_RE.sub(digest, text))


def problems(text: str, kinds: list[str], version: str, digests: dict[str, str]) -> list[str]:
    found = []
    named = {match[1] for match in VERSION_RE.findall(text)}
    if named != {version}:
        found.append(f"names {', '.join(sorted(named)) or 'no version'}; the latest release is {version}")
    if [pin.lower() for pin in DIGEST_RE.findall(text)] != [digests[kind] for kind in kinds]:
        found.append(f"does not pin the published SHA-256 of {version}")
    return found


def check_contents() -> None:
    dockerfile = (ROOT / "packaging" / "docker" / "Dockerfile").read_text(encoding="utf-8")
    assert "sha256sum -c" in dockerfile
    assert "USER qat" in dockerfile
    assert "TARGETARCH" in dockerfile
    assert "FROM ubuntu:24.04" in dockerfile
    assert dockerfile.endswith((ROOT / "Dockerfile").read_text(encoding="utf-8")), "the two Dockerfiles differ"

    formula = (ROOT / "packaging" / "homebrew" / "qat.rb").read_text(encoding="utf-8")
    assert "https://qat.steadywrk.app" in formula

    scoop = json.loads((ROOT / "packaging" / "scoop" / "qat.json").read_text(encoding="utf-8"))
    assert scoop["depends"] == "extras/vcredist2022"

    installer = (ROOT / "packaging" / "winget" / "Yousofalali.QAT.installer.yaml").read_text(encoding="utf-8")
    assert "Microsoft.VCRedist.2015+.x64" in installer


def check_download(version: str, expected: str) -> None:
    """Download the Linux tarball and confirm the pinned digest."""
    digest = hashlib.sha256()
    with fetch(f"{RELEASES}/download/v{version}/qat-v{version}-{LINUX}") as response:
        while chunk := response.read(1024 * 1024):
            digest.update(chunk)
    assert digest.hexdigest() == expected, "the published Linux tarball does not match SHA256SUMS.txt"


def main() -> None:
    parser = argparse.ArgumentParser(description="Check the install files against the latest published release.")
    parser.add_argument("--write", action="store_true", help="move the install files to the latest release")
    write = parser.parse_args().write

    version = latest_release()
    digests = published_digests(version)
    found = []
    for name, kinds in FILES.items():
        path = ROOT / name
        text = path.read_bytes().decode("utf-8")
        if write:
            text = moved(text, kinds, version, digests)
            path.write_bytes(text.encode("utf-8"))
        found += [f"{name}: {problem}" for problem in problems(text, kinds, version, digests)]
    if found:
        hint = "python3 packaging/test_install_manifests.py --write"
        raise SystemExit("\n".join([*found, f"move them with: {hint}"]))
    check_contents()
    check_download(version, digests[LINUX])
    print(f"install files match the published v{version} checksums")


if __name__ == "__main__":
    main()
