#!/usr/bin/env python3
"""Fail if published package metadata drifts from the workspace version and brand."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUTHOR = "Yousof Al-Ali Al-Malkawi"
HOMEPAGE = "https://qat.steadywrk.app"
REPO = "https://github.com/Yousofalali/qat"
FORBIDDEN = ("Almalkawi", "Melkawi", "Yusuf", "Aqaba")


def cargo_version() -> str:
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r'(?m)^version = "([^"]+)"', text)
    if not match:
        raise SystemExit("Cargo.toml is missing [workspace.package] version")
    return match.group(1)


def require(text: str, needle: str, label: str) -> None:
    if needle not in text:
        raise SystemExit(f"{label} is missing {needle!r}")


def forbid(text: str, label: str) -> None:
    for token in FORBIDDEN:
        if token in text:
            raise SystemExit(f"{label} contains forbidden token {token!r}")


def main() -> None:
    version = cargo_version()
    cargo = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    require(cargo, f'authors = ["{AUTHOR}"]', "Cargo.toml")
    require(cargo, f'homepage = "{HOMEPAGE}"', "Cargo.toml")
    require(cargo, f'repository = "{REPO}"', "Cargo.toml")
    require(cargo, 'license = "Apache-2.0"', "Cargo.toml")
    forbid(cargo, "Cargo.toml")

    cli = (ROOT / "crates" / "qat-cli" / "Cargo.toml").read_text(encoding="utf-8")
    require(cli, "authors.workspace = true", "crates/qat-cli/Cargo.toml")
    require(cli, "homepage.workspace = true", "crates/qat-cli/Cargo.toml")

    pypi = (ROOT / "packaging" / "pypi" / "pyproject.toml").read_text(encoding="utf-8")
    require(pypi, f'version = "{version}"', "packaging/pypi/pyproject.toml")
    require(pypi, AUTHOR, "packaging/pypi/pyproject.toml")
    require(pypi, HOMEPAGE, "packaging/pypi/pyproject.toml")
    forbid(pypi, "packaging/pypi/pyproject.toml")

    npm = json.loads((ROOT / "packaging" / "npm" / "package.json").read_text(encoding="utf-8"))
    if npm.get("version") != version:
        raise SystemExit(f"packaging/npm/package.json version {npm.get('version')} != {version}")
    if npm.get("author") != AUTHOR:
        raise SystemExit("packaging/npm/package.json author mismatch")
    if npm.get("homepage") != HOMEPAGE:
        raise SystemExit("packaging/npm/package.json homepage mismatch")
    if npm.get("license") != "Apache-2.0":
        raise SystemExit("packaging/npm/package.json license mismatch")

    registry = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    if registry.get("version") != version:
        raise SystemExit(f"server.json version {registry.get('version')} != {version}")
    if registry.get("name") != "io.github.yousofalali/qat":
        raise SystemExit("server.json official MCP Registry namespace mismatch")
    if len(registry.get("description", "")) > 100:
        raise SystemExit("server.json description exceeds the MCP Registry 100-character limit")
    if not registry.get("websiteUrl", "").startswith("https://"):
        raise SystemExit("server.json must link to HTTPS manual installation instructions")

    action = (ROOT / "action.yml").read_text(encoding="utf-8")
    require(action, f"author: {AUTHOR}", "action.yml")
    require(action, f"default: v{version}", "action.yml")
    require(action, "receipt-path:", "action.yml")
    forbid(action, "action.yml")

    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    require(dockerfile, "USER qat", "Dockerfile")
    require(dockerfile, "TARGETARCH", "Dockerfile")
    require(dockerfile, AUTHOR, "Dockerfile")
    require(dockerfile, HOMEPAGE, "Dockerfile")
    packaged = (ROOT / "packaging" / "docker" / "Dockerfile").read_text(encoding="utf-8")
    if "USER qat" not in packaged or "TARGETARCH" not in packaged:
        raise SystemExit("packaging/docker/Dockerfile is missing non-root or multi-arch hardening")

    citation = (ROOT / "CITATION.cff").read_text(encoding="utf-8")
    require(citation, AUTHOR, "CITATION.cff")
    require(citation, HOMEPAGE, "CITATION.cff")
    forbid(citation, "CITATION.cff")

    print(f"package metadata matches version {version}, author {AUTHOR}, homepage {HOMEPAGE}")


if __name__ == "__main__":
    main()
