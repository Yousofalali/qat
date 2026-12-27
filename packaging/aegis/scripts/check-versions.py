#!/usr/bin/env python3
"""Validate every Aegis package coordinate, version and registry name.

Run from anywhere:
  python packaging/aegis/scripts/check-versions.py [--expected-version X.Y.Z]
         [--release-tag vX.Y.Z]

The workflow's meta job runs this before any build/publish. It fails closed on
any mismatch between Cargo.toml, server.json, the three package manifests and
packaging/aegis/registry.json. Aegis packages are released as stable X.Y.Z
only; GitHub pre-release tags such as v2.5.1-aegis-preview.2 are intentionally
not publishable through this pipeline.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - build scripts require 3.11+
    print("ERROR: Python 3.11+ is required for tomllib (check-versions.py)", file=sys.stderr)
    raise SystemExit(1)

ROOT = Path(__file__).resolve().parents[3]
STABLE_VERSION = re.compile(r"^\d+\.\d+\.\d+$")
STABLE_TAG = re.compile(r"^v\d+\.\d+\.\d+$")
SEMVER_INIT = re.compile(r'(?m)^__version__\s*=\s*"([^"]+)"\s*$')


def read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def load_toml(relative: str) -> dict:
    return tomllib.loads(read(relative))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--expected-version", help="require this exact X.Y.Z (e.g. from workflow_dispatch input)")
    parser.add_argument("--release-tag", help="verify a release tag (must be v<version>)")
    parser.add_argument("--require-release-tag", action="store_true", help="fail unless --release-tag is supplied")
    args = parser.parse_args()

    errors: list[str] = []
    checks: list[str] = []

    def check(condition: bool, message: str) -> None:
        if condition:
            checks.append(message)
        else:
            errors.append(message)
            print(f"ERROR  {message}", file=sys.stderr)

    registry = json.loads(read("packaging/aegis/registry.json"))
    targets = registry["targets"]
    cargo = load_toml("Cargo.toml")
    version = cargo["workspace"]["package"]["version"]
    check(bool(STABLE_VERSION.match(version)), f"Cargo.toml workspace version {version!r} is stable X.Y.Z")
    if args.expected_version is not None:
        check(args.expected_version == version, f"workflow input version {args.expected_version!r} == Cargo.toml version {version!r}")

    pyproject = load_toml("packaging/aegis/python/pyproject.toml")
    py_name = pyproject["project"]["name"]
    py_version = pyproject["project"]["version"]
    check(py_name == targets["python"]["name"], f"PyPI project name {py_name!r} == registry {targets['python']['name']!r}")
    check(py_version == version, f"PyPI version {py_version!r} == workspace version {version!r}")
    check(not pyproject["project"].get("dependencies"), "PyPI package has no runtime dependencies")

    npm = json.loads(read("packaging/aegis/node/package.json"))
    check(npm["name"] == targets["npm"]["name"], f"npm name {npm['name']!r} == registry {targets['npm']['name']!r}")
    check(npm["version"] == version, f"npm version {npm['version']!r} == workspace version {version!r}")
    check(not npm.get("dependencies") and not npm.get("devDependencies"), "npm package has no dependencies")
    check(npm.get("private") is not True, "npm package is not marked private")
    check(npm.get("bin", {}).get(targets["npm"]["bin"]) == "bin/qat-aegis.js", "npm bin maps qat-aegis to bin/qat-aegis.js")
    check(npm.get("repository", {}).get("url", "").removesuffix(".git") == "https://github.com/Yousofalali/qat", "npm repository.url points at Yousofalali/qat")

    crate = load_toml("packaging/aegis/crates/qat-verify/Cargo.toml")
    check(crate["package"]["name"] == targets["crates"]["name"], f"crate name {crate['package']['name']!r} == registry {targets['crates']['name']!r}")
    check(crate["package"]["version"] == version, f"crate version {crate['package']['version']!r} == workspace version {version!r}")
    check(not crate.get("dependencies"), "crate template has no dependencies")
    check("workspace" in crate, "crate template opts out of the root workspace with [workspace]")
    members = cargo.get("workspace", {}).get("members", [])
    check(not any(str(m).startswith("packaging/aegis") for m in members), "crate template is not a root workspace member")

    init_version = SEMVER_INIT.search(read("packaging/aegis/python/src/qat_proof/__init__.py"))
    check(bool(init_version) and init_version.group(1) == version, f"qat_proof.__version__ {init_version.group(1) if init_version else None!r} == workspace version {version!r}")

    server = json.loads(read("server.json"))
    mcp = targets["mcp"]
    check(server.get("name") == mcp["name"], f"server.json name {server.get('name')!r} == registry {mcp['name']!r}")
    check(server.get("version") == version, f"server.json version {server.get('version')!r} == workspace version {version!r}")
    check(len(str(server.get("description", ""))) <= 100, "server.json description is <= 100 characters")
    check(str(server.get("websiteUrl", "")).startswith("https://"), "server.json websiteUrl is https")
    upstream_owner, upstream_repo = mcp["upstream_repository"].split("/", 1)
    check(
        server.get("name") == f"io.github.{upstream_owner}/{upstream_repo}",
        "server.json name matches the GitHub OIDC namespace (exact login case) of the upstream repository",
    )
    check(
        server.get("repository", {}).get("url") == f"https://github.com/{mcp['upstream_repository']}",
        "server.json repository.url points at the upstream repository",
    )

    workflow_path = ROOT / registry["workflow"]
    if not workflow_path.is_file():
        # The publishing workflow is kept as a template under packaging/aegis until
        # an owner with the GitHub ``workflow`` scope installs it under .github/.
        template = ROOT / "packaging/aegis/workflows" / workflow_path.name
        if template.is_file():
            checks.append(
                f"workflow not installed at {registry['workflow']}; checked template "
                f"{template.relative_to(ROOT).as_posix()}"
            )
            workflow_path = template
    if workflow_path.is_file():
        try:
            import yaml  # type: ignore
        except ModuleNotFoundError:
            checks.append("workflow default-version check skipped (PyYAML not installed)")
        else:
            data = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
            trigger = data.get("on", data.get(True)) if isinstance(data, dict) else None
            default = trigger.get("workflow_dispatch", {}).get("inputs", {}).get("version", {}).get("default") if isinstance(trigger, dict) else None
            check(default == version, f"workflow default version {default!r} == workspace version {version!r}")
    else:
        errors.append(f"missing workflow {registry['workflow']}")

    if args.require_release_tag:
        check(bool(args.release_tag), "--release-tag is required")
    if args.release_tag:
        check(bool(STABLE_TAG.match(args.release_tag)), f"release tag {args.release_tag!r} is vX.Y.Z (no pre-release tags)")
        check(args.release_tag == f"v{version}", f"release tag {args.release_tag!r} == v{version}")

    for line in checks:
        print(f"OK  {line}")
    if errors:
        print(f"\nFAILED: {len(errors)} version/name check(s) failed.", file=sys.stderr)
        return 1
    print(f"\nOK  all Aegis package coordinates agree on version {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
