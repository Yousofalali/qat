#!/usr/bin/env python3
"""Static safety checks for the Aegis publishing workflow template.

Run by the workflow's own meta job and locally. Verifies manual-only triggers,
default-dry-run inputs, protected publish environments, upstream gates for
GHCR/MCP, SHA-pinned actions, no credentials in build jobs, and no PR/issue
automation. Requires PyYAML (pinned pyyaml==6.0.5 in CI).
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

try:
    import yaml
except ModuleNotFoundError:
    print("ERROR: PyYAML is required for check-workflow.py (pip install 'pyyaml==6.0.5')", file=sys.stderr)
    raise SystemExit(1)

try:
    import tomllib
except ModuleNotFoundError:
    print("ERROR: Python 3.11+ is required for check-workflow.py", file=sys.stderr)
    raise SystemExit(1)

ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = ROOT / "packaging" / "aegis" / "workflows" / "aegis-publish.yml"
if not WORKFLOW.is_file():
    # Also validate the installed path if an owner copied the template into place.
    installed = ROOT / ".github" / "workflows" / "aegis-publish.yml"
    if installed.is_file():
        WORKFLOW = installed
REGISTRY = ROOT / "packaging" / "aegis" / "registry.json"

PUBLISH_JOBS = {
    "publish-pypi": ("publish_pypi", "publish-pypi"),
    "publish-npm": ("publish_npm", "publish-npm"),
    "publish-crates": ("publish_crates", "publish-crates"),
    "publish-ghcr": ("publish_ghcr", "publish-ghcr"),
    "publish-mcp": ("publish_mcp", "publish-mcp"),
}
BUILD_JOBS = ["meta", "linux-cli", "python-package", "node-package", "crate-package", "docker-image", "release-preflight", "release-asset"]
ALLOWED_ACTIONS = {
    "actions/checkout",
    "actions/setup-python",
    "actions/setup-node",
    "actions/upload-artifact",
    "actions/download-artifact",
    "actions/attest-build-provenance",
    "dtolnay/rust-toolchain",
    "Swatinem/rust-cache",
    "pypa/gh-action-pypi-publish",
    "rust-lang/crates-io-auth-action",
    "docker/setup-buildx-action",
    "docker/login-action",
    "docker/build-push-action",
    "sigstore/cosign-installer",
}
FORBIDDEN_TEXT = [
    "gh pr create",
    "gh issue create",
    "create-pull-request",
    "pulls.create",
    "issues.create",
    "pull_request_target",
    "workflow_run",
    "workflow_call",
]


def strings_in(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from strings_in(key)
            yield from strings_in(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings_in(item)


def main() -> int:
    errors: list[str] = []
    checks: list[str] = []

    def check(condition: bool, message: str) -> None:
        if condition:
            checks.append(message)
        else:
            errors.append(message)
            print(f"ERROR  {message}", file=sys.stderr)

    raw = WORKFLOW.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
    workspace_version = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]

    # PyYAML (YAML 1.1) parses the unquoted key `on` as boolean True.
    trigger = data.get("on", data.get(True))
    check(isinstance(trigger, dict) and set(trigger) == {"workflow_dispatch"}, "only the workflow_dispatch trigger is defined (no push/tag/release/schedule/PR triggers)")
    check(data.get("permissions") == {}, "top-level permissions are empty ({}); permissions are granted per job")
    inputs = trigger.get("workflow_dispatch", {}).get("inputs", {}) if isinstance(trigger, dict) else {}
    check(isinstance(inputs.get("publish", {}).get("default"), bool) and inputs["publish"]["default"] is False, "publish input defaults to false (dry run)")
    for job, (target_input, _) in PUBLISH_JOBS.items():
        spec = inputs.get(target_input, {})
        check(isinstance(spec.get("default"), bool) and spec["default"] is False, f"{target_input} input defaults to false")
    check(inputs.get("version", {}).get("default") == workspace_version, f"version input default {inputs.get('version', {}).get('default')!r} equals Cargo.toml ({workspace_version!r})")

    jobs = data.get("jobs", {})
    expected_jobs = set(PUBLISH_JOBS) | set(BUILD_JOBS) | {"docker-source", "directory-packet"}
    check(expected_jobs <= set(jobs), f"all expected jobs present (missing: {sorted(expected_jobs - set(jobs))})")
    check(jobs.get("docker-source", {}).get("if") == "${{ inputs.build_source_image }}", "docker-source job only runs when build_source_image is true")
    check(jobs.get("directory-packet", {}).get("if") == "${{ inputs.directory_packet }}", "directory-packet job only runs when directory_packet is true")

    environment = registry["environment"]
    for job_name in ("release-preflight", "release-asset"):
        condition = str(jobs.get(job_name, {}).get("if", ""))
        check("inputs.publish" in condition and "inputs.release_tag" in condition, f"{job_name} runs only for publish or an explicit release_tag")

    for job_name, (target_input, target_name) in PUBLISH_JOBS.items():
        job = jobs.get(job_name, {})
        condition = str(job.get("if", ""))
        check("inputs.publish" in condition and target_input in condition, f"{job_name} is gated by inputs.publish and inputs.{target_input}")
        env_spec = job.get("environment")
        env_name = env_spec.get("name") if isinstance(env_spec, dict) else env_spec
        check(env_name == environment, f"{job_name} uses protected environment {environment!r}")
        needs = job.get("needs", [])
        needs = [needs] if isinstance(needs, str) else needs
        if job_name == "publish-mcp":
            required_needs = {"meta", "release-preflight", "release-asset", "publish-pypi", "publish-npm", "publish-crates", "publish-ghcr"}
        else:
            required_needs = set(BUILD_JOBS)
        check(required_needs <= set(needs), f"{job_name} waits for {sorted(required_needs - set(needs)) or 'all build/validation jobs'}")
        if job_name == "publish-mcp":
            check(condition.startswith("${{ always() &&"), "publish-mcp uses always() plus explicit selected-publish success checks")
        if job_name in ("publish-ghcr", "publish-mcp"):
            check("github.repository == 'Yousofalali/qat'" in condition, f"{job_name} is restricted to upstream repository Yousofalali/qat")
        permissions = job.get("permissions", {})
        check(permissions.get("contents") == "read", f"{job_name} grants contents: read")
        check(permissions.get("id-token") == "write", f"{job_name} grants id-token: write for OIDC/provenance")
        if job_name == "publish-ghcr":
            check(permissions.get("packages") == "write", "publish-ghcr grants packages: write")
        dumped = "\n".join(strings_in(job))
        if job_name in ("publish-pypi", "publish-npm", "publish-crates"):
            check("sha256sum -c SHA256SUMS" in dumped, f"{job_name} verifies downloaded checksums")
            check("validate-artifacts.py" in dumped, f"{job_name} re-validates the downloaded artifact")
        elif job_name == "publish-ghcr":
            check("validate-artifacts.py" in dumped, f"{job_name} re-validates the staged Docker context")
        if job_name in ("publish-pypi", "publish-npm", "publish-crates"):
            check("secrets." in dumped, f"{job_name} supports token secrets in addition to OIDC")
        else:
            check("secrets." not in dumped, f"{job_name} uses only GITHUB_TOKEN/OIDC, no long-lived secrets")

    for job_name in ("meta", "linux-cli", "python-package", "node-package", "crate-package", "docker-image", "docker-source", "release-preflight", "release-asset", "directory-packet"):
        dumped = "\n".join(strings_in(jobs.get(job_name, {})))
        check("secrets." not in dumped, f"{job_name} does not reference secrets")

    meta_text = "\n".join(strings_in(jobs.get("meta", {})))
    for script in ("check-versions.py", "sync-sdk.py --check", "check-workflow.py"):
        check(script in meta_text, f"meta runs {script}")

    for job_name, job in jobs.items():
        for step in job.get("steps", []):
            uses = step.get("uses")
            if uses is None:
                continue
            match = re.match(r"^([^@\s]+)@([0-9a-f]{40})$", str(uses))
            check(bool(match), f"{job_name}: action {uses!r} is pinned to a full commit SHA")
            if match:
                check(match.group(1) in ALLOWED_ACTIONS, f"{job_name}: action {match.group(1)!r} is in the reviewed allowlist")

    for forbidden in FORBIDDEN_TEXT:
        check(forbidden not in raw, f"workflow does not contain {forbidden!r}")
    check("gh pr" not in raw and "gh issue" not in raw, "no gh PR/issue commands")
    check("awesome" not in raw.lower(), "no awesome-list automation text/commands")

    mcp_text = "\n".join(strings_in(jobs.get("publish-mcp", {})))
    check("login github-oidc" in mcp_text and "mcp-publisher publish" in mcp_text, "publish-mcp uses mcp-publisher GitHub OIDC login and publish")
    check("cosign verify-blob" in mcp_text, "publish-mcp cosign-verifies mcp-publisher")
    check("Require every selected package publish to have succeeded" in mcp_text, "publish-mcp refuses to sync if a selected package publish failed")
    ghcr_text = "\n".join(strings_in(jobs.get("publish-ghcr", {})))
    check("ghcr.io/yousofalali/qat:aegis-${{ needs.meta.outputs.version }}" in ghcr_text, "publish-ghcr pushes the versioned aegis tag")
    check("ghcr.io/yousofalali/qat:latest" not in ghcr_text.lower(), "publish-ghcr does not push a latest tag")

    for line in checks:
        print(f"OK  {line}")
    if errors:
        print(f"\nFAILED: {len(errors)} workflow check(s) failed.", file=sys.stderr)
        return 1
    print(f"\nOK  workflow safety checks passed ({len(checks)} checks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
