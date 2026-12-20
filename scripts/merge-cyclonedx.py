#!/usr/bin/env python3
"""Merge cargo-cyclonedx per-crate SBOMs into one workspace SBOM.

cargo-cyclonedx emits one CycloneDX document per workspace crate. Release
attestation (actions/attest-sbom) wants a single SBOM per artifact, so this
script unions the components and dependency graph of every per-crate SBOM and
adds a top-level `qat` application component that depends on every workspace
crate root.

Usage:
    python3 scripts/merge-cyclonedx.py --input-dir sbom/crates \
        --output sbom/qat-1.0.0.cdx.json --version 1.0.0

No third-party Python packages are required.
"""

import argparse
import datetime as dt
import json
import os
import sys
import uuid
from pathlib import Path

NAMESPACE_URL = uuid.NAMESPACE_URL


def die(message: str) -> "None":
    print(f"merge-cyclonedx: {message}", file=sys.stderr)
    raise SystemExit(1)


def load_documents(input_dir: Path) -> list:
    paths = sorted(input_dir.glob("*.cdx.json"))
    if not paths:
        die(f"no *.cdx.json files found in {input_dir}")
    documents = []
    for path in paths:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001 - report a readable error
            die(f"cannot parse {path}: {exc}")
        if doc.get("bomFormat") != "CycloneDX":
            die(f"{path} is not a CycloneDX document")
        if "components" not in doc or "metadata" not in doc:
            die(f"{path} is missing components/metadata")
        documents.append((path, doc))
    return documents


def component_key(component: dict) -> str:
    if component.get("bom-ref"):
        return str(component["bom-ref"])
    return "{}@{}".format(component.get("name", "?"), component.get("version", "?"))


def merge(input_dir: Path, output: Path, version: str, name: str, timestamp: str) -> dict:
    documents = load_documents(input_dir)
    spec_versions = {doc.get("specVersion", "1.5") for _, doc in documents}
    spec_version = sorted(spec_versions)[-1]

    components: dict[str, dict] = {}
    workspace_roots: list[str] = []
    root_components: dict[str, dict] = {}

    for path, doc in documents:
        meta_component = doc.get("metadata", {}).get("component") or {}
        root_ref = meta_component.get("bom-ref")
        if root_ref:
            workspace_roots.append(str(root_ref))
            root_components[str(root_ref)] = meta_component
        for component in doc.get("components", []) or []:
            key = component_key(component)
            if key not in components:
                components[key] = component
                # A crate's own root appears in another crate's component list;
                # merge its metadata so the union contains every workspace crate.
                if key in root_components and not components[key].get("description"):
                    components[key] = {**root_components[key], **components[key]}

    dependencies: dict[str, list[str]] = {}
    for _, doc in documents:
        for dependency in doc.get("dependencies", []) or []:
            ref = str(dependency.get("ref", ""))
            if not ref:
                continue
            depends_on = [str(item) for item in dependency.get("dependsOn", []) or []]
            existing = dependencies.setdefault(ref, [])
            for item in depends_on:
                if item not in existing:
                    existing.append(item)

    # The per-crate root components (e.g. qat-cli, qat-ffi) are only metadata
    # components in their own SBOMs; add them to the union so the dependency
    # graph has no dangling references.
    for root in workspace_roots:
        if root in root_components and root not in components:
            components[root] = root_components[root]

    root_ref = f"{name}@{version}"
    workspace_roots = sorted(dict.fromkeys(workspace_roots))
    dependencies[root_ref] = workspace_roots

    application = {
        "type": "application",
        "bom-ref": root_ref,
        "name": name,
        "version": version,
        "description": "QAT — sovereign autonomous cybernetics OS (workspace SBOM: Rust dependencies of the CLI, HUD FFI and engines)",
        "licenses": [{"expression": "Apache-2.0"}],
        "purl": f"pkg:generic/{name}@{version}",
    }

    tools = []
    for _, doc in documents:
        tool_field = (doc.get("metadata") or {}).get("tools")
        if isinstance(tool_field, list):
            for tool in tool_field:
                if tool not in tools:
                    tools.append(tool)
        elif isinstance(tool_field, dict):
            # CycloneDX 1.5 pre-1.6 tool object form: {"components": [...], "services": [...]}
            for tool in tool_field.get("components", []) or []:
                if tool not in tools:
                    tools.append(tool)

    merged = {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": "urn:uuid:{}".format(uuid.uuid5(NAMESPACE_URL, f"https://github.com/Yousofalali/qat/releases/tag/v{version}:workspace-sbom")),
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "component": application,
            "tools": tools,
        },
        "components": [components[key] for key in sorted(components)],
        "dependencies": [
            {"ref": ref, "dependsOn": dependencies[ref]}
            for ref in sorted(dependencies)
        ],
    }

    if not merged["components"]:
        die("merged SBOM has no components")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(merged, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"merged {len(documents)} SBOM(s) -> {output} "
        f"({len(merged['components'])} components, {len(merged['dependencies'])} dependency entries, "
        f"spec {spec_version}, {len(workspace_roots)} workspace roots)"
    )
    return merged


def main() -> int:
    parser = argparse.ArgumentParser(description="Merge per-crate cargo-cyclonedx SBOMs into one workspace SBOM.")
    parser.add_argument("--input-dir", required=True, help="Directory containing *.cdx.json files from cargo-cyclonedx")
    parser.add_argument("--output", required=True, help="Output CycloneDX JSON path")
    parser.add_argument("--version", required=True, help="Release version for the root component")
    parser.add_argument("--name", default="qat", help="Root component name (default: qat)")
    parser.add_argument("--timestamp", default="", help="RFC 3339 timestamp (default: SOURCE_DATE_EPOCH or now UTC)")
    args = parser.parse_args()

    if args.timestamp:
        timestamp = args.timestamp
    elif os.environ.get("SOURCE_DATE_EPOCH"):
        timestamp = dt.datetime.fromtimestamp(int(os.environ["SOURCE_DATE_EPOCH"]), tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        timestamp = dt.datetime.now(tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    merge(Path(args.input_dir), Path(args.output), args.version, args.name, timestamp)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
