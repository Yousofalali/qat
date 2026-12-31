"""MCP server version and the Windows package staging list."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SERVER = ROOT / "mcp" / "qat_mcp_server.py"
PACKAGER = ROOT / "scripts" / "package-release.ps1"


def workspace_version() -> str:
    section = ""
    for raw in (ROOT / "Cargo.toml").read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line
            continue
        if section == "[workspace.package]" and line.startswith("version"):
            return line.split("=", 1)[1].strip().strip('"')
    raise AssertionError("Cargo.toml has no [workspace.package] version")


def initialize(server: Path, env: dict[str, str] | None = None) -> dict:
    payload = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0"},
            },
        }
    )
    completed = subprocess.run(
        [sys.executable, str(server)],
        input=payload + "\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=False,
        timeout=15,
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout.splitlines()[0])


def test_source_tree_server_reports_workspace_version() -> None:
    reply = initialize(SERVER)
    assert reply["result"]["serverInfo"]["version"] == workspace_version()
    assert reply["result"]["serverInfo"]["version"] != "1.1.0"


def test_packaged_server_reports_manifest_version_and_finds_sibling_cli(tmp_path: Path) -> None:
    package = tmp_path / "qat"
    mcp_dir = package / "mcp"
    mcp_dir.mkdir(parents=True)
    shutil.copy2(SERVER, mcp_dir / "qat_mcp_server.py")
    (package / "manifest.json").write_text(
        json.dumps({"schema": "qat.release-manifest.v1", "version": workspace_version()}),
        encoding="utf-8",
    )
    sibling = package / ("qat.exe" if os.name == "nt" else "qat")
    sibling.write_text("", encoding="utf-8")

    env = os.environ.copy()
    env.pop("QAT_BIN", None)
    env["PATH"] = str(tmp_path / "empty-path")
    reply = initialize(mcp_dir / "qat_mcp_server.py", env)
    assert reply["result"]["serverInfo"]["version"] == workspace_version()

    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            "import runpy; ns = runpy.run_path(r'%s'); print(ns['QAT'] or '')"
            % (mcp_dir / "qat_mcp_server.py"),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=False,
        timeout=15,
    )
    assert probe.returncode == 0, probe.stderr
    assert Path(probe.stdout.strip()) == sibling


def test_windows_packager_stages_the_mcp_folder() -> None:
    script = PACKAGER.read_text(encoding="utf-8")
    assert "mcp\\qat_mcp_server.py" in script
    assert "mcp\\README.md" in script
    assert "mcp\\configure.py" in script
    assert "MCP server file missing" in script
    assert "mcp/qat_mcp_server.py" in script
