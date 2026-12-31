#!/usr/bin/env python3
"""QAT MCP server — stdio JSON-RPC 2.0, stdlib only (Python 3.9+).

Exposes the local `qat` CLI to any MCP client (Claude Code, Cursor, DSH, ...).
It runs only local, read-only `qat` commands (plus `qat brain decide`, which
is a pure deterministic function). No network, no credentials.

Usage (add to your MCP client):
    python mcp/qat_mcp_server.py
    QAT_BIN=/path/to/qat python mcp/qat_mcp_server.py

Protocol: newline-delimited JSON-RPC 2.0 on stdin/stdout (MCP stdio transport).
Methods: initialize, notifications/initialized, ping, tools/list, tools/call.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass

SERVER_NAME = "qat"
PROTOCOL_VERSION = "2025-06-18"
TIMEOUT = 60

ROOT = Path(__file__).resolve().parent.parent


def read_server_version() -> str:
    """Report the workspace version from a source tree, or the packaged manifest."""
    cargo = ROOT / "Cargo.toml"
    if cargo.is_file():
        section = ""
        for raw in cargo.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if line.startswith("[") and line.endswith("]"):
                section = line
                continue
            if section == "[workspace.package]" and line.startswith("version"):
                value = line.split("=", 1)[1].strip().strip('"')
                if value:
                    return value
    manifest = ROOT / "manifest.json"
    if manifest.is_file():
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            value = data.get("version")
            if isinstance(value, str) and value.strip():
                return value.strip()
    raise RuntimeError("QAT version not found in Cargo.toml [workspace.package] or manifest.json")


SERVER_VERSION = read_server_version()


def find_qat() -> str | None:
    env = os.environ.get("QAT_BIN")
    if env and Path(env).exists():
        return env
    names = ("qat.exe", "qat") if os.name == "nt" else ("qat", "qat.exe")
    candidates: list[Path] = []
    # A Windows zip or install puts qat.exe next to the mcp folder.
    for name in names:
        candidates.append(ROOT / name)
    for folder in (ROOT / "target" / "release", ROOT / "target" / "debug", ROOT / "dist" / "qat"):
        for name in names:
            candidates.append(folder / name)
    for cand in candidates:
        if cand.exists():
            return str(cand)
    return shutil.which("qat") or shutil.which("qat.exe")


QAT = find_qat()


def run_qat(args: list[str], stdin_text: str | None = None) -> tuple[int, str, str]:
    if not QAT:
        return 127, "", "qat binary not found. Build it (cargo build --release -p qat-cli) or set QAT_BIN."
    try:
        p = subprocess.run([QAT, *args], input=stdin_text, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=TIMEOUT)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"qat timed out after {TIMEOUT}s"
    except Exception as exc:  # pragma: no cover
        return 1, "", str(exc)


TOOLS = [
    {
        "name": "qat_doctor",
        "description": "Run `qat doctor` and return the host capability report (ledger, wasm32-wasip2, HUD, WSL2/Ring-0 status). Read-only.",
        "inputSchema": {"type": "object", "properties": {"json": {"type": "boolean", "description": "return JSON instead of text"}}, "additionalProperties": False},
    },
    {
        "name": "qat_brain_decide",
        "description": "Run the deterministic offline T0 decision core on a request object: returns allow | deny | review with reasons, policy_version and decision_hash. No model, no network.",
        "inputSchema": {"type": "object", "required": ["request"],
                        "properties": {"request": {"type": "object", "description": "Decision request: {action, target, scope:{...}, evidence?, risk?, operator?}"}},
                        "additionalProperties": False},
    },
    {
        "name": "qat_scope_check",
        "description": "Ask the default-deny capability engine whether {operation, target} is allowed by the local scope tokens. Read-only.",
        "inputSchema": {"type": "object", "required": ["operation", "target"],
                        "properties": {"operation": {"type": "string"}, "target": {"type": "string", "description": "IP, domain, domain:name or path depending on the operation"}},
                        "additionalProperties": False},
    },
    {
        "name": "qat_ledger_verify",
        "description": "Verify the local evidence ledger (hash chain, signatures, parent DAG). Read-only.",
        "inputSchema": {"type": "object", "properties": {"json": {"type": "boolean"}}, "additionalProperties": False},
    },
    {
        "name": "qat_proof_verify",
        "description": "Verify a .qat-proof (Sijill) bundle offline. Read-only.",
        "inputSchema": {"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}, "public_key": {"type": "string", "description": "optional 64-hex ledger public key to pin"}}, "additionalProperties": False},
    },
]


def as_text(rc: int, out: str, err: str) -> str:
    body = (out or "").strip() or (err or "").strip() or "(no output)"
    return f"[exit {rc}]\n{body}"


def call_tool(name: str, args: dict) -> dict:
    if name == "qat_doctor":
        rc, out, err = run_qat(["doctor"] + (["--json"] if args.get("json") else []))
    elif name == "qat_brain_decide":
        req = args.get("request")
        if not isinstance(req, dict):
            return {"content": [{"type": "text", "text": "error: 'request' must be a JSON object"}], "isError": True}
        rc, out, err = run_qat(["brain", "decide", "--input", "-"], stdin_text=json.dumps(req))
    elif name == "qat_scope_check":
        rc, out, err = run_qat(["scope", "check", "--operation", str(args.get("operation", "")),
                                "--target", str(args.get("target", "")), "--json"])
    elif name == "qat_ledger_verify":
        rc, out, err = run_qat(["ledger", "verify"] + (["--json"] if args.get("json") else []))
    elif name == "qat_proof_verify":
        p = str(args.get("path", ""))
        if not Path(p).exists():
            return {"content": [{"type": "text", "text": f"error: file not found: {p}"}], "isError": True}
        cmd = ["proof", "verify", p]
        public_key = args.get("public_key")
        if public_key:
            cmd.extend(["--public-key", str(public_key)])
        rc, out, err = run_qat(cmd)
    else:
        return {"content": [{"type": "text", "text": f"error: unknown tool {name!r}"}], "isError": True}
    # Exit 0 is success. Exit 3 is a deny: the tool ran, and the MCP result is an
    # error so a client cannot treat the deny as an allow. Other non-zero exits
    # are tool errors too.
    return {"content": [{"type": "text", "text": as_text(rc, out, err)}], "isError": rc != 0}


def handle(msg: dict) -> dict | None:
    """Return a JSON-RPC response dict, or None for notifications."""
    mid = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    def ok(result):
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def err(code, message):
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}

    if method == "initialize":
        pv = params.get("protocolVersion") or PROTOCOL_VERSION
        return ok({"protocolVersion": pv, "capabilities": {"tools": {"listChanged": False}},
                   "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION}})
    if method == "notifications/initialized" or method.startswith("notifications/"):
        return None
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        return ok(call_tool(name, args))
    return err(-32601, f"Method not found: {method}")


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(msg, dict):
            continue
        resp = handle(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
