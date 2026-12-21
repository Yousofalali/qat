#!/usr/bin/env python3
"""QAT MCP server — stdio JSON-RPC 2.0, stdlib only (Python 3.9+).

Exposes the local `qat` CLI to any MCP client (Claude Code, Cursor, DSH, ...).
It runs only local, read-only `qat` commands (plus `qat brain decide`, which
is a pure deterministic function). No network, no credentials.

When the operator kill switch is armed (`qat kill`, `$QAT_HOME/kill-switch.json`,
or `QAT_KILL_SWITCH=1`), every `tools/call` is refused. Handshake methods still
answer. A malformed or unreadable marker fails closed.

Usage (add to your MCP client):
    python mcp/qat_mcp_server.py
    QAT_BIN=/path/to/qat python mcp/qat_mcp_server.py

Protocol: newline-delimited JSON-RPC 2.0 on stdin/stdout (MCP stdio transport).
Methods: initialize, notifications/initialized, ping, tools/list, tools/call.
JSON-RPC batches and non-object messages are refused. The server stays up
after a bad line.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass

SERVER_NAME = "qat"
SERVER_VERSION = "2.4.0"
PROTOCOL_VERSION = "2025-06-18"
TIMEOUT = 60
KILL_MARKER = "kill-switch.json"
KILL_FORMAT = "qat-kill-switch/1"

ROOT = Path(__file__).resolve().parent.parent


def find_qat() -> str | None:
    env = os.environ.get("QAT_BIN")
    if env and Path(env).exists():
        return env
    names = ("qat.exe", "qat") if os.name == "nt" else ("qat", "qat.exe")
    roots = (
        ROOT / "target" / "release",
        ROOT / "target" / "debug",
        ROOT / "dist" / "qat",
    )
    for root in roots:
        for name in names:
            cand = root / name
            if cand.exists():
                return str(cand)
    return shutil.which("qat") or shutil.which("qat.exe")


QAT = find_qat()


def qat_home() -> Path:
    explicit = os.environ.get("QAT_HOME")
    if explicit:
        return Path(explicit)
    if os.name == "nt":
        base = os.environ.get("USERPROFILE") or "."
    else:
        base = os.environ.get("HOME") or "."
    return Path(base) / ".qat"


def env_forces_kill() -> bool:
    value = os.environ.get("QAT_KILL_SWITCH", "")
    return value.strip().lower() in {"1", "true", "yes", "on"}


def kill_switch_armed() -> tuple[bool, str]:
    """Return (armed, detail). Unreadable markers fail closed.

    Only a definitive missing path is treated as disarmed. Any other lookup
    error, including a QAT home that is not a directory, fails closed.
    """
    if env_forces_kill():
        return True, "QAT_KILL_SWITCH is set"
    home = qat_home()
    path = home / KILL_MARKER
    try:
        home_stat = home.stat()
    except FileNotFoundError:
        return False, "kill switch is disarmed"
    except OSError as exc:
        return True, f"kill-switch marker is unreadable; failing closed: {exc}"
    if not stat.S_ISDIR(home_stat.st_mode):
        return True, "kill-switch marker is unreadable; failing closed: QAT home is not a directory"
    try:
        path.lstat()
    except FileNotFoundError:
        return False, "kill switch is disarmed"
    except OSError as exc:
        return True, f"kill-switch marker is unreadable; failing closed: {exc}"
    try:
        raw = path.read_text(encoding="utf-8")
        marker = json.loads(raw)
    except Exception as exc:
        return True, f"kill-switch marker is unreadable; failing closed: {exc}"
    if not isinstance(marker, dict) or marker.get("format") != KILL_FORMAT:
        return True, "kill-switch marker has an unknown format; failing closed"
    if marker.get("armed") is False:
        return False, "kill switch is disarmed"
    reason = marker.get("reason")
    if isinstance(reason, str) and reason.strip():
        return True, reason
    return True, "kill switch is armed"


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
    params = msg.get("params")
    if params is None:
        params = {}

    def ok(result):
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def err(code, message):
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}

    if not isinstance(method, str):
        return err(-32600, "Invalid Request: method must be a string")
    if not isinstance(params, dict):
        return err(-32602, "Invalid params: params must be a JSON object")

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
        armed, detail = kill_switch_armed()
        if armed:
            return ok({
                "content": [{"type": "text", "text": f"error: kill switch armed — {detail}"}],
                "isError": True,
            })
        name = params.get("name", "")
        if not isinstance(name, str):
            return err(-32602, "Invalid params: tools/call name must be a string")
        args = params.get("arguments")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return err(-32602, "Invalid params: tools/call arguments must be a JSON object")
        return ok(call_tool(name, args))
    return err(-32601, f"Method not found: {method}")


def write_response(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            write_response({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            continue
        if isinstance(msg, list):
            write_response({
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: JSON-RPC batches are not supported"},
            })
            continue
        if not isinstance(msg, dict):
            write_response({
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: message must be a JSON object"},
            })
            continue
        try:
            resp = handle(msg)
        except Exception as exc:
            write_response({
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {"code": -32603, "message": f"Internal error: {exc}"},
            })
            continue
        if resp is not None:
            write_response(resp)
    return 0


if __name__ == "__main__":
    sys.exit(main())
