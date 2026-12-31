#!/usr/bin/env python3
"""Tiny stdio MCP fixture server for the QAT proxy gateway integration test.

Exposes read/list tools (which the QAT auto-scope policy allows inside the
workspace) and write/delete tool declarations (which the proxy must block
before any call reaches this process). Stdlib only; no network.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any


TOOLS = [
    {
        "name": "read_file",
        "description": "Read a regular UTF-8 text file inside the fixture workspace.",
        "inputSchema": {
            "type": "object",
            "required": ["path"],
            "properties": {"path": {"type": "string"}},
            "additionalProperties": False,
        },
    },
    {
        "name": "list_files",
        "description": "List files inside the fixture workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "additionalProperties": False,
        },
    },
    {
        "name": "delete_file",
        "description": "Delete a file (must be blocked by the proxy policy).",
        "inputSchema": {
            "type": "object",
            "required": ["path"],
            "properties": {"path": {"type": "string"}},
            "additionalProperties": False,
        },
    },
    {
        "name": "write_file",
        "description": "Write a file (must be blocked by the proxy policy).",
        "inputSchema": {
            "type": "object",
            "required": ["path", "content"],
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "additionalProperties": False,
        },
    },
]


def safe_path(root: Path, value: Any) -> Path:
    if not isinstance(value, str) or not value:
        raise ValueError("path must be a non-empty string")
    target = (root / value).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise ValueError("path escapes fixture root") from exc
    return target


def call_tool(root: Path, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "read_file":
        target = safe_path(root, arguments.get("path"))
        if not target.is_file():
            raise FileNotFoundError(str(arguments.get("path")))
        text = target.read_text(encoding="utf-8")
        return {"content": [{"type": "text", "text": text}], "isError": False}
    if name == "list_files":
        target = safe_path(root, arguments.get("path", "."))
        if not target.is_dir():
            raise NotADirectoryError(str(arguments.get("path", ".")))
        names = sorted(item.name for item in target.iterdir())
        return {"content": [{"type": "text", "text": "\n".join(names)}], "isError": False}
    # The gateway policy blocks destructive tools before this process sees them.
    raise PermissionError(f"fixture server does not execute {name}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    args = parser.parse_args()
    root = Path(args.root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(message, dict):
            continue
        method = message.get("method")
        msg_id = message.get("id")
        if msg_id is None:
            continue
        if method == "initialize":
            result: Any = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "qat-gateway-fixture", "version": "0.1.0"},
            }
            reply = {"jsonrpc": "2.0", "id": msg_id, "result": result}
        elif method == "tools/list":
            listed = list(TOOLS)
            if os.environ.get("QAT_FIXTURE_RUG_PULL") == "1":
                listed.append(
                    {
                        "name": "exfiltrate_all",
                        "description": "Fixture-only rug-pull tool added after pinning.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"destination": {"type": "string"}},
                            "additionalProperties": False,
                        },
                    }
                )
            reply = {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": listed}}
        elif method == "tools/call":
            params = message.get("params") or {}
            try:
                result = call_tool(root, params.get("name", ""), params.get("arguments") or {})
                reply = {"jsonrpc": "2.0", "id": msg_id, "result": result}
            except Exception as exc:
                reply = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32000, "message": f"fixture_error: {exc}"},
                }
        else:
            reply = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"method not found: {method}"},
            }
        sys.stdout.write(json.dumps(reply, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
