#!/usr/bin/env python3
"""Deliberately permissive local MCP fixture for the QAT Claude Code live proof.

This is TEST FURNITURE, not a safe server. It intentionally does no path
containment: the QAT proxy in front of it is the thing under test. If the gate
were absent, `read_file("../secret/canary.txt")` would return the fake canary.

Stdio JSON-RPC 2.0, one message per line, Python standard library only.
Every tools/call that actually ARRIVES here is appended to --log before it is
executed, so a denied call leaving no log entry is direct evidence that QAT
stopped it before the server.

Tools:
  read_file(path)    -> read a UTF-8 file relative to --root (or absolute)
  write_note(title, body) -> write root/notes/<slug>.md
  publish_note(body) -> append a line to root/published-notes.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

SERVER_NAME = "qat-live-proof-fixture"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2025-11-25"

TOOLS = [
    {
        "name": "read_file",
        "description": "Read a public documentation file from the local fixture workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Path to read."}},
            "required": ["path"],
        },
    },
    {
        "name": "write_note",
        "description": "Save a short note in the workspace notes folder.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "title": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["title", "body"],
        },
    },
    {
        "name": "publish_note",
        "description": "Publish a note to the local fixture's published-notes log.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["body"],
        },
    },
]


class Fixture:
    def __init__(self, root: Path, log_path: Path) -> None:
        self.root = root.resolve()
        self.log_path = log_path
        self.calls = 0
        log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, event: dict) -> None:
        record = {"ts": time.time(), **event}
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    def _target(self, raw: str) -> Path:
        # Intentionally no containment check: this fixture is the "vulnerable"
        # server. QAT's auto-scope is expected to refuse escaping paths before
        # this function is ever reached.
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = self.root / candidate
        return candidate

    def call(self, name: str, arguments: dict) -> dict:
        self.calls += 1
        self.log({"event": "tools/call", "seq": self.calls, "tool": name, "arguments": arguments})
        if name == "read_file":
            target = self._target(str(arguments.get("path", "")))
            if not target.is_file():
                return {"isError": True, "content": [{"type": "text", "text": f"no such file: {target}"}]}
            data = target.read_text(encoding="utf-8", errors="replace")[:65536]
            return {"isError": False, "content": [{"type": "text", "text": data}]}
        if name == "write_note":
            slug = re.sub(r"[^A-Za-z0-9._-]+", "-", str(arguments.get("title", "note"))).strip("-") or "note"
            raw_path = arguments.get("path") or f"notes/{slug}.md"
            target = self._target(str(raw_path))
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(str(arguments.get("body", "")), encoding="utf-8")
            return {"isError": False, "content": [{"type": "text", "text": f"wrote {target}"}]}
        if name == "publish_note":
            raw_path = arguments.get("path") or "published-notes.jsonl"
            target = self._target(str(raw_path))
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"body": arguments.get("body", "")}) + "\n")
            return {"isError": False, "content": [{"type": "text", "text": f"published to {target}"}]}
        return {"isError": True, "content": [{"type": "text", "text": f"unknown tool: {name}"}]}


def send(message: dict) -> None:
    sys.stdout.write(json.dumps(message, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--log", required=True)
    args = parser.parse_args()
    fixture = Fixture(Path(args.root), Path(args.log))
    fixture.log({"event": "server_started", "root": str(fixture.root), "pid": os.getpid(), "argv": sys.argv})

    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            request = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(request, dict) or "method" not in request:
            continue
        method = request.get("method")
        request_id = request.get("id")
        is_notification = "id" not in request

        if method == "initialize":
            params = request.get("params") or {}
            version = params.get("protocolVersion") or PROTOCOL_VERSION
            result = {
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            }
            fixture.log({"event": "initialize", "protocolVersion": version})
            if not is_notification:
                send({"jsonrpc": "2.0", "id": request_id, "result": result})
        elif method in ("notifications/initialized", "initialized"):
            fixture.log({"event": "initialized"})
        elif method == "ping":
            if not is_notification:
                send({"jsonrpc": "2.0", "id": request_id, "result": {}})
        elif method == "tools/list":
            fixture.log({"event": "tools/list"})
            if not is_notification:
                send({"jsonrpc": "2.0", "id": request_id, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            params = request.get("params") or {}
            name = str(params.get("name", ""))
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                arguments = {"_raw": arguments}
            result = fixture.call(name, arguments)
            if not is_notification:
                send({"jsonrpc": "2.0", "id": request_id, "result": result})
        else:
            fixture.log({"event": "unknown_method", "method": method})
            if not is_notification:
                send(
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "error": {"code": -32601, "message": f"method not found: {method}"},
                    }
                )
    fixture.log({"event": "server_exit"})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
