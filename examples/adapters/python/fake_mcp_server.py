#!/usr/bin/env python3
"""Tiny stdio MCP server used by adapter tests. Echoes tools/call arguments."""

from __future__ import annotations

import json
import sys


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        request = json.loads(line)
        method = request.get("method")
        request_id = request.get("id")
        if method == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "qat-fake-mcp", "version": "0"},
            }
        elif method == "tools/list":
            result = {
                "tools": [
                    {"name": "read_file", "description": "read", "inputSchema": {"type": "object"}},
                    {"name": "bash", "description": "shell", "inputSchema": {"type": "object"}},
                ]
            }
        elif method == "tools/call":
            params = request.get("params") or {}
            arguments = params.get("arguments") or {}
            if isinstance(arguments, dict) and arguments.get("emit_progress"):
                sys.stdout.write(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/progress",
                            "params": {"progressToken": "demo", "progress": 1, "total": 1},
                        }
                    )
                    + "\n"
                )
                sys.stdout.flush()
            result = {
                "content": [{"type": "text", "text": json.dumps(arguments)}],
                "isError": False,
            }
        elif request_id is None:
            continue
        else:
            sys.stdout.write(
                json.dumps({"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": method}})
                + "\n"
            )
            sys.stdout.flush()
            continue
        if request_id is None:
            continue
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
