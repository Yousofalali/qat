#!/usr/bin/env python3
"""Stdio MCP proxy that gates tools/call with QAT Shield and writes receipts.

Usage:
  python mcp_proxy.py --receipts session.receipts.json -- python fake_server.py

initialize, tools/list and notifications pass through. A blocked tools/call
returns JSON-RPC error -32001 and never reaches the child server.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from qat_shield import ReceiptChain, evaluate

DENIED = -32001


def read_message(stream) -> dict[str, Any] | None:
    line = stream.readline()
    if not line:
        return None
    line = line.strip()
    if not line:
        return read_message(stream)
    return json.loads(line)


def write_message(stream, message: dict[str, Any]) -> None:
    stream.write(json.dumps(message, ensure_ascii=False) + "\n")
    stream.flush()


def read_until_response(stream, request_id: Any) -> dict[str, Any] | None:
    """Relay child notifications until the response for request_id arrives."""
    while True:
        message = read_message(stream)
        if message is None:
            return None
        if message.get("id") == request_id:
            return message
        write_message(sys.stdout, message)


def deny_response(request_id: Any, receipt: dict[str, Any]) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": DENIED,
            "message": "QAT Shield blocked this tools/call",
            "data": {
                "decision": receipt["decision"],
                "rule_ids": receipt["rule_ids"],
                "entry_hash": receipt["entry_hash"],
                "seq": receipt["seq"],
            },
        },
    }


def proxy(child_cmd: list[str], receipts: Path) -> int:
    child = subprocess.Popen(
        child_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )
    assert child.stdin is not None and child.stdout is not None
    chain = ReceiptChain(receipts)
    try:
        while True:
            request = read_message(sys.stdin)
            if request is None:
                break
            method = request.get("method")
            if method == "tools/call":
                params = request.get("params") or {}
                tool = str(params.get("name") or "")
                arguments = params.get("arguments") if isinstance(params, dict) else {}
                decision = evaluate(tool, arguments)
                receipt = chain.append(tool or "<missing>", arguments, decision)
                if decision["decision"] == "block":
                    write_message(sys.stdout, deny_response(request.get("id"), receipt))
                    continue
            write_message(child.stdin, request)
            if "id" in request:
                response = read_until_response(child.stdout, request.get("id"))
                if response is None:
                    break
                write_message(sys.stdout, response)
    finally:
        child.stdin.close()
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipts", type=Path, default=Path(".qat/mcp.receipts.json"))
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error("provide the child MCP server command after --")
    os.environ.setdefault("PYTHONUNBUFFERED", "1")
    return proxy(command, args.receipts)


if __name__ == "__main__":
    raise SystemExit(main())
