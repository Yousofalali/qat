#!/usr/bin/env python3
"""Tiny MCP stdio server used by qat-strike's offline integration tests.

Speaks newline-delimited JSON-RPC 2.0 on stdin/stdout and implements just
enough of the Model Context Protocol for a real client round trip:

* initialize / notifications/initialized
* ping
* paginated tools/list (two pages)
* tools/call: echo, echo_meta (issues a server->client ping first),
  slow, fail, rpc_error

No third-party modules are used and no network socket is opened.
"""

import json
import sys
import time

PROTOCOL_VERSION = "2025-06-18"
CALLS = 0


def reconfigure_streams():
    for stream in (sys.stdin, sys.stdout):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            continue
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        return


def send(message):
    sys.stdout.write(json.dumps(message, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def send_result(request_id, result):
    send({"jsonrpc": "2.0", "id": request_id, "result": result})


def send_error(request_id, code, message):
    send({"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}})


TOOLS_PAGE_ONE = [
    {
        "name": "echo",
        "description": "Echo the supplied text back with a call counter.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    },
    {
        "name": "echo_meta",
        "description": "Echo metadata after a server-initiated ping round trip.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]

TOOLS_PAGE_TWO = [
    {
        "name": "slow",
        "description": "Sleep for the requested number of seconds before answering.",
        "inputSchema": {
            "type": "object",
            "properties": {"seconds": {"type": "number"}},
        },
    },
    {
        "name": "fail",
        "description": "Return a tool-level failure (isError=true).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "rpc_error",
        "description": "Return a JSON-RPC error object instead of a tool result.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def handle_initialize(request_id, params):
    requested = PROTOCOL_VERSION
    if isinstance(params, dict) and isinstance(params.get("protocolVersion"), str):
        requested = params["protocolVersion"]
    send_result(
        request_id,
        {
            "protocolVersion": requested,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "qat-strike-fixture", "version": "1.0.0"},
            "instructions": "Offline MCP stdio fixture for qat-strike tests.",
        },
    )
    send(
        {
            "jsonrpc": "2.0",
            "method": "notifications/message",
            "params": {"level": "info", "data": "fixture initialized"},
        }
    )


def handle_tools_list(request_id, params):
    cursor = params.get("cursor") if isinstance(params, dict) else None
    if cursor is None:
        send_result(request_id, {"tools": TOOLS_PAGE_ONE, "nextCursor": "page-2"})
    elif cursor == "page-2":
        send_result(request_id, {"tools": TOOLS_PAGE_TWO})
    else:
        send_error(request_id, -32602, "unknown tools/list cursor: %s" % cursor)


def tool_result(request_id, text, structured=None, is_error=False):
    result = {"content": [{"type": "text", "text": text}], "isError": is_error}
    if structured is not None:
        result["structuredContent"] = structured
    send_result(request_id, result)


def server_ping_round_trip():
    """Send a server->client ping request and read the client's reply."""
    request_id = "srv-ping-%d" % CALLS
    send({"jsonrpc": "2.0", "id": request_id, "method": "ping"})
    line = sys.stdin.readline()
    if not line:
        return False
    try:
        reply = json.loads(line)
    except ValueError:
        return False
    if not isinstance(reply, dict):
        return False
    return reply.get("id") == request_id and "result" in reply and "error" not in reply


def handle_tools_call(request_id, params):
    global CALLS
    CALLS += 1
    name = params.get("name") if isinstance(params, dict) else None
    arguments = params.get("arguments") if isinstance(params, dict) else None
    if not isinstance(arguments, dict):
        arguments = {}
    if name == "echo":
        text = arguments.get("text", "")
        if not isinstance(text, str):
            text = str(text)
        tool_result(
            request_id,
            "echo:%s" % text,
            {"calls": CALLS, "tool": "echo", "text": text},
        )
        return
    if name == "echo_meta":
        pong = server_ping_round_trip()
        tool_result(
            request_id,
            "meta",
            {
                "calls": CALLS,
                "tool": "echo_meta",
                "serverPing": pong,
                "argv": sys.argv[1:],
            },
        )
        return
    if name == "slow":
        seconds = arguments.get("seconds", 0.5)
        try:
            delay = float(seconds)
        except (TypeError, ValueError):
            delay = 0.5
        time.sleep(max(0.0, min(delay, 5.0)))
        tool_result(request_id, "slow done", {"calls": CALLS, "seconds": delay})
        return
    if name == "fail":
        tool_result(request_id, "deliberate tool failure", None, is_error=True)
        return
    if name == "rpc_error":
        send_error(request_id, -32602, "invalid params for rpc_error")
        return
    tool_result(request_id, "unknown tool: %s" % name, {"calls": CALLS}, is_error=True)


def handle_message(message):
    if not isinstance(message, dict):
        return
    method = message.get("method")
    request_id = message.get("id")
    params = message.get("params")
    if method is None:
        return
    if method == "initialize":
        handle_initialize(request_id, params)
    elif method == "notifications/initialized":
        return
    elif method == "notifications/cancelled":
        return
    elif method == "ping":
        if request_id is not None:
            send_result(request_id, {})
    elif method == "tools/list":
        handle_tools_list(request_id, params)
    elif method == "tools/call":
        handle_tools_call(request_id, params)
    else:
        if request_id is not None:
            send_error(request_id, -32601, "method not found: %s" % method)


def main():
    reconfigure_streams()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError as error:
            send_error(None, -32700, "parse error: %s" % error)
            continue
        handle_message(message)


if __name__ == "__main__":
    main()
