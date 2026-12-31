#!/usr/bin/env python3
"""MCP stdio manifest-pinning middleware (experimental).

Spaces between a client and an MCP server process, hashes the server's
``tools/list`` definitions, and pins that manifest in a local pin file. A later
change to the definitions is blocked as a suspected rug pull before the changed
manifest is shown to the client; ``tools/call`` is refused until a manifest has
been verified against the pin.

This is a local stdio middleware prototype, not a general MCP gateway or a
defense against a malicious local process that can edit the pin file itself.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

PIN_SCHEMA = "qat-mcp.manifest-pin/1"


def canonical_manifest(tools: list[Any]) -> bytes:
    return json.dumps(
        tools, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def manifest_sha256(tools: list[Any]) -> str:
    return hashlib.sha256(canonical_manifest(tools)).hexdigest()


def tool_names(tools: list[Any]) -> list[str]:
    names: list[str] = []
    for tool in tools:
        if isinstance(tool, dict) and isinstance(tool.get("name"), str):
            names.append(tool["name"])
    return names


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_line(stream: TextIO, payload: dict[str, Any], lock: threading.Lock) -> None:
    line = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
    with lock:
        stream.write(line)
        stream.flush()


def error_response(
    msg_id: Any, code: int, message: str, data: dict[str, Any] | None = None
) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": msg_id, "error": error}


class ManifestPinProxy:
    def __init__(
        self,
        command: list[str],
        pin_file: Path,
        *,
        pin_on_first_use: bool,
        log_file: Path | None,
    ) -> None:
        self.command = command
        self.pin_file = pin_file
        self.pin_on_first_use = pin_on_first_use
        self.log_file = log_file
        self.out_lock = threading.Lock()
        self.state_lock = threading.Lock()
        self.manifest_ok = False
        self.pending_tools_list: set[Any] = set()
        self.child: subprocess.Popen[str] | None = None

    def log_event(self, event: str, **details: Any) -> None:
        if self.log_file is None:
            return
        record = {"ts_utc": utc_now(), "event": event, **details}
        try:
            self.pin_file.parent.mkdir(parents=True, exist_ok=True)
            self.log_file.parent.mkdir(parents=True, exist_ok=True)
            with self.log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        except OSError:
            pass

    def read_pin(self) -> dict[str, Any] | None:
        if not self.pin_file.is_file():
            return None
        try:
            value = json.loads(self.pin_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        return value if isinstance(value, dict) else {}

    def write_pin(self, digest: str, tools: list[Any]) -> None:
        self.pin_file.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "schema": PIN_SCHEMA,
            "tools_sha256": digest,
            "tool_count": len(tools),
            "tool_names": tool_names(tools),
            "pinned_at_utc": utc_now(),
            "note": "Local experimental TOFU manifest pin; protect this file out of band.",
        }
        temp = self.pin_file.with_name(self.pin_file.name + ".tmp")
        temp.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(temp, self.pin_file)

    def relay_client_to_server(self) -> None:
        assert self.child is not None and self.child.stdin is not None
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                message = None
            if isinstance(message, dict):
                method = message.get("method")
                msg_id = message.get("id")
                if method == "tools/list" and msg_id is not None:
                    with self.state_lock:
                        self.pending_tools_list.add(msg_id)
                        self.manifest_ok = False
                if method == "tools/call" and msg_id is not None:
                    with self.state_lock:
                        manifest_ok = self.manifest_ok
                    if not manifest_ok:
                        self.log_event("tools_call_blocked", reason="manifest_not_verified")
                        write_line(
                            sys.stdout,
                            error_response(
                                msg_id,
                                -32010,
                                "QAT manifest pin: tools/list must be verified before tools/call",
                                {"reason": "manifest_not_verified"},
                            ),
                            self.out_lock,
                        )
                        continue
            self.child.stdin.write(raw_line if raw_line.endswith("\n") else raw_line + "\n")
            self.child.stdin.flush()
        try:
            self.child.stdin.close()
        except OSError:
            pass

    def handle_tools_list_response(self, message: dict[str, Any]) -> bool:
        """Return True when the original message should be forwarded."""
        msg_id = message.get("id")
        result = message.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            with self.state_lock:
                self.manifest_ok = False
            write_line(sys.stdout, message, self.out_lock)
            return False
        tools = result["tools"]
        observed = manifest_sha256(tools)
        observed_names = tool_names(tools)
        pin = self.read_pin()
        if pin is None:
            if self.pin_on_first_use:
                self.write_pin(observed, tools)
                with self.state_lock:
                    self.manifest_ok = True
                self.log_event(
                    "manifest_pinned_first_use",
                    tools_sha256=observed,
                    tool_names=observed_names,
                )
                write_line(sys.stdout, message, self.out_lock)
                return False
            with self.state_lock:
                self.manifest_ok = False
            self.log_event("manifest_unpinned_blocked", observed_sha256=observed)
            write_line(
                sys.stdout,
                error_response(
                    msg_id,
                    -32011,
                    "QAT manifest pin: no pin file exists and --pin-on-first-use was not enabled",
                    {"reason": "manifest_unpinned", "observed_sha256": observed},
                ),
                self.out_lock,
            )
            return False
        expected = pin.get("tools_sha256")
        if not isinstance(expected, str) or len(expected) != 64:
            with self.state_lock:
                self.manifest_ok = False
            self.log_event("manifest_pin_malformed", pin_file=str(self.pin_file))
            write_line(
                sys.stdout,
                error_response(
                    msg_id,
                    -32011,
                    "QAT manifest pin: pin file is malformed",
                    {"reason": "manifest_pin_malformed"},
                ),
                self.out_lock,
            )
            return False
        if expected != observed:
            with self.state_lock:
                self.manifest_ok = False
            expected_names = pin.get("tool_names")
            if not isinstance(expected_names, list):
                expected_names = []
            self.log_event(
                "manifest_mismatch",
                expected_sha256=expected,
                observed_sha256=observed,
                expected_tools=expected_names,
                observed_tools=observed_names,
            )
            write_line(
                sys.stdout,
                error_response(
                    msg_id,
                    -32010,
                    "QAT manifest pin: MCP tool manifest changed since pin (possible rug pull); blocked",
                    {
                        "reason": "manifest_changed",
                        "expected_sha256": expected,
                        "observed_sha256": observed,
                        "expected_tools": expected_names,
                        "observed_tools": observed_names,
                    },
                ),
                self.out_lock,
            )
            return False
        with self.state_lock:
            self.manifest_ok = True
        self.log_event(
            "manifest_verified",
            tools_sha256=observed,
            tool_names=observed_names,
        )
        write_line(sys.stdout, message, self.out_lock)
        return False

    def relay_server_to_client(self) -> None:
        assert self.child is not None and self.child.stdout is not None
        for raw_line in self.child.stdout:
            line = raw_line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                with self.out_lock:
                    sys.stdout.write(raw_line)
                    sys.stdout.flush()
                continue
            if isinstance(message, dict):
                msg_id = message.get("id")
                if msg_id is not None:
                    with self.state_lock:
                        is_list = msg_id in self.pending_tools_list
                        if is_list:
                            self.pending_tools_list.discard(msg_id)
                    if is_list:
                        self.handle_tools_list_response(message)
                        continue
                if message.get("method") == "notifications/tools/list_changed":
                    with self.state_lock:
                        self.manifest_ok = False
                    self.log_event("list_changed_notification")
            write_line(sys.stdout, message, self.out_lock)

    def run(self) -> int:
        self.child = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=None,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        client_thread = threading.Thread(
            target=self.relay_client_to_server, name="client-to-server", daemon=True
        )
        server_thread = threading.Thread(
            target=self.relay_server_to_client, name="server-to-client", daemon=True
        )
        client_thread.start()
        server_thread.start()
        server_thread.join()
        client_thread.join(timeout=2.0)
        try:
            return int(self.child.wait(timeout=10))
        except subprocess.TimeoutExpired:
            self.child.terminate()
            try:
                return int(self.child.wait(timeout=5))
            except subprocess.TimeoutExpired:
                self.child.kill()
                return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--pin-file", required=True, type=Path)
    parser.add_argument(
        "--pin-on-first-use",
        action="store_true",
        help="TOFU: create the pin file from the first verified tools/list response",
    )
    parser.add_argument("--log-file", type=Path, default=None)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("mcp_manifest_pin: a server command is required after --", file=sys.stderr)
        return 2
    return ManifestPinProxy(
        command,
        args.pin_file,
        pin_on_first_use=args.pin_on_first_use,
        log_file=args.log_file,
    ).run()


if __name__ == "__main__":
    raise SystemExit(main())
