#!/usr/bin/env python3
"""Stdlib tests for the QAT MCP server."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "mcp" / "qat_mcp_server.py"


def qat_bin() -> Path:
    env = os.environ.get("QAT_BIN")
    if env and Path(env).is_file():
        return Path(env)
    for candidate in (ROOT / "target" / "debug" / "qat", ROOT / "target" / "release" / "qat"):
        if candidate.is_file():
            return candidate
    raise unittest.SkipTest("qat binary not built")


def rpc(messages: list[dict], env: dict[str, str]) -> list[dict]:
    payload = "".join(json.dumps(message) + "\n" for message in messages)
    completed = subprocess.run(
        [sys.executable, str(SERVER)],
        input=payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=False,
        timeout=30,
    )
    if completed.returncode != 0:
        raise AssertionError(completed.stderr)
    return [json.loads(line) for line in completed.stdout.splitlines() if line.strip()]


class McpServerTests(unittest.TestCase):
    def test_initialize_lists_proof_verify_public_key(self) -> None:
        env = os.environ.copy()
        env["QAT_BIN"] = str(qat_bin())
        replies = rpc(
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            ],
            env,
        )
        self.assertEqual(replies[0]["result"]["serverInfo"]["version"], "2.6.0")
        tools = {tool["name"]: tool for tool in replies[1]["result"]["tools"]}
        self.assertIn("public_key", tools["qat_proof_verify"]["inputSchema"]["properties"])

    def test_deny_exit_is_an_mcp_error(self) -> None:
        qat = qat_bin()
        env = os.environ.copy()
        env["QAT_BIN"] = str(qat)
        request = {
            "action": "exfiltrate",
            "target": "example.test",
            "scope": {"allowed_operations": ["recon"], "allowed_cidrs": ["127.0.0.1/32"]},
            "evidence": "observed",
            "risk": "low",
        }
        replies = rpc(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "qat_brain_decide", "arguments": {"request": request}},
                }
            ],
            env,
        )
        result = replies[0]["result"]
        text = result["content"][0]["text"]
        self.assertTrue(result["isError"], text)
        self.assertIn("[exit 3]", text)
        self.assertIn("deny", text)

    def test_proof_verify_pins_the_ledger_key(self) -> None:
        qat = qat_bin()
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            proof = Path(tmp) / "session.qat-proof"
            env = os.environ.copy()
            env["QAT_HOME"] = str(home)
            env["QAT_BIN"] = str(qat)
            subprocess.run(
                [str(qat), "ledger", "append", "--kind", "skill-artifact", "--label", "mcp-test", "--evidence", "observed", "--json"],
                check=True,
                capture_output=True,
                env=env,
            )
            subprocess.run([str(qat), "replay", "--proof", str(proof)], check=True, capture_output=True, env=env)
            verified = subprocess.run(
                [str(qat), "proof", "verify", str(proof)],
                check=True,
                capture_output=True,
                text=True,
                env=env,
            )
            key = json.loads(verified.stdout)["ledger_public_key"]
            good = rpc(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "qat_proof_verify", "arguments": {"path": str(proof), "public_key": key}},
                    }
                ],
                env,
            )[0]["result"]
            self.assertFalse(good["isError"], good)
            bad = rpc(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "qat_proof_verify",
                            "arguments": {"path": str(proof), "public_key": "0" * 64},
                        },
                    }
                ],
                env,
            )[0]["result"]
            self.assertTrue(bad["isError"], bad)


if __name__ == "__main__":
    unittest.main()
