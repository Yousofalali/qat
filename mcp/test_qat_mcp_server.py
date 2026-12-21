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


def rpc_raw(payload: str, env: dict[str, str]) -> tuple[int, list[dict], str]:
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
    replies = [json.loads(line) for line in completed.stdout.splitlines() if line.strip()]
    return completed.returncode, replies, completed.stderr


def rpc(messages: list[dict], env: dict[str, str]) -> list[dict]:
    payload = "".join(json.dumps(message) + "\n" for message in messages)
    returncode, replies, stderr = rpc_raw(payload, env)
    if returncode != 0:
        raise AssertionError(stderr)
    return replies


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
        self.assertEqual(replies[0]["result"]["serverInfo"]["version"], "2.4.0")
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
                [str(qat), "ledger", "append", "--kind", "skill-artifact", "--label", "mcp-test", "--json"],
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

    def test_malformed_payloads_fail_closed_without_crashing(self) -> None:
        env = os.environ.copy()
        env["QAT_BIN"] = str(qat_bin())
        cases = [
            ("this is not json\n", -32700),
            (json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]) + "\n", -32600),
            ("null\n", -32600),
            ("1\n", -32600),
            (
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["x"]}) + "\n",
                -32602,
            ),
            (
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "qat_doctor", "arguments": "nope"},
                    }
                )
                + "\n",
                -32602,
            ),
        ]
        for payload, code in cases:
            returncode, replies, stderr = rpc_raw(payload, env)
            self.assertEqual(returncode, 0, stderr)
            self.assertEqual(len(replies), 1, payload)
            self.assertEqual(replies[0]["error"]["code"], code, replies[0])

        mixed = (
            "this is not json\n"
            + json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping"})
            + "\n"
        )
        returncode, replies, stderr = rpc_raw(mixed, env)
        self.assertEqual(returncode, 0, stderr)
        self.assertEqual(replies[0]["error"]["code"], -32700)
        self.assertEqual(replies[1]["result"], {})

    def test_kill_switch_refuses_tools_call_and_reset_restores(self) -> None:
        qat = qat_bin()
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            env = os.environ.copy()
            env["QAT_HOME"] = str(home)
            env["QAT_BIN"] = str(qat)
            subprocess.run(
                [str(qat), "kill", "--json", "--reason", "mcp-test"],
                check=True,
                capture_output=True,
                env=env,
            )
            blocked = rpc(
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "qat_doctor", "arguments": {"json": True}},
                    },
                ],
                env,
            )
            self.assertEqual(blocked[0]["result"], {})
            self.assertTrue(blocked[1]["result"]["isError"], blocked[1])
            self.assertIn("kill switch armed", blocked[1]["result"]["content"][0]["text"])

            (home / "kill-switch.json").write_text("{bad", encoding="utf-8")
            malformed = rpc(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "qat_ledger_verify", "arguments": {}},
                    }
                ],
                env,
            )[0]["result"]
            self.assertTrue(malformed["isError"], malformed)
            self.assertIn("failing closed", malformed["content"][0]["text"])

            subprocess.run(
                [str(qat), "kill", "--reset", "--json"],
                check=True,
                capture_output=True,
                env=env,
            )
            restored = rpc(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "qat_ledger_verify", "arguments": {"json": True}},
                    }
                ],
                env,
            )[0]["result"]
            self.assertFalse(restored["isError"], restored)

    def test_kill_switch_lookup_error_fails_closed(self) -> None:
        qat = qat_bin()
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "not-a-directory"
            home.write_text("x", encoding="utf-8")
            env = os.environ.copy()
            env["QAT_HOME"] = str(home)
            env["QAT_BIN"] = str(qat)
            replies = rpc(
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "qat_doctor", "arguments": {"json": True}},
                    },
                ],
                env,
            )
            self.assertEqual(replies[0]["result"], {})
            self.assertTrue(replies[1]["result"]["isError"], replies[1])
            self.assertIn("failing closed", replies[1]["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
