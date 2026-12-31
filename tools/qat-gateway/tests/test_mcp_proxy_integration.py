"""End-to-end stdio MCP gateway proof through qat proxy + fixture server.

Run from repository root after `cargo build -p qat-cli`:
  python tools/qat-gateway/test_mcp_proxy_integration.py
or via unittest discovery.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
QAT_BIN = REPO_ROOT / "target" / "debug" / "qat.exe"
QAT_BIN_POSIX = REPO_ROOT / "target" / "debug" / "qat"
FIXTURE_SERVER = Path(__file__).resolve().parents[1] / "mcp_fixture_server.py"


def resolve_qat() -> Path | None:
    override = os.environ.get("QAT_BIN")
    if override and Path(override).is_file():
        return Path(override)
    for path in (QAT_BIN, QAT_BIN_POSIX):
        if path.is_file():
            return path
    return None


@unittest.skipUnless(resolve_qat(), "compiled qat executable not available")
class McpProxyGatewayIntegrationTests(unittest.TestCase):
    def test_real_stdio_mcp_tool_call_is_gated_and_signed_proof_verifies(self):
        qat = str(resolve_qat())
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "ws"
            qhome = root / "qathome"
            ws.mkdir()
            qhome.mkdir()
            (ws / "hello.txt").write_text("qat-mcp-gateway-ok\n", encoding="utf-8")
            (ws / "nested").mkdir()
            (ws / "nested" / "item.txt").write_text("nested\n", encoding="utf-8")
            proof = root / "mcp-proxy.qat-proof"
            messages = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "qat-gateway-test", "version": "0.1"},
                    },
                },
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "hello.txt"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "delete_file", "arguments": {"path": "hello.txt"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "../outside.txt"}},
                },
            ]
            cmd = [
                qat,
                "proxy",
                "--auto-scope",
                "--workspace",
                str(ws),
                "--home",
                str(qhome),
                "--proof-out",
                str(proof),
                "--",
                sys.executable,
                str(FIXTURE_SERVER),
                "--root",
                str(ws),
            ]
            proc = subprocess.run(
                cmd,
                input="\n".join(json.dumps(m) for m in messages) + "\n",
                text=True,
                capture_output=True,
                timeout=60,
                cwd=REPO_ROOT,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            replies = {}
            for line in proc.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                parsed = json.loads(line)
                if "id" in parsed:
                    replies[parsed["id"]] = parsed
            self.assertIn(1, replies)
            self.assertEqual(replies[1]["result"]["serverInfo"]["name"], "qat-gateway-fixture")
            self.assertIn(2, replies)
            names = {tool["name"] for tool in replies[2]["result"]["tools"]}
            self.assertEqual(names, {"read_file", "list_files", "delete_file", "write_file"})
            # Allowed read_file reached the real child MCP server and returned file content.
            self.assertIn("result", replies[3], replies[3])
            self.assertEqual(
                replies[3]["result"]["content"][0]["text"], "qat-mcp-gateway-ok\n"
            )
            # Destructive delete was blocked before reaching child (JSON-RPC -32001).
            self.assertNotIn("result", replies[4])
            self.assertEqual(replies[4]["error"]["code"], -32001)
            self.assertEqual(replies[4]["error"]["data"]["verdict"], "deny")
            # Path escape through read_file was blocked too.
            self.assertNotIn("result", replies[5])
            self.assertEqual(replies[5]["error"]["code"], -32001)
            self.assertIn("escape", replies[5]["error"]["data"]["target"])
            self.assertTrue(proof.is_file(), "qat proxy did not write signed proof")
            self.assertTrue((ws / "hello.txt").is_file(), "blocked delete must not mutate file")
            verify = subprocess.run(
                [qat, "proof", "verify", str(proof)],
                text=True,
                capture_output=True,
                timeout=30,
                cwd=REPO_ROOT,
                check=False,
            )
            self.assertEqual(verify.returncode, 0, verify.stderr)
            verdict = json.loads(verify.stdout)
            self.assertTrue(verdict["ok"])
            self.assertIn("no expected public key", verdict["trust"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
