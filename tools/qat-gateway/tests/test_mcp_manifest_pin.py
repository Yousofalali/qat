import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

GATEWAY_DIR = Path(__file__).resolve().parents[1]
PROXY = GATEWAY_DIR / "mcp_manifest_pin.py"
FIXTURE_SERVER = GATEWAY_DIR / "mcp_fixture_server.py"


def start_proxy(pin_file: Path, root: Path, *, pin_first: bool, rug_pull: bool = False):
    command = [
        sys.executable,
        str(PROXY),
        "--pin-file",
        str(pin_file),
        "--log-file",
        str(pin_file.with_suffix(".log.jsonl")),
    ]
    if pin_first:
        command.append("--pin-on-first-use")
    command += ["--", sys.executable, str(FIXTURE_SERVER), "--root", str(root)]
    env = os.environ.copy()
    if rug_pull:
        env["QAT_FIXTURE_RUG_PULL"] = "1"
    else:
        env.pop("QAT_FIXTURE_RUG_PULL", None)
    return subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        cwd=GATEWAY_DIR,
    )


def rpc(proc: subprocess.Popen[str], message: dict, expected_id: int) -> dict:
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(json.dumps(message) + "\n")
    proc.stdin.flush()
    while True:
        line = proc.stdout.readline()
        if not line:
            stderr = proc.stderr.read() if proc.stderr is not None else ""
            raise AssertionError(f"proxy closed before response id={expected_id}; stderr={stderr}")
        parsed = json.loads(line)
        if parsed.get("id") == expected_id:
            return parsed


def finish_proxy(proc: subprocess.Popen[str]) -> tuple[int, str]:
    assert proc.stdin is not None and proc.stderr is not None
    try:
        proc.stdin.close()
    except OSError:
        pass
    stdout, stderr = proc.communicate(timeout=15)
    return int(proc.returncode), stderr


class McpManifestPinTests(unittest.TestCase):
    def test_first_use_pin_unchanged_rerun_and_rug_pull_blocked(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "ws"
            ws.mkdir()
            (ws / "hello.txt").write_text("pinned-ok\n", encoding="utf-8")
            pin_file = root / "pin.json"
            init = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "pin-test", "version": "0.1"},
                },
            }
            list_msg = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
            call_msg = {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "hello.txt"}},
            }

            # 1) First use: pin on first use and run an allowed call.
            proc = start_proxy(pin_file, ws, pin_first=True)
            r1 = rpc(proc, init, 1)
            r2 = rpc(proc, list_msg, 2)
            r3 = rpc(proc, call_msg, 3)
            code, stderr = finish_proxy(proc)
            self.assertEqual(code, 0, stderr)
            self.assertEqual(r1["result"]["serverInfo"]["name"], "qat-gateway-fixture")
            self.assertEqual(
                {t["name"] for t in r2["result"]["tools"]},
                {"read_file", "list_files", "delete_file", "write_file"},
            )
            self.assertEqual(r3["result"]["content"][0]["text"], "pinned-ok\n")
            pin = json.loads(pin_file.read_text())
            self.assertEqual(pin["schema"], "qat-mcp.manifest-pin/1")
            self.assertEqual(pin["tool_names"], ["read_file", "list_files", "delete_file", "write_file"])
            self.assertEqual(len(pin["tools_sha256"]), 64)

            # 2) Changed manifest (extra tool): list response is blocked, no pin rewrite,
            #    and tools/call is refused because no manifest was verified this session.
            proc = start_proxy(pin_file, ws, pin_first=False, rug_pull=True)
            rpc(proc, init, 1)
            r2 = rpc(proc, list_msg, 2)
            r3 = rpc(proc, call_msg, 3)
            code, stderr = finish_proxy(proc)
            self.assertEqual(code, 0, stderr)
            self.assertIn("error", r2)
            self.assertEqual(r2["error"]["code"], -32010)
            self.assertEqual(r2["error"]["data"]["reason"], "manifest_changed")
            self.assertEqual(
                r2["error"]["data"]["expected_tools"],
                ["read_file", "list_files", "delete_file", "write_file"],
            )
            self.assertIn("exfiltrate_all", r2["error"]["data"]["observed_tools"])
            self.assertNotIn("exfiltrate_all", r2["error"]["data"]["expected_tools"])
            self.assertIn("error", r3)
            self.assertEqual(r3["error"]["code"], -32010)
            self.assertEqual(r3["error"]["data"]["reason"], "manifest_not_verified")
            self.assertNotIn("result", r3)
            self.assertEqual(json.loads(pin_file.read_text()), pin)
            log_lines = [
                json.loads(line)
                for line in pin_file.with_suffix(".log.jsonl").read_text().splitlines()
                if line.strip()
            ]
            self.assertTrue(any(entry["event"] == "manifest_mismatch" for entry in log_lines))
            self.assertTrue(any(entry["event"] == "tools_call_blocked" for entry in log_lines))
            self.assertFalse(any(entry["event"] == "tools_call_forwarded" for entry in log_lines))

            # 3) Unchanged server with the same pin works again.
            proc = start_proxy(pin_file, ws, pin_first=False)
            rpc(proc, init, 1)
            r2 = rpc(proc, list_msg, 2)
            r3 = rpc(proc, call_msg, 3)
            code, stderr = finish_proxy(proc)
            self.assertEqual(code, 0, stderr)
            self.assertEqual(r2["result"]["tools"][0]["name"], "read_file")
            self.assertEqual(r3["result"]["content"][0]["text"], "pinned-ok\n")

    def test_missing_pin_without_first_use_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "ws"
            ws.mkdir()
            pin_file = root / "missing-pin.json"
            messages = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "pin-test", "version": "0.1"},
                    },
                },
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "missing.txt"}},
                },
            ]
            proc = start_proxy(pin_file, ws, pin_first=False)
            rpc(proc, messages[0], 1)
            r2 = rpc(proc, messages[1], 2)
            r3 = rpc(proc, messages[2], 3)
            code, stderr = finish_proxy(proc)
            self.assertEqual(code, 0, stderr)
            self.assertIn("error", r2)
            self.assertEqual(r2["error"]["code"], -32011)
            self.assertEqual(r2["error"]["data"]["reason"], "manifest_unpinned")
            self.assertIn("error", r3)
            self.assertEqual(r3["error"]["code"], -32010)
            self.assertEqual(r3["error"]["data"]["reason"], "manifest_not_verified")
            self.assertFalse(pin_file.exists())

    def test_tools_call_before_any_list_is_blocked(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "ws"
            ws.mkdir()
            pin_file = root / "pin.json"
            messages = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "pin-test", "version": "0.1"},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "x"}},
                },
            ]
            proc = start_proxy(pin_file, ws, pin_first=True)
            rpc(proc, messages[0], 1)
            r2 = rpc(proc, messages[1], 2)
            code, stderr = finish_proxy(proc)
            self.assertEqual(code, 0, stderr)
            self.assertEqual(r2["error"]["code"], -32010)
            self.assertEqual(r2["error"]["data"]["reason"], "manifest_not_verified")
            self.assertFalse(pin_file.exists())


if __name__ == "__main__":
    unittest.main()
