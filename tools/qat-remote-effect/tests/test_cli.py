from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SCRIPT = ROOT / "remote_effect.py"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from qat_remote_effect.mock_surface import MockRemoteSurface  # noqa: E402
from qat_remote_effect.transport import HttpTransport  # noqa: E402


def run_cli(*args, timeout=20):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *map(str, args)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout,
    )


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def write_request(self, name, obj):
        path = self.tmp / name
        path.write_text(json.dumps(obj), encoding="utf-8")
        return path

    def request(self, base_url, **overrides):
        req = {
            "base_url": base_url,
            "account_ref": "acct_cli",
            "tenant_ref": "tenant_cli",
            "target": {"namespace": "fixture", "key": "cli-item"},
            "payload": {"message": "from cli"},
        }
        req.update(overrides)
        return req

    def test_cli_subprocess_prepare_approve_dispatch_status(self):
        with MockRemoteSurface() as mock:
            state = self.tmp / "cli-state"
            req = self.write_request("request.json", self.request(mock.base_url))
            prep = run_cli("prepare", "--state-dir", state, "--request", req)
            self.assertEqual(prep.returncode, 0, prep.stderr)
            prep_json = json.loads(prep.stdout)
            self.assertTrue(prep_json["ok"])
            self.assertEqual(prep_json["status"], "prepared")
            action_id = prep_json["action_id"]
            self.assertEqual(len(prep_json["payload_digest"]), 64)
            self.assertEqual(len(prep_json["envelope_digest"]), 64)

            appr = run_cli(
                "approve",
                "--state-dir",
                state,
                "--action-id",
                action_id,
                "--ttl-seconds",
                "60",
            )
            self.assertEqual(appr.returncode, 0, appr.stderr)
            appr_json = json.loads(appr.stdout)
            approval_id = appr_json["approval_id"]
            self.assertEqual(appr_json["envelope_digest"], prep_json["envelope_digest"])

            disp = run_cli(
                "dispatch",
                "--state-dir",
                state,
                "--action-id",
                action_id,
                "--approval-id",
                approval_id,
                "--timeout",
                "2",
            )
            self.assertEqual(disp.returncode, 0, disp.stderr)
            disp_json = json.loads(disp.stdout)
            self.assertEqual(disp_json["outcome"], "done")
            self.assertEqual(disp_json["postcondition_result"], "satisfied")
            self.assertEqual(disp_json["label"], "effect_attributed")
            self.assertEqual(disp_json["freshness_basis"], "provider_echo")
            self.assertEqual(disp_json["status"], "done")
            self.assertEqual(disp_json["attempt"], 1)
            self.assertEqual(disp_json["idempotency_key"], prep_json["idempotency_key"])

            stat = run_cli(
                "status", "--state-dir", state, "--action-id", action_id
            )
            self.assertEqual(stat.returncode, 0, stat.stderr)
            stat_json = json.loads(stat.stdout)
            self.assertEqual(stat_json["status"], "done")
            self.assertEqual(stat_json["result"]["outcome"], "done")
            self.assertEqual(len(stat_json["approvals_consumed"]), 1)
            self.assertEqual(mock.post_count, 1)
            self.assertEqual(mock.effect_count, 1)
            self.assertEqual(mock.observer_count, 2)

    def test_cli_timeout_unknown_then_reconcile_and_blocked_dispatch(self):
        with MockRemoteSurface() as mock:
            mock.arm_fault("timeout_after_commit", delay=0.5)
            state = self.tmp / "cli-timeout-state"
            req = self.write_request("request.json", self.request(mock.base_url))
            prep = json.loads(
                run_cli("prepare", "--state-dir", state, "--request", req).stdout
            )
            action_id = prep["action_id"]
            approval_id = json.loads(
                run_cli("approve", "--state-dir", state, "--action-id", action_id).stdout
            )["approval_id"]

            disp = run_cli(
                "dispatch",
                "--state-dir",
                state,
                "--action-id",
                action_id,
                "--approval-id",
                approval_id,
                "--timeout",
                "0.12",
            )
            self.assertEqual(disp.returncode, 0, disp.stderr)
            disp_json = json.loads(disp.stdout)
            self.assertEqual(disp_json["outcome"], "unknown")
            self.assertEqual(disp_json["label"], "dispatch_timeout_unknown")
            self.assertEqual(disp_json["status"], "unknown_pending_reconcile")
            self.assertTrue(disp_json["needs_reconcile"])
            self.assertEqual(mock.post_count, 1)

            blocked = run_cli(
                "dispatch",
                "--state-dir",
                state,
                "--action-id",
                action_id,
                "--approval-id",
                approval_id,
            )
            self.assertEqual(blocked.returncode, 5)
            blocked_json = json.loads(blocked.stderr)
            self.assertEqual(blocked_json["error"], "reconcile_required")
            self.assertEqual(mock.post_count, 1)

            old_retry = run_cli(
                "retry",
                "--state-dir",
                state,
                "--action-id",
                action_id,
                "--approval-id",
                approval_id,
            )
            self.assertEqual(old_retry.returncode, 4)
            self.assertEqual(json.loads(old_retry.stderr)["reason"], "approval_already_consumed")

            rec = run_cli(
                "reconcile", "--state-dir", state, "--action-id", action_id
            )
            self.assertEqual(rec.returncode, 0, rec.stderr)
            rec_json = json.loads(rec.stdout)
            self.assertEqual(rec_json["outcome"], "done")
            self.assertEqual(rec_json["label"], "effect_attributed")
            self.assertEqual(rec_json["freshness_basis"], "provider_echo")
            self.assertEqual(mock.post_count, 1)
            self.assertEqual(mock.effect_count, 1)
            self.assertEqual(mock.lookup_count, 1)

    def test_cli_prepare_conflict_exit_code_and_digest_fields(self):
        state = self.tmp / "cli-conflict-state"
        key = "idem_cli_conflict_0001"
        base = {
            "base_url": "http://127.0.0.1:8765",
            "account_ref": "acct_cli",
            "tenant_ref": "tenant_cli",
            "target": {"namespace": "fixture", "key": "cli-item"},
        }
        req_a = self.write_request(
            "a.json",
            {**base, "action_id": "act_cli_conflict_a", "idempotency_key": key, "payload": {"v": 1}},
        )
        req_b = self.write_request(
            "b.json",
            {**base, "action_id": "act_cli_conflict_b", "idempotency_key": key, "payload": {"v": 2}},
        )
        first = run_cli("prepare", "--state-dir", state, "--request", req_a)
        self.assertEqual(first.returncode, 0, first.stderr)
        second = run_cli("prepare", "--state-dir", state, "--request", req_b)
        self.assertEqual(second.returncode, 3)
        error = json.loads(second.stderr)
        self.assertFalse(error["ok"])
        self.assertEqual(error["error"], "idempotency_key_payload_conflict")
        self.assertEqual(error["mismatched"], "payload_digest")
        self.assertNotEqual(
            error["stored_payload_digest"], error["received_payload_digest"]
        )

    def test_mock_server_cli_binds_loopback_and_serves_observer_get(self):
        bad = run_cli("mock-server", "--host", "0.0.0.0", "--port", "0")
        self.assertEqual(bad.returncode, 2)
        self.assertEqual(json.loads(bad.stderr)["error"], "invalid_request")

        port_file = self.tmp / "mock-port.txt"
        proc = subprocess.Popen(
            [
                sys.executable,
                str(SCRIPT),
                "mock-server",
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--port-file",
                str(port_file),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        try:
            deadline = time.time() + 6.0
            port = None
            while time.time() < deadline:
                if port_file.exists():
                    text = port_file.read_text(encoding="ascii").strip()
                    if text.isdigit():
                        port = int(text)
                        break
                if proc.poll() is not None:
                    break
                time.sleep(0.05)
            self.assertIsNotNone(port, f"mock server did not publish a port; stderr={proc.stderr.read() if proc.poll() is not None else ''}")
            transport = HttpTransport(f"http://127.0.0.1:{port}", timeout=1.0)
            response = transport.observe(
                "fixture",
                "cli-item",
                nonce="nonce_cli_mock",
                observation_id="obs_cli_mock",
            )
            self.assertEqual(response.status, 200)
            observation = response.json_or_none()
            self.assertEqual(observation["echoed_nonce"], "nonce_cli_mock")
            self.assertEqual(observation["observation_id"], "obs_cli_mock")
            self.assertFalse(observation["exists"])
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stderr is not None:
                proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
