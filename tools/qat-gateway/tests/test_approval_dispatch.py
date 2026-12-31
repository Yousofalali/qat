import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import approval_dispatch as gw


class GatewayTests(unittest.TestCase):
    def args(self, tmp: Path):
        return ["--qat-bin", "qat", "--registry", "r.json", "--envelope", "e.json", "--assertion", "a.json",
                "--audience", "gate.example", "--rp-id", "gate.example", "--origin", "https://gate.example",
                "--require-role", "payments-approver", "--state-dir", str(tmp / "state"),
                "--workspace", str(tmp / "ws"), "--out-dir", str(tmp / "out"), "--update-registry", "--", "echo", "hi"]

    def test_happy_path_hashes_consumed_evidence_and_requires_exact_binding(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            calls = []
            record = {"single_use_id": "ec-12345678", "approver_id": "ops:approver", "single_use_consumed": True}

            def fake(cmd):
                calls.append(cmd)
                if "approve" in cmd:
                    out = Path(cmd[cmd.index("--receipt-out") + 1])
                    out.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
                    return subprocess.CompletedProcess(cmd, 0, "{}", "")
                return subprocess.CompletedProcess(cmd, 0, "{}", "")

            with mock.patch.object(gw, "run_qat", side_effect=fake):
                self.assertEqual(gw.main(self.args(tmp)), 0)
            self.assertEqual([c[1] for c in calls], ["approve", "aegis", "aegis"])
            digest = hashlib.sha256((tmp / "out" / "approval-evidence.json").read_bytes()).hexdigest()
            run = calls[1]
            self.assertEqual(run[run.index("--auth-kind") + 1], "approval-evidence")
            self.assertEqual(run[run.index("--auth-digest") + 1], digest)
            self.assertEqual(run[run.index("--auth-action-id") + 1], "ec-12345678")
            self.assertEqual(run[-2:], ["echo", "hi"])
            verify = calls[2]
            self.assertEqual(verify[verify.index("--expect-auth-kind") + 1], "approval-evidence")
            self.assertEqual(verify[verify.index("--expect-auth-digest") + 1], digest)

    def test_rejected_approval_never_invokes_aegis_or_command(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            calls = []

            def fake(cmd):
                calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 1, "", "approval rejected")

            with mock.patch.object(gw, "run_qat", side_effect=fake):
                self.assertEqual(gw.main(self.args(tmp)), 1)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][1], "approve")

    def test_unconsumed_or_malformed_evidence_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            calls = []

            def fake(cmd):
                calls.append(cmd)
                if "approve" in cmd:
                    out = Path(cmd[cmd.index("--receipt-out") + 1])
                    out.write_text(json.dumps({"single_use_id": "ec-12345678", "approver_id": "ops:a", "single_use_consumed": False}))
                    return subprocess.CompletedProcess(cmd, 0, "{}", "")
                return subprocess.CompletedProcess(cmd, 0, "{}", "")

            with mock.patch.object(gw, "run_qat", side_effect=fake):
                self.assertEqual(gw.main(self.args(tmp)), 1)
            self.assertEqual(len(calls), 1)

    def test_missing_command_is_usage_error(self):
        self.assertEqual(gw.main(["--registry", "r", "--envelope", "e", "--assertion", "a", "--audience", "x", "--rp-id", "x", "--origin", "x", "--state-dir", "s", "--workspace", "w", "--out-dir", "o"]), 2)


if __name__ == "__main__":
    unittest.main()
