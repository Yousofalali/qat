import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import post_seal_timestamp as post


class PostSealTimestampTests(unittest.TestCase):
    def test_offline_mode_builds_request_and_stays_honestly_unanchored(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            calls = []

            def fake(cmd):
                calls.append(cmd)
                if "request" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, json.dumps({"request_sha256": "a" * 64}), "")
                return subprocess.CompletedProcess(cmd, 0, json.dumps({"tree_size": 4}), "")

            with mock.patch.object(post, "run_qat", side_effect=fake), \
                 mock.patch.object(post, "post_tsa") as post_mock:
                rc = post.main([
                    "--qat-bin", "qat", "--proof", str(tmp / "sealed.qat-proof"),
                    "--out-dir", str(tmp / "out"), "--nonce", "42",
                ])
            self.assertEqual(rc, 0)
            status = json.loads((tmp / "out" / "timestamp-status.json").read_text())
            self.assertFalse(status["anchored"])
            self.assertFalse(status["verified"])
            self.assertEqual(status["reason"], "no_tsa_url")
            self.assertEqual(status["nonce"], "42")
            self.assertEqual(len(calls), 2)
            self.assertEqual([c[2] for c in calls], ["checkpoint", "request"])
            post_mock.assert_not_called()

    def test_live_post_verifies_and_only_then_marks_anchored(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cp = tmp / "checkpoint.json"
            cp.write_text("{}")
            root = tmp / "root.pem"
            root.write_text("pem")
            calls = []

            def fake(cmd):
                calls.append(cmd)
                if "request" in cmd:
                    Path(cmd[cmd.index("--out") + 1]).write_bytes(b"REQ")
                    return subprocess.CompletedProcess(cmd, 0, json.dumps({"request_sha256": "b" * 64}), "")
                if "verify-timestamp" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, json.dumps({"verified": True, "timestamp": {"verified": True}}), "")
                return subprocess.CompletedProcess(cmd, 1, "", "unexpected")

            with mock.patch.object(post, "run_qat", side_effect=fake), \
                 mock.patch.object(post, "post_tsa", return_value=(200, b"TSR-BYTES", None)) as post_mock:
                rc = post.main([
                    "--qat-bin", "qat", "--checkpoint", str(cp), "--out-dir", str(tmp / "out"),
                    "--tsa-url", "https://tsa.example/tsr", "--tsa-root", str(root),
                    "--nonce", "43", "--verify-now", "1000",
                ])
            self.assertEqual(rc, 0)
            status = json.loads((tmp / "out" / "timestamp-status.json").read_text())
            self.assertTrue(status["anchored"])
            self.assertTrue(status["verified"])
            self.assertIsNone(status["reason"])
            self.assertEqual((tmp / "out" / "response.tsr").read_bytes(), b"TSR-BYTES")
            verify_cmd = calls[-1]
            self.assertEqual(verify_cmd[2], "verify-timestamp")
            self.assertIn(str(root), verify_cmd)
            self.assertIn("1000", verify_cmd)
            post_mock.assert_called_once()

    def test_network_failure_and_verification_failure_stay_unanchored(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cp = tmp / "checkpoint.json"
            cp.write_text("{}")
            root = tmp / "root.pem"
            root.write_text("pem")

            def fake_req(cmd):
                if "request" in cmd:
                    Path(cmd[cmd.index("--out") + 1]).write_bytes(b"REQ")
                    return subprocess.CompletedProcess(cmd, 0, json.dumps({"request_sha256": "c" * 64}), "")
                return subprocess.CompletedProcess(cmd, 1, "", "verification failed")

            with mock.patch.object(post, "run_qat", side_effect=fake_req), \
                 mock.patch.object(post, "post_tsa", return_value=(0, b"", "network_error: URLError")):
                rc = post.main([
                    "--checkpoint", str(cp), "--out-dir", str(tmp / "out"),
                    "--tsa-url", "https://tsa.example/tsr", "--tsa-root", str(root),
                ])
            self.assertEqual(rc, 1)
            status = json.loads((tmp / "out" / "timestamp-status.json").read_text())
            self.assertFalse(status["anchored"])
            self.assertEqual(status["reason"], "tsa_request_failed")

            with mock.patch.object(post, "run_qat", side_effect=fake_req), \
                 mock.patch.object(post, "post_tsa", return_value=(200, b"TSR", None)):
                rc = post.main([
                    "--checkpoint", str(cp), "--out-dir", str(tmp / "out2"),
                    "--tsa-url", "https://tsa.example/tsr", "--tsa-root", str(root),
                ])
            self.assertEqual(rc, 1)
            status = json.loads((tmp / "out2" / "timestamp-status.json").read_text())
            self.assertFalse(status["anchored"])
            self.assertEqual(status["reason"], "timestamp_verification_failed")

    def test_requires_pinned_root_after_tsa_success_and_rejects_bad_url(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cp = tmp / "checkpoint.json"
            cp.write_text("{}")

            def fake_req(cmd):
                if "request" in cmd:
                    Path(cmd[cmd.index("--out") + 1]).write_bytes(b"REQ")
                return subprocess.CompletedProcess(cmd, 0, json.dumps({"request_sha256": "d" * 64}), "")

            with mock.patch.object(post, "run_qat", side_effect=fake_req), \
                 mock.patch.object(post, "post_tsa", return_value=(200, b"TSR", None)):
                rc = post.main([
                    "--checkpoint", str(cp), "--out-dir", str(tmp / "out"),
                    "--tsa-url", "https://tsa.example/tsr",
                ])
                self.assertEqual(rc, 2)
                status = json.loads((tmp / "out" / "timestamp-status.json").read_text())
                self.assertFalse(status["anchored"])
                self.assertEqual(status["reason"], "tsa_root_not_pinned")

                rc = post.main([
                    "--checkpoint", str(cp), "--out-dir", str(tmp / "out2"),
                    "--tsa-url", "file:///etc/passwd",
                ])
                self.assertEqual(rc, 2)

    def test_checkpoint_failure_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            with mock.patch.object(post, "run_qat", return_value=subprocess.CompletedProcess([], 1, "", "bad proof")):
                rc = post.main(["--proof", str(tmp / "bad.qat-proof"), "--out-dir", str(tmp / "out")])
            self.assertEqual(rc, 1)
            status = json.loads((tmp / "out" / "timestamp-status.json").read_text())
            self.assertFalse(status["anchored"])
            self.assertEqual(status["reason"], "checkpoint_failed")


if __name__ == "__main__":
    unittest.main()
