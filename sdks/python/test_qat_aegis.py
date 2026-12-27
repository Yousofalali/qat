"""Smoke tests for the thin Python client (requires a built qat binary)."""
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from qat_aegis import AegisClient, find_qat, QatAegisError  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
ALLOWED = ROOT / "examples" / "aegis-demo" / "allowed.aegis.json"
BLOCKED = ROOT / "examples" / "aegis-demo" / "blocked.aegis.json"
TAMPERED = ROOT / "docs" / "wasm" / "sample-tampered.aegis.json"


class AegisClientTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = AegisClient()

    def test_binary_exists(self):
        self.assertTrue(Path(find_qat()).exists())

    def test_verify_allowed(self):
        report = self.client.verify(ALLOWED)
        self.assertTrue(report["valid"])
        self.assertGreaterEqual(len(report["checks"]), 14)

    def test_verify_blocked(self):
        report = self.client.verify(BLOCKED)
        self.assertTrue(report["valid"])
        self.assertGreaterEqual(len(report["checks"]), 14)
        commit = next(c for c in report["checks"] if c["id"] == "commit-consistency")
        self.assertIn("RolledBack", commit["detail"])

    def test_tampered_is_invalid_and_names_checks(self):
        report = self.client.verify(TAMPERED)
        self.assertFalse(report["valid"])
        failed = {c["id"] for c in report["checks"] if not c["ok"]}
        self.assertIn("receipt-id", failed)

    def test_compose_two_committed(self):
        report = self.client.compose([ALLOWED, ALLOWED])
        self.assertEqual(report["decision"]["outcome"], "allow")
        self.assertEqual(report["aggregate"]["counted_transactions"], 2)
        self.assertEqual(report["aggregate"]["total_files_changed"], 4)
        self.assertEqual(report["aggregate"]["total_bytes_changed"], 156)
        self.assertEqual(report["aggregate"]["duplicate_paths"], ["docs/new.md", "src/lib.rs"])

    def test_invalid_bundle_rejected_for_composition(self):
        report = self.client.compose([TAMPERED])
        self.assertEqual(report["decision"]["outcome"], "block")
        self.assertIn("input_bundle_invalid", report["decision"]["reasons"])

    def test_missing_file_raises(self):
        with self.assertRaises(QatAegisError):
            self.client.verify(ROOT / "does-not-exist.aegis.json")


if __name__ == "__main__":
    unittest.main()
