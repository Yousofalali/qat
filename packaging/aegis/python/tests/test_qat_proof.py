"""Tests for the qat-proof distribution package.

Run from a checkout (with the package importable, e.g. installed from the built
wheel or with PYTHONPATH=packaging/aegis/python/src):

  QAT_BIN=<path-to-qat> python -m unittest discover -s packaging/aegis/python/tests -v

Integration tests skip when no qat binary is found, unless
QAT_REQUIRE_INTEGRATION=1 is set (CI does this). The demo test is additionally
gated on QAT_TEST_DEMO=1 because a blocked demo transaction needs OS
confinement on the host; the Windows release-asset job exercises it via
scripts/verify-release.ps1.
"""
from __future__ import annotations

import importlib.metadata
import json
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import qat_proof
import qat_proof.cli
from qat_proof import AegisClient, QatAegisError, find_qat, verify_proof

REPO_ROOT = Path(
    os.environ.get("QAT_REPO_ROOT") or Path(__file__).resolve().parents[4]
).resolve()
ALLOWED = REPO_ROOT / "examples" / "aegis-demo" / "allowed.aegis.json"
BLOCKED = REPO_ROOT / "examples" / "aegis-demo" / "blocked.aegis.json"
TAMPERED = REPO_ROOT / "docs" / "wasm" / "sample-tampered.aegis.json"
ALLOWED_PROOF = REPO_ROOT / "examples" / "aegis-demo" / "allowed.qat-proof"
ZERO_KEY = "0" * 64


def _run_cli(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "qat_proof", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=240,
        env=env,
        check=False,
    )


class PackageSurfaceTests(unittest.TestCase):
    def test_exports(self) -> None:
        for name in ("AegisClient", "QatAegisError", "find_qat", "verify", "compose", "demo", "verify_proof"):
            self.assertTrue(hasattr(qat_proof, name), name)
        self.assertTrue(callable(qat_proof.cli.main))

    def test_version_is_semver(self) -> None:
        parts = qat_proof.__version__.split(".")
        self.assertEqual(len(parts), 3, qat_proof.__version__)
        self.assertTrue(all(part.isdigit() for part in parts), qat_proof.__version__)

    def test_version_matches_installed_metadata(self) -> None:
        try:
            installed = importlib.metadata.version("qat-proof")
        except importlib.metadata.PackageNotFoundError:
            self.skipTest("qat-proof is not installed in this interpreter")
        self.assertEqual(installed, qat_proof.__version__)

    def test_find_qat_prefers_qat_bin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / ("qat.exe" if os.name == "nt" else "qat")
            fake.write_bytes(b"not-a-real-binary")
            with unittest.mock.patch.dict(os.environ, {"QAT_BIN": str(fake)}):
                self.assertEqual(find_qat(), str(fake))
            with unittest.mock.patch.dict(os.environ, {"QAT_BIN": str(Path(tmp) / "missing")}):
                with self.assertRaises(QatAegisError):
                    find_qat()

    def test_vendored_sdk_snapshot_is_synced(self) -> None:
        sync_path = Path(qat_proof.__file__).resolve().parent / "_sdk" / "SYNC.json"
        if not sync_path.is_file():
            self.skipTest("SYNC.json not present in this installation")
        record = json.loads(sync_path.read_text(encoding="utf-8"))
        source = REPO_ROOT / record["source"]
        if not source.is_file():
            self.skipTest(f"source SDK not available at {source}")
        vendored = Path(qat_proof.__file__).resolve().parent / "_sdk" / "qat_aegis.py"
        body = vendored.read_bytes().split(b"\n", int(record["header_lines"]))[int(record["header_lines"])]
        self.assertEqual(body, source.read_bytes())
        self.assertEqual(record["vendored_body_sha256"], record["source_sha256"])

    def test_cli_help_and_version(self) -> None:
        version = _run_cli("--version")
        self.assertEqual(version.returncode, 0, version.stderr)
        self.assertEqual(version.stdout.strip(), f"qat-proof {qat_proof.__version__}")
        help_result = _run_cli("--help")
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        for command in ("verify", "compose", "proof", "demo", "doctor"):
            self.assertIn(command, help_result.stdout)

    def test_cli_reports_missing_qat(self) -> None:
        env = dict(os.environ)
        env["QAT_BIN"] = str(Path(tempfile.gettempdir()) / "definitely-missing-qat-binary")
        proc = _run_cli("verify", str(ALLOWED), env=env)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("QAT_BIN", proc.stderr)


def _qat_for_tests() -> str | None:
    try:
        return find_qat()
    except QatAegisError as exc:
        if os.environ.get("QAT_REQUIRE_INTEGRATION") == "1":
            raise AssertionError(f"QAT_REQUIRE_INTEGRATION=1 but no qat binary was found: {exc}")
        return None


class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        qat = _qat_for_tests()
        if qat is None:
            raise unittest.SkipTest("qat binary not found; set QAT_BIN")
        cls.qat = qat
        cls._old_qat_bin = os.environ.get("QAT_BIN")
        os.environ["QAT_BIN"] = qat

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._old_qat_bin is None:
            os.environ.pop("QAT_BIN", None)
        else:
            os.environ["QAT_BIN"] = cls._old_qat_bin

    def test_verify_allowed(self) -> None:
        report = AegisClient().verify(ALLOWED)
        self.assertTrue(report["valid"])
        self.assertEqual(report["schema"], "qat-aegis-verify-report/1")
        self.assertGreaterEqual(len(report["checks"]), 1)

    def test_verify_blocked_bundle_is_valid_evidence(self) -> None:
        report = AegisClient().verify(BLOCKED)
        self.assertTrue(report["valid"])
        commit = next(c for c in report["checks"] if c["id"] == "commit-consistency")
        self.assertIn("RolledBack", commit["detail"])

    def test_verify_tampered_bundle_fails_closed(self) -> None:
        report = AegisClient().verify(TAMPERED)
        self.assertFalse(report["valid"])
        failed = {c["id"] for c in report["checks"] if not c["ok"]}
        self.assertIn("receipt-id", failed)

    def test_compose_allowed_pair(self) -> None:
        report = AegisClient().compose([ALLOWED, ALLOWED])
        self.assertEqual(report["decision"]["outcome"], "allow")
        self.assertEqual(report["aggregate"]["counted_transactions"], 2)
        self.assertIn("docs/new.md", report["aggregate"]["duplicate_paths"])

    def test_compose_tampered_input_blocks(self) -> None:
        report = AegisClient().compose([TAMPERED])
        self.assertEqual(report["decision"]["outcome"], "block")
        self.assertIn("input_bundle_invalid", report["decision"]["reasons"])

    def test_verify_proof_allowed_and_wrong_key(self) -> None:
        accepted = verify_proof(ALLOWED_PROOF)
        self.assertTrue(accepted["ok"])
        self.assertTrue(accepted.get("ledger_public_key"))
        rejected = verify_proof(ALLOWED_PROOF, ZERO_KEY)
        self.assertFalse(rejected["ok"])
        self.assertIn("pinned public key", rejected.get("error", ""))

    def test_cli_verify_exit_codes(self) -> None:
        allowed = _run_cli("verify", str(ALLOWED))
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        self.assertTrue(json.loads(allowed.stdout)["valid"])
        tampered = _run_cli("verify", str(TAMPERED))
        self.assertEqual(tampered.returncode, 1, tampered.stderr)
        self.assertFalse(json.loads(tampered.stdout)["valid"])

    def test_cli_compose_exit_codes(self) -> None:
        allowed = _run_cli("compose", str(ALLOWED), str(ALLOWED))
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        self.assertEqual(json.loads(allowed.stdout)["decision"]["outcome"], "allow")
        blocked = _run_cli("compose", str(TAMPERED))
        self.assertEqual(blocked.returncode, 2, blocked.stderr)
        self.assertEqual(json.loads(blocked.stdout)["decision"]["outcome"], "block")

    def test_cli_proof_exit_codes(self) -> None:
        accepted = _run_cli("proof", str(ALLOWED_PROOF))
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertTrue(json.loads(accepted.stdout)["ok"])
        rejected = _run_cli("proof", str(ALLOWED_PROOF), "--public-key", ZERO_KEY)
        self.assertEqual(rejected.returncode, 1, rejected.stderr)
        self.assertFalse(json.loads(rejected.stdout)["ok"])

    def test_cli_report_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "reports" / "allowed.json"
            proc = _run_cli("verify", str(ALLOWED), "--report-out", str(out))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8")), json.loads(proc.stdout))

    def test_cli_doctor(self) -> None:
        proc = _run_cli("doctor")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])
        self.assertTrue(report["aegis_supported"])
        self.assertTrue(report["version"].startswith("qat "))

    def test_cli_demo(self) -> None:
        if os.environ.get("QAT_TEST_DEMO") != "1":
            self.skipTest("set QAT_TEST_DEMO=1 to run the OS-confinement-dependent demo")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "demo-out"
            proc = _run_cli("demo", "--out", str(out))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report.get("ok"))
            self.assertTrue((out / "allowed.aegis.json").is_file())
            self.assertTrue((out / "blocked.aegis.json").is_file())


if __name__ == "__main__":
    unittest.main()
