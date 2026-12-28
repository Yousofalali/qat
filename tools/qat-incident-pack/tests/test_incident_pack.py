"""Tests for the QAT Incident Pack builder + offline verifier."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
TOOL_DIR = HERE.parents[1]
REPO_ROOT = HERE.parents[3]
sys.path.insert(0, str(TOOL_DIR))
sys.path.insert(0, str(REPO_ROOT / "tools" / "qat-policy-mutation"))

import build_pack  # noqa: E402
import policy_mutation as pm  # noqa: E402

STAMP = "2026-12-28T18:30:00Z"


def run_verify(pack: Path) -> tuple[int, dict]:
    proc = subprocess.run(
        [sys.executable, "-B", str(pack / "verify" / "verify_pack.py"), str(pack)],
        capture_output=True, text=True, timeout=120,
    )
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:  # pragma: no cover
        raise AssertionError(f"verifier did not emit JSON: {proc.stdout[:400]} {proc.stderr[:400]}") from exc
    return proc.returncode, report


def rehash_manifest(pack: Path, rel: str) -> None:
    manifest_path = pack / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    target = pack / rel
    for entry in manifest["files"]:
        if entry["path"] == rel:
            entry["sha256"] = hashlib.sha256(target.read_bytes()).hexdigest()
            entry["bytes"] = target.stat().st_size
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def mutation_body_digest(obj: dict) -> str:
    body = dict(obj)
    body.pop("report_digest", None)
    return "sha256:" + hashlib.sha256(pm.canonical_json(body, allow_floats=True).encode("utf-8")).hexdigest()


def coverage_body_digest(obj: dict) -> str:
    body = dict(obj)
    body.pop("report_digest", None)
    return "sha256:" + hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


class IncidentPackTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.pack = self.tmp / "pack"
        self.result = build_pack.build_pack(self.pack, REPO_ROOT, generated_at=STAMP)

    def tearDown(self):
        self._td.cleanup()

    def test_build_produces_self_verifying_pack(self):
        self.assertTrue(self.result["ok"])
        self.assertEqual(self.result["checks"], "21/21")
        self.assertEqual(self.result["pack_digest"], self.result["manifest_sha256"])
        code, report = run_verify(self.pack)
        self.assertEqual(code, 0, report.get("issues"))
        self.assertTrue(report["valid"])
        self.assertEqual(report["checks_passed"], report["checks_total"])
        self.assertEqual(report["failed_checks"], [])
        self.assertEqual(report["pack_digest"], self.result["manifest_sha256"])
        stored = json.loads((self.pack / "verification-report.json").read_text(encoding="utf-8"))
        self.assertTrue(stored["valid"])
        # verification-report.json exists but is not part of the manifest
        manifest = json.loads((self.pack / "manifest.json").read_text(encoding="utf-8"))
        listed = {entry["path"] for entry in manifest["files"]}
        self.assertNotIn("verification-report.json", listed)
        self.assertIn("evidence/aegis-allowed.json", listed)
        self.assertIn("evidence/tpm-attestation.json", listed)
        self.assertIn("verify/verify_pack.py", listed)
        self.assertEqual(manifest["file_count"], len(manifest["files"]))

    def test_build_is_deterministic_for_fixed_timestamp(self):
        second = self.tmp / "pack2"
        result2 = build_pack.build_pack(second, REPO_ROOT, generated_at=STAMP)
        self.assertEqual(result2["manifest_sha256"], self.result["manifest_sha256"])
        self.assertEqual(result2["verification_report_digest"], self.result["verification_report_digest"])

    def test_tampered_evidence_file_without_manifest_update_is_caught(self):
        target = self.pack / "evidence" / "aegis-allowed.json"
        target.write_bytes(target.read_bytes() + b"\n")
        code, report = run_verify(self.pack)
        self.assertEqual(code, 1)
        self.assertFalse(report["valid"])
        self.assertIn("manifest.files_hashed", report["failed_checks"])
        self.assertIn("tpm.input_digest", report["failed_checks"])
        self.assertIn("tpm.signature", report["failed_checks"])
        checks = {c["id"]: c["ok"] for c in report["checks"]}
        self.assertTrue(checks["manifest.no_unexpected_files"])

    def test_flipped_decision_with_rehashed_manifest_is_caught(self):
        rel = "evidence/aegis-allowed.json"
        bundle = json.loads((self.pack / rel).read_text(encoding="utf-8"))
        bundle["receipt"]["decision"] = {"outcome": "block", "reasons": ["write_not_allowed"]}
        (self.pack / rel).write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        rehash_manifest(self.pack, rel)
        code, report = run_verify(self.pack)
        self.assertEqual(code, 1)
        self.assertIn("aegis.allowed.decision", report["failed_checks"])
        # manifest now matches (attacker rewrote it), so that check must pass
        checks = {c["id"]: c["ok"] for c in report["checks"]}
        self.assertTrue(checks["manifest.files_hashed"])
        self.assertFalse(checks["tpm.signature"])

    def test_flipped_effect_root_with_rehashed_manifest_is_caught(self):
        rel = "evidence/aegis-allowed.json"
        bundle = json.loads((self.pack / rel).read_text(encoding="utf-8"))
        bundle["receipt"]["effect_root"] = "0" * 64
        (self.pack / rel).write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        rehash_manifest(self.pack, rel)
        code, report = run_verify(self.pack)
        self.assertEqual(code, 1)
        self.assertIn("aegis.allowed.effect_root", report["failed_checks"])
        self.assertNotIn("aegis.allowed.decision", report["failed_checks"])

    def test_tampered_tpm_signature_with_rehashed_manifest_is_caught(self):
        rel = "evidence/tpm-attestation.json"
        att = json.loads((self.pack / rel).read_text(encoding="utf-8"))
        sig = att["signature_b64"]
        flipped = sig[:50] + ("A" if sig[50] != "A" else "B") + sig[51:]
        att["signature_b64"] = flipped
        (self.pack / rel).write_text(json.dumps(att, indent=2), encoding="utf-8")
        rehash_manifest(self.pack, rel)
        code, report = run_verify(self.pack)
        self.assertEqual(code, 1)
        self.assertIn("tpm.signature", report["failed_checks"])
        self.assertNotIn("tpm.input_digest", report["failed_checks"])
        self.assertNotIn("aegis.allowed.decision", report["failed_checks"])

    def test_tampered_per_effect_verdict_with_rehashed_manifest_and_effect_root_is_caught(self):
        rel = "evidence/aegis-blocked.json"
        bundle = json.loads((self.pack / rel).read_text(encoding="utf-8"))
        receipt = bundle["receipt"]
        # Flip the recorded per-effect verdict to contradict the policy while keeping
        # aggregate outcome/reasons and recomputing the effect root so only the new
        # per-effect check can catch it.
        receipt["effects"][0]["allowed"] = True
        receipt["effects"][0]["reasons"] = []
        receipt["effect_root"] = hashlib.sha256(
            ("qat-aegis/effects/v1\n" + pm.canonical_json(receipt["effects"])).encode("utf-8")
        ).hexdigest()
        (self.pack / rel).write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        rehash_manifest(self.pack, rel)
        code, report = run_verify(self.pack)
        self.assertEqual(code, 1)
        self.assertIn("aegis.blocked.effect_verdicts", report["failed_checks"])
        checks = {c["id"]: c["ok"] for c in report["checks"]}
        self.assertTrue(checks["aegis.blocked.decision"])
        self.assertTrue(checks["aegis.blocked.effect_root"])

    def test_tampered_policy_mutation_report_with_rehashed_manifest_is_caught(self):
        rel = "evidence/policy-mutation-report.json"
        report_obj = json.loads((self.pack / rel).read_text(encoding="utf-8"))
        report_obj["summary"]["decision_mutation_score"] = 0.99
        (self.pack / rel).write_text(json.dumps(report_obj, indent=2), encoding="utf-8")
        rehash_manifest(self.pack, rel)
        code, report = run_verify(self.pack)
        self.assertEqual(code, 1)
        self.assertIn("mutation.report_digest", report["failed_checks"])
        # If the attacker also recomputes the report's own digest over the tampered body,
        # deterministic regeneration from the policy + transactions still catches it.
        report_obj["report_digest"] = mutation_body_digest(report_obj)
        (self.pack / rel).write_text(json.dumps(report_obj, indent=2), encoding="utf-8")
        rehash_manifest(self.pack, rel)
        code, report = run_verify(self.pack)
        self.assertEqual(code, 1)
        self.assertIn("mutation.recomputed", report["failed_checks"])

    def test_tampered_coverage_report_and_inputs_are_caught(self):
        rel = "evidence/coverage-report.json"
        cov_report = json.loads((self.pack / rel).read_text(encoding="utf-8"))
        cov_report["claimed_complete_accepted"] = False
        (self.pack / rel).write_text(json.dumps(cov_report, indent=2), encoding="utf-8")
        rehash_manifest(self.pack, rel)
        code, report = run_verify(self.pack)
        self.assertEqual(code, 1)
        self.assertIn("coverage.report_digest", report["failed_checks"])
        checks = {c["id"]: c["ok"] for c in report["checks"]}
        self.assertTrue(checks["coverage.recomputed"])
        # If the attacker recomputes the report digest as well, re-running the coverage
        # verifier over the bundled inputs still disagrees with the stored digest.
        cov_report["report_digest"] = coverage_body_digest(cov_report)
        (self.pack / rel).write_text(json.dumps(cov_report, indent=2), encoding="utf-8")
        rehash_manifest(self.pack, rel)
        code, report = run_verify(self.pack)
        self.assertEqual(code, 1)
        self.assertIn("coverage.recomputed", report["failed_checks"])

    def test_tampered_coverage_input_with_rehashed_manifest_is_caught_by_recompute(self):
        rel = "inputs/coverage-terminals.json"
        terms = json.loads((self.pack / rel).read_text(encoding="utf-8"))
        terms[2]["outcome"] = "done"  # gate says done, but target records lack act-03 -> fresh report invalid
        (self.pack / rel).write_text(json.dumps(terms, indent=2), encoding="utf-8")
        rehash_manifest(self.pack, rel)
        code, report = run_verify(self.pack)
        self.assertEqual(code, 1)
        checks = {c["id"]: c["ok"] for c in report["checks"]}
        self.assertTrue(checks["manifest.files_hashed"])
        self.assertTrue(checks["coverage.report_digest"])  # stored report itself untouched and self-consistent
        self.assertFalse(checks["coverage.recomputed"])

    def test_unlisted_file_is_flagged(self):
        (self.pack / "evidence" / "extra.txt").write_text("surprise", encoding="utf-8")
        code, report = run_verify(self.pack)
        self.assertEqual(code, 1)
        self.assertIn("manifest.no_unexpected_files", report["failed_checks"])

    def test_missing_listed_file_is_flagged(self):
        (self.pack / "evidence" / "aegis-blocked.json").unlink()
        code, report = run_verify(self.pack)
        self.assertEqual(code, 1)
        self.assertIn("manifest.files_hashed", report["failed_checks"])
        self.assertIn("json.evidence/aegis-blocked.json", report["failed_checks"])

    def test_nonempty_output_requires_force(self):
        with self.assertRaises(FileExistsError):
            build_pack.build_pack(self.pack, REPO_ROOT, generated_at=STAMP)
        rebuilt = build_pack.build_pack(self.pack, REPO_ROOT, generated_at=STAMP, force=True)
        self.assertEqual(rebuilt["manifest_sha256"], self.result["manifest_sha256"])

    def test_cli_build_outputs_json(self):
        cli_out = self.tmp / "cli-pack"
        proc = subprocess.run(
            [sys.executable, str(TOOL_DIR / "build_pack.py"), "--out", str(cli_out), "--generated-at", STAMP],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["checks"], "21/21")
        self.assertEqual(payload["manifest_sha256"], self.result["manifest_sha256"])

    def test_null_required_documents_with_rehashed_manifest_are_rejected(self):
        rel = "evidence/coverage-report.json"
        (self.pack / rel).write_text("null\n", encoding="utf-8")
        rehash_manifest(self.pack, rel)
        code, report = run_verify(self.pack)
        self.assertEqual(code, 1)
        self.assertIn("coverage.report_digest", report["failed_checks"])
        # mutation report and TPM sidecar likewise cannot be skipped by replacing them with null
        for rel, expected in (
            ("evidence/policy-mutation-report.json", "mutation.report_digest"),
            ("evidence/tpm-attestation.json", "tpm.schema_and_limits"),
            ("evidence/aegis-allowed.json", "aegis.allowed.shape"),
            ("cover.json", "cover.schema_and_scope"),
        ):
            (self.pack / rel).write_text("null\n", encoding="utf-8")
            rehash_manifest(self.pack, rel)
            code, report = run_verify(self.pack)
            self.assertEqual(code, 1, rel)
            self.assertIn(expected, report["failed_checks"], rel)

    def test_null_manifest_is_rejected(self):
        (self.pack / "manifest.json").write_text("null\n", encoding="utf-8")
        code, report = run_verify(self.pack)
        self.assertEqual(code, 1)
        self.assertIn("manifest.schema", report["failed_checks"])
        self.assertFalse(report["valid"])


if __name__ == "__main__":
    unittest.main()
