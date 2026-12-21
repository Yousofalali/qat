"""Contract tests for the Shield receipt verifier and sample bundle."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERIFIER = ROOT / "docs" / "compliance" / "verify_receipts.py"
SAMPLE = ROOT / "docs" / "compliance" / "sample-receipt-bundle.json"


def run_verifier(path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(VERIFIER), str(path)],
        check=False,
        capture_output=True,
        text=True,
    )


def test_sample_bundle_verifies() -> None:
    result = run_verifier(SAMPLE)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.splitlines()[0] == "PASS"


def test_one_byte_tamper_fails_at_receipt_2(tmp_path: Path) -> None:
    bundle = json.loads(SAMPLE.read_text(encoding="utf-8"))
    reason = bundle["receipts"][1]["reason"]
    bundle["receipts"][1]["reason"] = reason[:-1] + ("X" if reason[-1] != "X" else "Y")
    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    result = run_verifier(tampered)
    assert result.returncode == 1
    assert result.stdout.splitlines()[0] == "FAIL — hash mismatch at receipt #2"
