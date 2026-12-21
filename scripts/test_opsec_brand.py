#!/usr/bin/env python3
"""Deterministic tests for the OPSEC / brand regression guard."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("check_opsec_brand", ROOT / "scripts" / "check_opsec_brand.py")
assert SPEC and SPEC.loader
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)


class OpsecBrandGuardTests(unittest.TestCase):
    def test_repo_is_clean(self) -> None:
        findings = guard.scan_repo(ROOT)
        self.assertEqual(findings, [], msg="\n".join(findings[:20]))

    def test_detector_flags_each_forbidden_class(self) -> None:
        samples = {
            "city": "From " + "Aq" + "aba, with proof.",
            "short-name": "Yousof " + "Al" + "malkawi",
            "short-name-alt": "Mel" + "kawi",
            "given-alt": "Yu" + "suf",
            "brand-typo": "STEADY" + "WORK",
            "preview-host": "demo." + "pages" + ".dev",
            "coord-lat": "29." + "532" + "N",
            "coord-lon": "35." + "006" + "E",
        }
        for name, text in samples.items():
            hits = guard.scan_text(text)
            self.assertTrue(hits, msg=f"expected a hit for {name}")
            self.assertEqual(hits[0][1], name)

    def test_clean_jordan_line_is_not_a_hit(self) -> None:
        self.assertEqual(guard.scan_text("Built in Jordan. STEADYWRK. Yousof Al-Ali Al-Malkawi."), [])

    def test_scan_file_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "note.txt"
            path.write_text("clean line\n", encoding="utf-8")
            self.assertEqual(guard.scan_text(path.read_text(encoding="utf-8")), [])


if __name__ == "__main__":
    unittest.main()
