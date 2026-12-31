"""Tests for the QAT run coverage / completeness verifier."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
TOOL_DIR = HERE.parents[1]
sys.path.insert(0, str(TOOL_DIR))

import coverage as cov  # noqa: E402


def intents(n: int = 3):
    return [
        {"seq": i, "intent_id": f"intent-{i}", "action_id": f"act-{i}"}
        for i in range(1, n + 1)
    ]


def terminals(outcomes=("done", "done", "refused")):
    return [
        {"seq": i, "intent_id": f"intent-{i}", "action_id": f"act-{i}", "outcome": outcome}
        for i, outcome in enumerate(outcomes, start=1)
    ]


def coverage(**overrides):
    base = {
        "run_id": "run-test-1",
        "claimed_complete": True,
        "surfaces_observed": ["files"],
        "surfaces_unobserved": [],
    }
    base.update(overrides)
    return base


def codes(report, severity=None):
    return [i["code"] for i in report["issues"] if severity is None or i["severity"] == severity]


class CoverageTests(unittest.TestCase):
    def verify(self, **kwargs):
        args = dict(gate_log=intents(), terminals=terminals(), coverage=coverage())
        args.update(kwargs)
        return cov.verify_run_coverage(**args)

    def test_closed_run_with_declared_scope_is_valid_and_complete(self):
        report = self.verify()
        self.assertEqual(report["schema"], "qat-run-coverage.report/1")
        self.assertTrue(report["valid"])
        self.assertTrue(report["claimed_complete"])
        self.assertTrue(report["claimed_complete_accepted"])
        self.assertTrue(report["complete_within_declared_scope"])
        self.assertEqual(report["intent_count"], 3)
        self.assertEqual(report["terminal_count"], 3)
        self.assertEqual(report["outcome_counts"], {"done": 2, "refused": 1, "failed": 0, "unknown": 0})
        self.assertEqual(report["highest_seq"], 3)
        self.assertEqual(report["counts"], {"errors": 0, "warnings": 0})
        self.assertTrue(report["report_digest"].startswith("sha256:"))
        body = dict(report)
        digest = body.pop("report_digest")
        import hashlib

        self.assertEqual(digest, "sha256:" + hashlib.sha256(cov._canonical_json(body).encode()).hexdigest())

    def test_dropped_intent_creates_seq_gap_and_kills_complete_claim(self):
        dropped = [intents()[0], intents()[2]]  # seq 1 and 3, seq 2 missing
        report = self.verify(gate_log=dropped, terminals=[terminals()[0], terminals()[2]])
        self.assertFalse(report["valid"])
        self.assertIn("coverage.seq_gap", codes(report))
        self.assertEqual(report["seq_gaps"], [2])
        self.assertFalse(report["claimed_complete_accepted"])
        self.assertIn("coverage.claimed_complete_unclosed", codes(report))

    def test_truncated_tail_is_detected_from_declared_count(self):
        report = self.verify(coverage=coverage(declared_count=4))
        self.assertFalse(report["valid"])
        self.assertIn("coverage.truncated_tail", codes(report))
        self.assertIn("coverage.declared_count_mismatch", codes(report))
        self.assertEqual(report["seq_gaps"], [4])

    def test_declared_count_matching_highest_seq_is_accepted(self):
        report = self.verify(coverage=coverage(declared_count=3))
        self.assertTrue(report["valid"])
        self.assertEqual(report["seq_gaps"], [])

    def test_duplicate_seq_and_out_of_order_log_are_rejected(self):
        dup = intents()
        dup.append({"seq": 2, "intent_id": "intent-dup", "action_id": "act-dup"})
        report = self.verify(gate_log=dup)
        self.assertIn("coverage.seq_duplicate", codes(report))
        self.assertFalse(report["valid"])
        shuffled = [intents()[1], intents()[0], intents()[2]]
        report = self.verify(gate_log=shuffled)
        self.assertIn("coverage.seq_order", codes(report))

    def test_seq_must_start_at_one(self):
        shifted = [dict(i, seq=i["seq"] + 1) for i in intents()]
        terms = [dict(t, seq=t["seq"] + 1) for t in terminals()]
        report = self.verify(gate_log=shifted, terminals=terms)
        self.assertIn("coverage.seq_gap", codes(report))
        self.assertEqual(report["seq_gaps"], [1])

    def test_huge_seq_is_bounded_and_never_overflows(self):
        huge = 10**30
        gate = [{"seq": huge, "intent_id": "intent-huge", "action_id": "act-huge"}]
        terms = [{"seq": huge, "intent_id": "intent-huge", "action_id": "act-huge", "outcome": "done"}]
        report = self.verify(gate_log=gate, terminals=terms, coverage=coverage(claimed_complete=False))
        self.assertFalse(report["valid"])
        self.assertIn("coverage.seq_gap", codes(report))
        self.assertEqual(report["seq_gap_count"], huge - 1)
        self.assertLessEqual(len(report["seq_gaps"]), cov.MAX_ENUMERATED_GAPS)
        self.assertEqual(report["seq_gaps"][0], 1)
        # huge declared_count with a small log must not try to enumerate the tail either
        report = self.verify(coverage=coverage(declared_count=10**30))
        self.assertFalse(report["valid"])
        self.assertIn("coverage.truncated_tail", codes(report))
        self.assertLessEqual(len(report["seq_gaps"]), cov.MAX_ENUMERATED_GAPS)
        self.assertGreater(report["seq_gap_count"], 10**29)

    def test_missing_terminal_is_warning_when_not_claiming_complete_and_error_when_claiming(self):
        open_run = self.verify(terminals=terminals()[:2], coverage=coverage(claimed_complete=False))
        self.assertTrue(open_run["valid"])
        self.assertEqual(open_run["missing_terminal_seqs"], [3])
        self.assertFalse(open_run["complete_within_declared_scope"])
        self.assertEqual(codes(open_run, "warning").count("coverage.missing_terminal"), 1)
        closed_claim = self.verify(terminals=terminals()[:2], coverage=coverage(claimed_complete=True))
        self.assertFalse(closed_claim["valid"])
        self.assertIn("coverage.missing_terminal", codes(closed_claim, "error"))
        self.assertIn("coverage.claimed_complete_unclosed", codes(closed_claim, "error"))

    def test_unknown_outcome_stays_unknown_and_blocks_complete_claim(self):
        report = self.verify(terminals=terminals(("done", "unknown", "failed")))
        self.assertFalse(report["valid"])
        self.assertIn("coverage.unknown_outcome_unresolved", codes(report))
        self.assertEqual(report["outcome_counts"]["unknown"], 1)
        self.assertFalse(report["complete_within_declared_scope"])
        self.assertFalse(report["claimed_complete_accepted"])
        honest = self.verify(terminals=terminals(("done", "unknown", "failed")), coverage=coverage(claimed_complete=False))
        self.assertTrue(honest["valid"])
        self.assertFalse(honest["complete_within_declared_scope"])
        self.assertEqual(honest["outcome_counts"]["unknown"], 1)

    def test_unknown_outcome_cannot_be_upgraded(self):
        terms = terminals()
        terms[1]["outcome"] = "unknown"
        terms[1]["reconciled_as"] = "done"
        report = self.verify(terminals=terms)
        self.assertTrue(any(c in codes(report) for c in ("coverage.unknown_upgraded",)), codes(report))
        self.assertFalse(report["valid"])

    def test_terminal_without_intent_and_duplicate_terminal_and_bad_outcome(self):
        terms = terminals()
        terms.append({"seq": 99, "intent_id": "intent-99", "action_id": "act-99", "outcome": "done"})
        report = self.verify(terminals=terms)
        self.assertIn("coverage.terminal_without_intent", codes(report))
        terms = terminals() + [dict(terminals()[0])]
        report = self.verify(terminals=terms)
        self.assertIn("coverage.duplicate_terminal", codes(report))
        terms = terminals()
        terms[0]["outcome"] = "maybe"
        report = self.verify(terminals=terms)
        self.assertIn("coverage.bad_outcome", codes(report))

    def test_terminal_identity_must_match_intent(self):
        terms = terminals()
        terms[0]["action_id"] = "act-something-else"
        report = self.verify(terminals=terms)
        self.assertIn("coverage.terminal_mismatch", codes(report))

    def test_claimed_complete_requires_scope_and_no_unobserved_surface(self):
        report = self.verify(coverage=None)
        self.assertTrue(report["valid"])  # no claim -> valid record, just not complete-claimed
        self.assertFalse(report["claimed_complete"])
        report = self.verify(coverage={"claimed_complete": True, "surfaces_observed": [], "surfaces_unobserved": []})
        self.assertIn("coverage.scope_required", codes(report))
        self.assertIn("coverage.claimed_complete_without_scope", codes(report))
        report = self.verify(coverage=coverage(surfaces_unobserved=["network", "email"]))
        self.assertIn("coverage.unobserved_surfaces_claim", codes(report))
        self.assertFalse(report["valid"])
        # honestly declaring an incomplete run over a partial scope is valid
        honest = self.verify(coverage=coverage(claimed_complete=False, surfaces_unobserved=["network"]))
        self.assertTrue(honest["valid"])
        self.assertEqual(honest["scope"]["surfaces_unobserved"], ["network"])

    def test_dual_sided_matching_records_pass(self):
        targets = [{"action_id": "act-1", "target_tx_id": "t-1"}, {"action_id": "act-2", "target_tx_id": "t-2"}]
        report = self.verify(target_records=targets)
        self.assertTrue(report["valid"])
        self.assertTrue(report["dual_sided"]["checked"])
        self.assertEqual(report["dual_sided"]["target_record_count"], 2)

    def test_dual_sided_missing_unrecorded_and_outcome_mismatch(self):
        targets = [{"action_id": "act-1", "target_tx_id": "t-1"}]
        report = self.verify(target_records=targets)
        self.assertIn("coverage.target_record_missing", codes(report))
        self.assertFalse(report["valid"])
        extra = [
            {"action_id": "act-1"},
            {"action_id": "act-2"},
            {"action_id": "act-3"},  # refused in gate, yet target has a record
            {"action_id": "act-999"},
        ]
        report = self.verify(target_records=extra)
        self.assertIn("coverage.target_effect_without_done_terminal", codes(report))
        self.assertIn("coverage.unrecorded_target_effect", codes(report))
        dup = [{"action_id": "act-1"}, {"action_id": "act-1"}, {"action_id": "act-2"}]
        report = self.verify(target_records=dup)
        self.assertIn("coverage.target_duplicate", codes(report))
        no_target_supplied = self.verify()
        self.assertFalse(no_target_supplied["dual_sided"]["checked"])
        self.assertTrue(no_target_supplied["valid"])

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "g.json").write_text(json.dumps(intents()), encoding="utf-8")
            (tmp / "t.json").write_text(json.dumps(terminals()), encoding="utf-8")
            (tmp / "c.json").write_text(json.dumps(coverage()), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(TOOL_DIR / "coverage.py"), "--gate-log", str(tmp / "g.json"), "--terminals", str(tmp / "t.json"), "--coverage", str(tmp / "c.json")],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(json.loads(proc.stdout)["valid"])
            (tmp / "t2.json").write_text(json.dumps(terminals()[:2]), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(TOOL_DIR / "coverage.py"), "--gate-log", str(tmp / "g.json"), "--terminals", str(tmp / "t2.json"), "--coverage", str(tmp / "c.json")],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(json.loads(proc.stdout)["valid"])

    def test_completeness_requires_valid_scope_and_no_errors(self):
        # baseline closed run with a declared scope is complete
        self.assertTrue(self.verify()["complete_within_declared_scope"])
        # no coverage declaration at all -> never complete
        self.assertFalse(self.verify(coverage=None)["complete_within_declared_scope"])
        # duplicate terminal error -> not complete even though seq/terminals look closed
        dup_terms = terminals() + [dict(terminals()[0])]
        report = self.verify(terminals=dup_terms)
        self.assertIn("coverage.duplicate_terminal", codes(report))
        self.assertFalse(report["complete_within_declared_scope"])
        # missing target-side record is contradictory evidence -> not complete
        report = self.verify(target_records=[{"action_id": "act-1"}])
        self.assertIn("coverage.target_record_missing", codes(report))
        self.assertFalse(report["complete_within_declared_scope"])
        # extra target-side effect / terminal mismatch -> not complete
        report = self.verify(target_records=[{"action_id": "act-1"}, {"action_id": "act-2"}, {"action_id": "act-999"}])
        self.assertIn("coverage.unrecorded_target_effect", codes(report))
        self.assertFalse(report["complete_within_declared_scope"])
        # honest non-claiming run on a declared partial scope is complete within that scope
        honest = self.verify(coverage=coverage(claimed_complete=False, surfaces_unobserved=["network"]))
        self.assertTrue(honest["valid"])
        self.assertTrue(honest["complete_within_declared_scope"])


if __name__ == "__main__":
    unittest.main()
