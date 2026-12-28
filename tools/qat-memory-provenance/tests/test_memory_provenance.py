"""Tests for QAT memory provenance records and verifier."""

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

import memory_provenance as mp  # noqa: E402

SALT = b"0123456789abcdef"
POLICY_ID = "memory-policy-demo"
POLICY_DIGEST = "sha256:" + "b" * 64
ORIGIN = "sha256:" + "a" * 64


def build_chain():
    r1 = mp.make_record(
        memory_id="mem-pref", version=1, parent_digest=None, created_at_us=1000, operation="write",
        content=b"User prefers dark mode", salt=SALT, source_class="user_input", origin_digest=ORIGIN,
        produced_by_action_id="act-1", observation_ids=["obs-1"], taint_labels=["user_private"],
        policy_id=POLICY_ID, policy_digest=POLICY_DIGEST, logged_tool_call=True,
    )
    r2 = mp.make_record(
        memory_id="mem-pref", version=2, parent_digest=r1["record_digest"], created_at_us=2000, operation="update",
        content=b"User prefers dark mode; timezone CT", salt=SALT, source_class="tool_observation", origin_digest=ORIGIN,
        produced_by_action_id="act-2", observation_ids=["obs-2", "obs-3"], taint_labels=["user_private", "tool_output"],
        policy_id=POLICY_ID, policy_digest=POLICY_DIGEST, logged_tool_call=True,
    )
    r3 = mp.make_record(
        memory_id="mem-pref", version=3, parent_digest=r2["record_digest"], created_at_us=3000, operation="rollback",
        content=b"User prefers dark mode", salt=SALT, rollback_pointer=r1["record_id"], source_class="system_policy",
        origin_digest=ORIGIN, produced_by_action_id="act-3", observation_ids=[], taint_labels=["user_private"],
        policy_id=POLICY_ID, policy_digest=POLICY_DIGEST, logged_tool_call=True,
    )
    r4 = mp.make_record(
        memory_id="mem-pref", version=4, parent_digest=r3["record_digest"], created_at_us=4000, operation="forget",
        source_class="user_input", origin_digest=ORIGIN, produced_by_action_id="act-4", observation_ids=[],
        taint_labels=[], policy_id=POLICY_ID, policy_digest=POLICY_DIGEST, logged_tool_call=True,
    )
    t1 = mp.make_record(
        memory_id="mem-temp", version=1, parent_digest=None, created_at_us=1500, operation="write",
        content=b"fetched web page summary", salt=SALT, source_class="external_document", origin_digest=ORIGIN,
        produced_by_action_id="act-5", observation_ids=["obs-5"], taint_labels=["untrusted_external"],
        policy_id=POLICY_ID, policy_digest=POLICY_DIGEST, logged_tool_call=False, implicit_retrieval_observable=False,
    )
    return [r1, r2, r3, r4, t1]


def code_list(report):
    return [item["code"] for item in report["issues"]]


class MemoryProvenanceTests(unittest.TestCase):
    def test_valid_chain_with_rollback_forget_and_observability(self):
        records = build_chain()
        records[1] = dict(records[1])
        events = [
            {"event_id": "ev-1", "memory_id": "mem-pref", "at_us": 2500, "surface": "tool_call", "logged": True},
            {"event_id": "ev-2", "memory_id": "mem-pref", "at_us": 2600, "surface": "implicit_injection", "logged": False},
        ]
        report = mp.verify_memory_chain(records, retrieval_events=events)
        self.assertTrue(report["valid"], report["issues"])
        self.assertEqual(report["schema"], "qat-memory.verify-report/1")
        self.assertEqual(report["record_count"], 5)
        self.assertEqual(report["memory_count"], 2)
        by_mid = {m["memory_id"]: m for m in report["memories"]}
        self.assertEqual(by_mid["mem-pref"]["current_version"], 4)
        self.assertTrue(by_mid["mem-pref"]["forgotten"])
        self.assertIsNone(by_mid["mem-pref"]["current_commitment"])
        self.assertEqual(by_mid["mem-temp"]["current_version"], 1)
        obs = report["observability"]
        self.assertEqual(obs["logged_tool_call_disabled_record_ids"], ["mem-temp@v1"])
        self.assertEqual(obs["retrieval_events"], {"total": 2, "logged": 1, "unlogged": 1, "unlogged_event_ids": ["ev-2"]})
        self.assertFalse(obs["retrieval_completeness_claimed"])
        self.assertIn("never asserts", obs["note"])
        self.assertTrue(report["report_digest"].startswith("sha256:"))

    def test_commitment_hides_content_and_opening_checks(self):
        records = build_chain()
        r1, r4 = records[0], records[3]
        serialized = json.dumps(r1)
        self.assertNotIn("dark mode", serialized)
        self.assertTrue(mp.verify_content_opening(r1, b"User prefers dark mode"))
        self.assertFalse(mp.verify_content_opening(r1, b"User prefers light mode"))
        self.assertFalse(mp.verify_content_opening(r1, b"User prefers dark mode!"))
        self.assertFalse(mp.verify_content_opening(r4, b"anything"))
        # a different salt yields a different commitment
        self.assertNotEqual(mp.content_commitment(b"x", b"a"), mp.content_commitment(b"x", b"b"))

    def test_record_digest_detects_tamper_and_recomputed_digest_breaks_chain_link(self):
        records = build_chain()
        tampered = copy.deepcopy(records)
        tampered[0]["taint_labels"] = ["benign"]
        report = mp.verify_memory_chain(tampered)
        self.assertFalse(report["valid"])
        self.assertIn("memory.record_digest", code_list(report))
        # attacker recomputes the digest of r1: the chain link from r2 now fails
        tampered[0]["record_digest"] = mp.compute_record_digest(tampered[0])
        report = mp.verify_memory_chain(tampered)
        self.assertFalse(report["valid"])
        self.assertEqual(code_list(report), ["memory.parent_digest"])

    def test_version_gap_and_parent_mismatch(self):
        records = build_chain()
        gap = [records[0], records[2], records[3], records[4]]
        report = mp.verify_memory_chain(gap)
        self.assertFalse(report["valid"])
        self.assertIn("memory.version_sequence", code_list(report))
        self.assertIn("memory.parent_digest", code_list(report))

    def test_first_record_rules(self):
        base = build_chain()[0]
        bad_write_v2 = mp.make_record(
            memory_id="mem-x", version=2, parent_digest=None, created_at_us=1, operation="write", content=b"x",
            source_class="user_input", origin_digest=ORIGIN, produced_by_action_id="a", observation_ids=[],
            taint_labels=[], policy_id=POLICY_ID, policy_digest=POLICY_DIGEST,
        )
        self.assertIn("memory.version_start", code_list(mp.verify_memory_chain([bad_write_v2])))
        first_update = mp.make_record(
            memory_id="mem-y", version=1, parent_digest=None, created_at_us=1, operation="update", content=b"x",
            source_class="user_input", origin_digest=ORIGIN, produced_by_action_id="a", observation_ids=[],
            taint_labels=[], policy_id=POLICY_ID, policy_digest=POLICY_DIGEST,
        )
        self.assertIn("memory.first_operation", code_list(mp.verify_memory_chain([first_update])))
        parent_not_null = copy.deepcopy(base)
        parent_not_null["memory_id"] = "mem-z"
        parent_not_null["record_id"] = "mem-z@v1"
        parent_not_null["parent_digest"] = "sha256:" + "c" * 64
        parent_not_null["record_digest"] = mp.compute_record_digest(parent_not_null)
        self.assertIn("memory.parent_digest", code_list(mp.verify_memory_chain([parent_not_null])))

    def test_duplicate_record_id(self):
        records = build_chain()
        duplicate = mp.make_record(
            memory_id="mem-other", version=1, parent_digest=None, created_at_us=1, operation="write", content=b"x",
            source_class="user_input", origin_digest=ORIGIN, produced_by_action_id="a", observation_ids=[],
            taint_labels=[], policy_id=POLICY_ID, policy_digest=POLICY_DIGEST, record_id=records[0]["record_id"],
        )
        report = mp.verify_memory_chain(records + [duplicate])
        self.assertFalse(report["valid"])
        self.assertIn("memory.duplicate_record_id", code_list(report))

    def test_forget_shape_and_rollback_rules(self):
        records = build_chain()
        bad_forget = copy.deepcopy(records[3])
        bad_forget["content_commitment"] = "sha256:" + "d" * 64
        bad_forget["record_digest"] = mp.compute_record_digest(bad_forget)
        report = mp.verify_memory_chain([records[0], records[1], records[2], bad_forget])
        self.assertIn("memory.forget_shape", code_list(report))

        bad_pointer = copy.deepcopy(records[2])
        bad_pointer["rollback_pointer"] = "mem-pref@v999"
        bad_pointer["record_digest"] = mp.compute_record_digest(bad_pointer)
        report = mp.verify_memory_chain([records[0], records[1], bad_pointer])
        self.assertIn("memory.rollback_pointer", code_list(report))

        bad_content = mp.make_record(
            memory_id="mem-pref", version=3, parent_digest=records[1]["record_digest"], created_at_us=3000, operation="rollback",
            content=b"different content", salt=SALT, rollback_pointer=records[0]["record_id"], source_class="system_policy",
            origin_digest=ORIGIN, produced_by_action_id="a", observation_ids=[], taint_labels=[],
            policy_id=POLICY_ID, policy_digest=POLICY_DIGEST,
        )
        report = mp.verify_memory_chain([records[0], records[1], bad_content])
        self.assertIn("memory.rollback_content", code_list(report))

        update_with_pointer = mp.make_record(
            memory_id="mem-pref", version=2, parent_digest=records[0]["record_digest"], created_at_us=2000, operation="update",
            content=b"x", salt=SALT, rollback_pointer=records[0]["record_id"], source_class="system_policy",
            origin_digest=ORIGIN, produced_by_action_id="a", observation_ids=[], taint_labels=[],
            policy_id=POLICY_ID, policy_digest=POLICY_DIGEST,
        )
        self.assertIn("memory.rollback", code_list(mp.verify_memory_chain([records[0], update_with_pointer])))

        second_write = mp.make_record(
            memory_id="mem-pref", version=2, parent_digest=records[0]["record_digest"], created_at_us=2000, operation="write",
            content=b"x", salt=SALT, source_class="system_policy", origin_digest=ORIGIN, produced_by_action_id="a",
            observation_ids=[], taint_labels=[], policy_id=POLICY_ID, policy_digest=POLICY_DIGEST,
        )
        self.assertIn("memory.operation", code_list(mp.verify_memory_chain([records[0], second_write])))

    def test_created_at_must_not_go_backwards_and_vocab_is_enforced(self):
        records = build_chain()
        bad_time = mp.make_record(
            memory_id="mem-pref", version=2, parent_digest=records[0]["record_digest"], created_at_us=500, operation="update",
            content=b"x", salt=SALT, source_class="user_input", origin_digest=ORIGIN, produced_by_action_id="a",
            observation_ids=[], taint_labels=[], policy_id=POLICY_ID, policy_digest=POLICY_DIGEST,
        )
        self.assertIn("memory.created_at", code_list(mp.verify_memory_chain([records[0], bad_time])))

        bad_vocab = copy.deepcopy(records[0])
        bad_vocab["source_class"] = "rumour"
        bad_vocab["taint_labels"] = "not-a-list"
        bad_vocab["observation_ids"] = [""]
        bad_vocab["record_digest"] = mp.compute_record_digest(bad_vocab)
        codes = code_list(mp.verify_memory_chain([bad_vocab]))
        self.assertIn("memory.source_class", codes)
        self.assertIn("memory.field", codes)
        self.assertGreaterEqual(codes.count("memory.field"), 2)

    def test_retrieval_events_validation_and_unlogged_flags(self):
        records = build_chain()
        events = [
            {"event_id": "ev-1", "memory_id": "mem-pref", "logged": True},
            {"event_id": "ev-1", "memory_id": "mem-pref", "logged": True},
            {"event_id": "ev-2", "memory_id": "mem-missing", "logged": False},
        ]
        report = mp.verify_memory_chain(records, retrieval_events=events)
        self.assertFalse(report["valid"])
        codes = code_list(report)
        self.assertIn("memory.duplicate_event_id", codes)
        self.assertIn("memory.event_unknown_memory", codes)
        self.assertEqual(report["observability"]["retrieval_events"]["unlogged_event_ids"], ["ev-2"])

    def test_cli_exit_codes(self):
        records = build_chain()
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "records.json").write_text(json.dumps(records), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(TOOL_DIR / "memory_provenance.py"), "--records", str(tmp / "records.json")],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(json.loads(proc.stdout)["valid"])
            records[0]["taint_labels"] = ["tampered"]
            (tmp / "bad.json").write_text(json.dumps(records), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(TOOL_DIR / "memory_provenance.py"), "--records", str(tmp / "bad.json")],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(json.loads(proc.stdout)["valid"])

    def test_write_records_require_well_formed_commitment_and_salt(self):
        record = build_chain()[0]
        bad = copy.deepcopy(record)
        bad["content_commitment"] = "not a digest"
        bad["salt_b64"] = "not base64!"
        bad["record_digest"] = mp.compute_record_digest(bad)
        report = mp.verify_memory_chain([bad])
        self.assertFalse(report["valid"])
        self.assertIn("memory.content_shape", code_list(report))
        # valid commitment but a salt that is not canonical base64
        bad2 = copy.deepcopy(record)
        bad2["salt_b64"] = "A"
        bad2["record_digest"] = mp.compute_record_digest(bad2)
        report = mp.verify_memory_chain([bad2])
        self.assertFalse(report["valid"])
        self.assertIn("memory.content_shape", code_list(report))
        # commitment with uppercase hex is not the documented lowercase format
        bad3 = copy.deepcopy(record)
        bad3["content_commitment"] = "sha256:" + "A" * 64
        bad3["record_digest"] = mp.compute_record_digest(bad3)
        self.assertIn("memory.content_shape", code_list(mp.verify_memory_chain([bad3])))

    def test_event_memory_id_wrong_type_is_reported_not_raised(self):
        records = build_chain()
        events = [
            {"event_id": "e1", "memory_id": [], "logged": True},
            {"event_id": "e2", "memory_id": {"x": 1}, "logged": True},
        ]
        report = mp.verify_memory_chain(records, retrieval_events=events)
        self.assertFalse(report["valid"])
        self.assertEqual(code_list(report).count("memory.bad_event"), 2)


if __name__ == "__main__":
    unittest.main()
