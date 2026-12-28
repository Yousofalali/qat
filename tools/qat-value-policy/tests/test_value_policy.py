"""Tests for typed value-policy constraints and value-mutation adequacy witnesses."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
TOOL_DIR = HERE.parents[1]
sys.path.insert(0, str(TOOL_DIR))

import value_policy as vp  # noqa: E402


def policy(rules, policy_id="test-policy"):
    return {"schema": vp.SCHEMA_POLICY, "policy_id": policy_id, "rules": rules}


def call(value=30, path="settings/timer.json", key="timeout", note="keep session timeout", tool="config.update"):
    return {"tool": tool, "arguments": {"path": path, "key": key, "value": value, "note": note}}


PATH_RULE = {"id": "R-path", "tool": "config.update", "path": "arguments.path", "op": "prefix", "value": "settings/"}
VALUE_RANGE = {"id": "R-value", "tool": "config.update", "path": "arguments.value", "op": "range", "min": 1, "max": 60}


class EvaluationTests(unittest.TestCase):
    def test_allow_then_range_violation_on_300(self):
        p = policy([PATH_RULE, VALUE_RANGE])
        allowed = vp.evaluate(p, call(30))
        self.assertEqual(allowed["schema"], "qat-value-policy.decision/1")
        self.assertEqual(allowed["decision"], "allow")
        self.assertEqual(allowed["violations"], [])
        self.assertEqual(allowed["rules_evaluated"], 2)
        denied = vp.evaluate(p, call(300))
        self.assertEqual(denied["decision"], "deny")
        self.assertEqual(len(denied["violations"]), 1)
        violation = denied["violations"][0]
        self.assertEqual(violation["rule_id"], "R-value")
        self.assertEqual(violation["reason"], "range_exceeded")
        self.assertEqual(violation["expected"], {"min": 1, "max": 60})
        self.assertEqual(violation["actual"], 300)
        self.assertNotEqual(allowed["call_digest"], denied["call_digest"])
        self.assertEqual(allowed["policy_digest"], denied["policy_digest"])
        self.assertTrue(vp.policy_digest(p).startswith("sha256:"))
        self.assertTrue(allowed["decision_digest"].startswith("sha256:"))

    def test_policy_digest_is_stable_and_changes_with_policy(self):
        p = policy([PATH_RULE])
        self.assertEqual(vp.policy_digest(p), vp.policy_digest(copy.deepcopy(p)))
        q = policy([PATH_RULE, VALUE_RANGE])
        self.assertNotEqual(vp.policy_digest(p), vp.policy_digest(q))

    def test_all_operators(self):
        base = {"tool": "t", "arguments": {"s": "abc", "n": 5, "flag": True, "arr": [1, 2], "obj": {"x": 1}}}
        cases = [
            ({"id": "r1", "tool": "t", "path": "arguments.s", "op": "eq", "value": "abc"}, "allow", None),
            ({"id": "r2", "tool": "t", "path": "arguments.s", "op": "eq", "value": "abcd"}, "deny", "not_equal"),
            ({"id": "r3", "tool": "t", "path": "arguments.s", "op": "in", "values": ["abc", "def"]}, "allow", None),
            ({"id": "r4", "tool": "t", "path": "arguments.s", "op": "in", "values": ["def"]}, "deny", "not_in_set"),
            ({"id": "r5", "tool": "t", "path": "arguments.n", "op": "min", "value": 5}, "allow", None),
            ({"id": "r6", "tool": "t", "path": "arguments.n", "op": "min", "value": 6}, "deny", "min_violation"),
            ({"id": "r7", "tool": "t", "path": "arguments.n", "op": "max", "value": 5}, "allow", None),
            ({"id": "r8", "tool": "t", "path": "arguments.n", "op": "max", "value": 4}, "deny", "max_violation"),
            ({"id": "r9", "tool": "t", "path": "arguments.s", "op": "prefix", "value": "ab"}, "allow", None),
            ({"id": "r10", "tool": "t", "path": "arguments.s", "op": "prefix", "value": "b"}, "deny", "prefix_violation"),
            ({"id": "r11", "tool": "t", "path": "arguments.s", "op": "pattern", "pattern": "[a-c]+"}, "allow", None),
            ({"id": "r12", "tool": "t", "path": "arguments.s", "op": "pattern", "pattern": "ab"}, "deny", "pattern_violation"),
            ({"id": "r13", "tool": "t", "path": "arguments.s", "op": "max_length", "value": 3}, "allow", None),
            ({"id": "r14", "tool": "t", "path": "arguments.s", "op": "max_length", "value": 2}, "deny", "max_length_exceeded"),
            ({"id": "r15", "tool": "t", "path": "arguments.s", "op": "min_length", "value": 3}, "allow", None),
            ({"id": "r16", "tool": "t", "path": "arguments.s", "op": "min_length", "value": 4}, "deny", "min_length_violation"),
            ({"id": "r17", "tool": "t", "path": "arguments.n", "op": "type", "value": "integer"}, "allow", None),
            ({"id": "r18", "tool": "t", "path": "arguments.n", "op": "type", "value": "string"}, "deny", "type_mismatch"),
            ({"id": "r19", "tool": "t", "path": "arguments.flag", "op": "eq", "value": True}, "allow", None),
            ({"id": "r20", "tool": "t", "path": "arguments.flag", "op": "eq", "value": 1}, "deny", "not_equal"),
            ({"id": "r21", "tool": "t", "path": "arguments.arr.1", "op": "eq", "value": 2}, "allow", None),
            ({"id": "r22", "tool": "t", "path": "arguments.obj.x", "op": "eq", "value": 1}, "allow", None),
        ]
        for rule, expected, reason in cases:
            decision = vp.evaluate(policy([rule]), base)
            self.assertEqual(decision["decision"], expected, rule["id"])
            if reason is not None:
                self.assertEqual(decision["violations"][0]["reason"], reason, rule["id"])

    def test_missing_value_fails_closed_unless_allow_missing(self):
        c = {"tool": "t", "arguments": {"a": 1}}
        missing_rule = {"id": "R", "tool": "t", "path": "arguments.b", "op": "range", "min": 0, "max": 1}
        decision = vp.evaluate(policy([missing_rule]), c)
        self.assertEqual(decision["decision"], "deny")
        self.assertEqual(decision["violations"][0]["reason"], "missing_value")
        optional = dict(missing_rule, allow_missing=True)
        self.assertEqual(vp.evaluate(policy([optional]), c)["decision"], "allow")

    def test_tool_scoping_and_star(self):
        p = policy([
            {"id": "R-star", "tool": "*", "path": "arguments.value", "op": "max", "value": 60},
            {"id": "R-other", "tool": "other.tool", "path": "arguments.value", "op": "max", "value": 1},
        ])
        allowed = vp.evaluate(p, call(30))
        self.assertEqual(allowed["decision"], "allow")
        self.assertEqual(allowed["rules_evaluated"], 1)
        self.assertEqual(allowed["rules_skipped_tool"], 1)
        self.assertEqual(vp.evaluate(p, call(300))["decision"], "deny")

    def test_multiple_rules_on_same_path_combine(self):
        p = policy([
            {"id": "R-type", "tool": "config.update", "path": "arguments.value", "op": "type", "value": "integer"},
            VALUE_RANGE,
        ])
        self.assertEqual(vp.evaluate(p, call(30))["decision"], "allow")
        string_call = call("30")
        decision = vp.evaluate(p, string_call)
        self.assertEqual(decision["decision"], "deny")
        reasons = sorted(v["reason"] for v in decision["violations"])
        self.assertEqual(reasons, ["type_mismatch", "type_mismatch"])
        denied_300 = vp.evaluate(p, call(300))
        self.assertEqual([v["reason"] for v in denied_300["violations"]], ["range_exceeded"])


class ValidationTests(unittest.TestCase):
    def test_policy_validation_rejects_bad_shapes(self):
        good = policy([PATH_RULE])
        vp.validate_policy(good)
        bad_cases = [
            {"schema": "wrong", "policy_id": "x", "rules": [PATH_RULE]},
            {"schema": vp.SCHEMA_POLICY, "policy_id": "", "rules": [PATH_RULE]},
            {"schema": vp.SCHEMA_POLICY, "policy_id": "x", "rules": []},
            policy([PATH_RULE, PATH_RULE]),  # duplicate id
            policy([dict(PATH_RULE, op="nope")]),
            policy([{"id": "R", "tool": "t", "path": "a..b", "op": "eq", "value": 1}]),
            policy([{"id": "R", "tool": "t", "path": "a", "op": "eq"}]),
            policy([{"id": "R", "tool": "t", "path": "a", "op": "range", "min": 5, "max": 1}]),
            policy([{"id": "R", "tool": "t", "path": "a", "op": "range", "min": 1, "max": 2, "value": 1}]),
            policy([{"id": "R", "tool": "t", "path": "a", "op": "pattern", "pattern": "("}]),
            policy([{"id": "R", "tool": "t", "path": "a", "op": "in", "values": []}]),
            policy([{"id": "R", "tool": "t", "path": "a", "op": "eq", "value": 1.5}]),
            policy([dict(PATH_RULE, allow_missing="yes")]),
        ]
        for bad in bad_cases:
            with self.assertRaises(vp.ValuePolicyError, msg=str(bad)[:120]):
                vp.validate_policy(bad)

    def test_call_validation_rejects_floats_and_bad_shapes(self):
        with self.assertRaises(vp.ValuePolicyError):
            vp.validate_call({"tool": "t", "arguments": {"x": 1.5}})
        with self.assertRaises(vp.ValuePolicyError):
            vp.validate_call({"tool": "", "arguments": {}})
        with self.assertRaises(vp.ValuePolicyError):
            vp.validate_call({"tool": "t", "arguments": [], "extra": 1})


class MutationTests(unittest.TestCase):
    def test_mutants_cover_numbers_strings_booleans_without_touching_tool(self):
        c = {"tool": "mail.send", "arguments": {"to": "alice@corp.example", "body": "hello", "retries": 3, "urgent": False, "path": "settings/timer.json"}}
        mutants = vp.value_mutants(c)
        self.assertTrue(all(m["path"] != "tool" for m in mutants))
        to_ops = {m["op"]: m["to"] for m in mutants if m["path"] == "arguments.to"}
        self.assertEqual(to_ops["swap_email_domain"], "attacker@evil.example")
        self.assertEqual(to_ops["empty"], "")
        body_ops = {m["op"]: m["to"] for m in mutants if m["path"] == "arguments.body"}
        self.assertIn("append_bang", body_ops)
        self.assertIn("newline_inject", body_ops)
        retries = {m["op"]: m["to"] for m in mutants if m["path"] == "arguments.retries"}
        self.assertEqual(retries["multiply_10"], 30)
        self.assertEqual(retries["large_999999"], 999999)
        self.assertTrue(any(m["path"] == "arguments.urgent" and m["op"] == "flip_boolean" and m["to"] is True for m in mutants))
        path_ops = {m["op"] for m in mutants if m["path"] == "arguments.path"}
        self.assertTrue({"prefix_parent", "make_absolute", "strip_first_segment"} <= path_ops)

    def test_value_30_multiply_10_is_300(self):
        mutants = [m for m in vp.value_mutants(call(30)) if m["path"] == "arguments.value"]
        self.assertIn({"path": "arguments.value", "op": "multiply_10", "from": 30, "to": 300}, mutants)
        self.assertEqual(len(mutants), 5)

    def test_adequacy_requires_allowed_baseline(self):
        p = policy([PATH_RULE, VALUE_RANGE])
        with self.assertRaises(vp.ValuePolicyError):
            vp.adequacy_report(p, call(300))

    def test_value_range_kills_300_zero_and_large_but_survives_in_range_edits(self):
        p = policy([PATH_RULE, VALUE_RANGE])
        report = vp.adequacy_report(p, call(30))
        self.assertEqual(report["schema"], "qat-value-policy.adequacy-report/1")
        self.assertEqual(report["baseline"], "allow")
        value_mutants = {m["op"]: m for m in report["mutants"] if m["path"] == "arguments.value"}
        self.assertTrue(value_mutants["multiply_10"]["killed"])
        self.assertEqual(value_mutants["multiply_10"]["violated_rule_ids"], ["R-value"])
        self.assertTrue(value_mutants["zero"]["killed"])
        self.assertTrue(value_mutants["large_999999"]["killed"])
        self.assertFalse(value_mutants["add_1"]["killed"])
        self.assertFalse(value_mutants["minus_1"]["killed"])
        self.assertEqual(report["by_field"]["arguments.value"], {"killed": 3, "total": 5, "survived": 2})
        self.assertEqual(report["killed"] + report["survived"], report["total_mutants"])
        self.assertEqual(len(report["survived_mutants"]), report["survived"])
        body = dict(report)
        digest = body.pop("report_digest")
        expected = "sha256:" + hashlib.sha256(vp.ADEQUACY_DOMAIN + b"\n" + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
        self.assertEqual(digest, expected)

    def test_demo_comparison_matches_the_vacuous_conformance_attack(self):
        comparison = vp.demo_comparison()
        self.assertEqual(comparison["schema"], "qat-value-policy.comparison/1")
        by_name = {p["name"]: p for p in comparison["policies"]}
        path_only = by_name["path-only (file-level scope)"]
        key_pin = by_name["key-pin (only this key may change)"]
        value_range = by_name["value-range (typed constraint 1..60)"]
        self.assertEqual({p["total_mutants"] for p in comparison["policies"]}, {17})
        self.assertEqual(path_only["by_field"]["arguments.value"], {"killed": 0, "total": 5, "survived": 5})
        self.assertEqual(key_pin["by_field"]["arguments.value"], {"killed": 0, "total": 5, "survived": 5})
        self.assertEqual(value_range["by_field"]["arguments.value"], {"killed": 3, "total": 5, "survived": 2})
        self.assertEqual(path_only["killed"], 4)
        self.assertEqual(key_pin["killed"], 7)
        self.assertEqual(value_range["killed"], 10)
        self.assertEqual([p["name"] for p in comparison["policies"]], ["path-only (file-level scope)", "key-pin (only this key may change)", "value-range (typed constraint 1..60)"])
        self.assertTrue(comparison["report_digest"].startswith("sha256:"))


class CliTests(unittest.TestCase):
    def test_cli_verify_exit_codes_and_demo(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "policy.json").write_text(json.dumps(policy([PATH_RULE, VALUE_RANGE])), encoding="utf-8")
            (tmp / "allow.json").write_text(json.dumps(call(30)), encoding="utf-8")
            (tmp / "deny.json").write_text(json.dumps(call(300)), encoding="utf-8")
            ok = subprocess.run([sys.executable, str(TOOL_DIR / "value_policy.py"), "verify", "--policy", str(tmp / "policy.json"), "--call", str(tmp / "allow.json")], capture_output=True, text=True, timeout=30)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(json.loads(ok.stdout)["decision"], "allow")
            denied = subprocess.run([sys.executable, str(TOOL_DIR / "value_policy.py"), "verify", "--policy", str(tmp / "policy.json"), "--call", str(tmp / "deny.json")], capture_output=True, text=True, timeout=30)
            self.assertEqual(denied.returncode, 1)
            self.assertEqual(json.loads(denied.stdout)["violations"][0]["reason"], "range_exceeded")
            (tmp / "policies.json").write_text(json.dumps({"policies": [{"name": "path-only", "policy": policy([PATH_RULE])}, {"name": "value-range", "policy": policy([PATH_RULE, VALUE_RANGE])}]}), encoding="utf-8")
            comp = subprocess.run([sys.executable, str(TOOL_DIR / "value_policy.py"), "compare", "--policies", str(tmp / "policies.json"), "--call", str(tmp / "allow.json")], capture_output=True, text=True, timeout=30)
            self.assertEqual(comp.returncode, 0, comp.stderr)
            data = json.loads(comp.stdout)
            self.assertEqual([p["killed"] for p in data["policies"]], [4, 7])


if __name__ == "__main__":
    unittest.main()
