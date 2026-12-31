"""Tests for the QAT Aegis policy-adequacy mutation reporter."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
TOOL_DIR = HERE.parents[1]
REPO_ROOT = HERE.parents[3]
sys.path.insert(0, str(TOOL_DIR))

import policy_mutation as pm  # noqa: E402


def base_policy(**overrides):
    policy = copy.deepcopy(pm.DEFAULT_POLICY)
    policy.update(overrides)
    return policy


def tx(effects, exit_code=0, timed_out=False):
    return {
        "effects": [{"kind": k, "path": p, "bytes_changed": b} for k, p, b in effects],
        "execution": {"exit_code": exit_code, "timed_out": timed_out},
    }


def by_field_to(report, field, value):
    matches = [m for m in report["mutants"] if m["field"] == field and m["to"] == value]
    assert len(matches) == 1, f"expected one mutant {field}={value!r}, got {len(matches)}"
    return matches[0]


class GlobPortTests(unittest.TestCase):
    def test_star_stays_inside_a_segment(self):
        self.assertTrue(pm.matches_with("src/*.rs", "src/lib.rs", True))
        self.assertFalse(pm.matches_with("src/*.rs", "src/nested/lib.rs", True))
        self.assertTrue(pm.matches_with("src/?.rs", "src/a.rs", True))
        self.assertFalse(pm.matches_with("src/?.rs", "src/ab.rs", True))

    def test_double_star_matches_zero_or_more_segments(self):
        self.assertTrue(pm.matches_with("**/.env", ".env", True))
        self.assertTrue(pm.matches_with("**/.env", "apps/web/.env", True))
        self.assertTrue(pm.matches_with("src/**", "src/a.rs", True))
        self.assertTrue(pm.matches_with("src/**", "src/deep/a.rs", True))
        self.assertTrue(pm.matches_with("**/target/**", "target/debug/x", True))
        self.assertTrue(pm.matches_with("**/target/**", "a/target/debug/x", True))
        self.assertFalse(pm.matches_with("**/target/**", "src/targetfile/x", True))

    def test_extension_and_dotfile_patterns(self):
        self.assertTrue(pm.matches_with("**/*.pem", "certs/server.pem", True))
        self.assertTrue(pm.matches_with("**/.env.*", "apps/api/.env.local", True))
        self.assertFalse(pm.matches_with("**/.env.*", "apps/api/.env", True))

    def test_windows_separators_are_normalised(self):
        self.assertTrue(pm.matches_with("src/**", "src\\main.rs", True))
        self.assertTrue(pm.matches_with("README.md", "./README.md", True))

    def test_unsafe_paths_never_match(self):
        self.assertFalse(pm.matches_with("**", "../outside.txt", False))
        self.assertFalse(pm.matches_with("**", "/etc/passwd", False))
        self.assertFalse(pm.matches_with("**", "src/../outside.txt", False))

    def test_empty_segments_do_not_widen_a_pattern(self):
        self.assertFalse(pm.matches_with("src/*", "src/a/b", True))
        self.assertTrue(pm.matches_with("src/**", "src/a/b", True))

    def test_repeated_double_star_is_bounded(self):
        pattern = "**/" * 20 + "x"
        path = "/".join(["a"] * 30)
        self.assertFalse(pm.matches_with(pattern, path, True))
        self.assertTrue(pm.matches_with("**/src/**", "a/b/c/src/lib.rs", True))

    def test_case_semantics(self):
        self.assertFalse(pm.matches_with("src/**", "SRC/lib.rs", False))
        self.assertTrue(pm.matches_with("src/**", "SRC/lib.rs", True))

    def test_non_ascii_filenames_match_utf8_bytes_like_rust(self):
        # Rust passes UTF-8 byte slices to segment_matches, so `?` counts one
        # byte: `é` is two bytes and needs `??`.
        self.assertFalse(pm.matches_with("src/?.rs", "src/é.rs", False))
        self.assertTrue(pm.matches_with("src/??.rs", "src/é.rs", False))
        self.assertTrue(pm.matches_with("src/*.rs", "src/é.rs", False))


class FixtureParityTests(unittest.TestCase):
    def test_policy_hash_and_decision_match_repo_receipt_fixtures(self):
        expected = {"allowed": ("allow", []), "blocked": ("block", ["write_not_allowed"])}
        for name, (outcome, reasons) in expected.items():
            bundle = json.loads((REPO_ROOT / "examples" / "aegis-demo" / f"{name}.aegis.json").read_text(encoding="utf-8"))
            receipt = bundle["receipt"]
            policy = pm.normalize_policy(receipt["policy"])
            self.assertEqual(pm.policy_hash(policy), receipt["policy_hash"], name)
            transaction = pm.normalize_transaction(bundle)
            decision = pm.evaluate(policy, transaction, case_insensitive=True)
            self.assertEqual(decision["outcome"], receipt["decision"]["outcome"], name)
            self.assertEqual(decision["reasons"], receipt["decision"]["reasons"], name)
            self.assertEqual(decision["outcome"], outcome)
            self.assertEqual(decision["reasons"], reasons)

    def test_recorded_effect_verdicts_match(self):
        bundle = json.loads((REPO_ROOT / "examples" / "aegis-demo" / "allowed.aegis.json").read_text(encoding="utf-8"))
        receipt = bundle["receipt"]
        decision = pm.evaluate(pm.normalize_policy(receipt["policy"]), pm.normalize_transaction(bundle), case_insensitive=True)
        for recorded, computed in zip(receipt["effects"], decision["effects"]):
            self.assertEqual(recorded["allowed"], computed["allowed"])
            self.assertEqual(recorded["reasons"], computed["reasons"])
            self.assertEqual(recorded["bytes_changed"], computed["bytes_changed"])


class EvaluateRuleTests(unittest.TestCase):
    def setUp(self):
        self.policy = pm.normalize_policy(base_policy(
            allow_write=["src/**"],
            deny_write=["**/.env"],
            allow_delete=False,
            max_files_changed=2,
            max_bytes_changed=10,
            commit_only_on_success=True,
            max_workspace_files=10,
            max_workspace_bytes=100,
            preview_bytes=4,
        ))

    def test_allow_and_path_rules(self):
        self.assertEqual(pm.evaluate(self.policy, tx([("modified", "src/a.rs", 5)]), case_insensitive=False)["outcome"], "allow")
        denied = pm.evaluate(self.policy, tx([("modified", "src/.env", 1)]), case_insensitive=False)
        self.assertEqual(denied["outcome"], "block")
        self.assertEqual(denied["reasons"], ["denied_path"])
        outside = pm.evaluate(self.policy, tx([("modified", "Cargo.toml", 1)]), case_insensitive=False)
        self.assertEqual(outside["outcome"], "block")
        self.assertEqual(outside["reasons"], ["write_not_allowed"])
        # deny takes precedence over allow: deny is checked first, reason stays denied_path
        p2 = dict(self.policy, deny_write=["src/**"], allow_write=["src/**"])
        self.assertEqual(pm.evaluate(p2, tx([("modified", "src/a.rs", 1)]), case_insensitive=False)["reasons"], ["denied_path"])

    def test_delete_requires_allow_delete(self):
        deleted = tx([("deleted", "src/a.rs", 2)])
        self.assertEqual(pm.evaluate(self.policy, deleted, case_insensitive=False)["reasons"], ["delete_not_allowed"])
        allowed = dict(self.policy, allow_delete=True)
        self.assertEqual(pm.evaluate(allowed, deleted, case_insensitive=False)["outcome"], "allow")

    def test_max_bytes_boundary_is_strict_greater_than(self):
        self.assertEqual(pm.evaluate(self.policy, tx([("modified", "src/a.rs", 10)]), case_insensitive=False)["outcome"], "allow")
        over = pm.evaluate(self.policy, tx([("modified", "src/a.rs", 11)]), case_insensitive=False)
        self.assertEqual(over["outcome"], "block")
        self.assertEqual(over["reasons"], ["max_bytes_changed_exceeded"])

    def test_max_files_boundary(self):
        two = tx([("modified", "src/a.rs", 1), ("modified", "src/b.rs", 1)])
        self.assertEqual(pm.evaluate(self.policy, two, case_insensitive=False)["outcome"], "allow")
        three = tx([("modified", "src/a.rs", 1), ("modified", "src/b.rs", 1), ("created", "src/c.rs", 1)])
        self.assertEqual(pm.evaluate(self.policy, three, case_insensitive=False)["reasons"], ["max_files_changed_exceeded"])

    def test_execution_rules(self):
        self.assertEqual(pm.evaluate(self.policy, tx([("modified", "src/a.rs", 1)], exit_code=1), case_insensitive=False)["reasons"], ["command_exited_nonzero"])
        self.assertEqual(pm.evaluate(self.policy, tx([("modified", "src/a.rs", 1)], exit_code=None), case_insensitive=False)["reasons"], ["command_not_successful"])
        self.assertEqual(pm.evaluate(self.policy, tx([("modified", "src/a.rs", 1)], exit_code=1, timed_out=True), case_insensitive=False)["reasons"], ["execution_timed_out"])
        lax = dict(self.policy, commit_only_on_success=False)
        self.assertEqual(pm.evaluate(lax, tx([("modified", "src/a.rs", 1)], exit_code=1), case_insensitive=False)["outcome"], "allow")

    def test_reason_order_dedupes_effect_reasons_then_global(self):
        decision = pm.evaluate(
            self.policy,
            tx([("modified", "src/.env", 1), ("modified", "Cargo.toml", 1), ("modified", "src/a.rs", 20)], exit_code=2),
            case_insensitive=False,
        )
        self.assertEqual(
            decision["reasons"],
            ["denied_path", "write_not_allowed", "max_files_changed_exceeded", "max_bytes_changed_exceeded", "command_exited_nonzero"],
        )

    def test_case_insensitivity_flag(self):
        transaction = tx([("modified", "SRC/A.rs", 1)])
        self.assertEqual(pm.evaluate(self.policy, transaction, case_insensitive=False)["reasons"], ["write_not_allowed"])
        self.assertEqual(pm.evaluate(self.policy, transaction, case_insensitive=True)["outcome"], "allow")


class ValidationTests(unittest.TestCase):
    def test_unknown_fields_and_structural_invariants(self):
        self.assertTrue(any("unknown fields" in e for e in pm.validate_policy(pm.normalize_policy({"magic": True}))))
        self.assertTrue(any("schema" in e for e in pm.validate_policy(pm.normalize_policy({"schema": "v0"}))))
        self.assertTrue(any("max_files_changed" in e for e in pm.validate_policy(pm.normalize_policy({"max_files_changed": 0}))))
        self.assertTrue(any("preview_bytes" in e for e in pm.validate_policy(pm.normalize_policy({"preview_bytes": 65537}))))
        self.assertTrue(any("greater than zero" in e for e in pm.validate_policy(pm.normalize_policy({"max_workspace_files": 0}))))
        self.assertTrue(any("2^53-1" in e for e in pm.validate_policy(pm.normalize_policy({"max_bytes_changed": pm.MAX_SAFE_INTEGER + 1}))))
        self.assertTrue(pm.validate_policy(pm.normalize_policy({"allow_write": ["/etc/**"]})))
        self.assertTrue(pm.validate_policy(pm.normalize_policy({"deny_write": ["../**"]})))
        self.assertTrue(any("boolean" in e for e in pm.validate_policy(pm.normalize_policy({"allow_delete": 1}))))

    def test_invalid_base_policy_is_refused(self):
        with self.assertRaises(ValueError):
            pm.generate_mutation_report(base_policy(schema="wrong"), [tx([("modified", "src/a.rs", 1)])])
        with self.assertRaises(ValueError):
            pm.generate_mutation_report(base_policy(magic=True), [tx([("modified", "src/a.rs", 1)])])

    def test_transaction_normalization_accepts_receipt_and_bundle(self):
        bundle = json.loads((REPO_ROOT / "examples" / "aegis-demo" / "allowed.aegis.json").read_text(encoding="utf-8"))
        self.assertEqual(pm.normalize_transaction(bundle), pm.normalize_transaction(bundle["receipt"]))
        with self.assertRaises(ValueError):
            pm.normalize_transaction({"effects": [{"kind": "moved", "path": "x"}], "execution": {}})

    def test_generate_report_normalizes_raw_transactions_and_rejects_bad_ones_cleanly(self):
        policy = base_policy()
        report = pm.generate_mutation_report(policy, [tx([("modified", "src/a.rs", 1)])])
        self.assertEqual(report["original"]["outcome"], "allow")
        with self.assertRaises(ValueError):
            pm.generate_mutation_report(policy, [{"effects": [{"kind": "modified", "path": {}, "bytes_changed": 1}], "execution": {}}])
        with self.assertRaises(ValueError):
            pm.generate_mutation_report(policy, [["not", "a", "transaction"]])
        with self.assertRaises(ValueError):
            pm.generate_mutation_report(policy, "not-a-list")


class MutationReportTests(unittest.TestCase):
    def setUp(self):
        self.policy = pm.normalize_policy(base_policy(
            allow_write=["src/**"],
            deny_write=["**/.env", "**/*.pem"],
            allow_delete=False,
            max_files_changed=4,
            max_bytes_changed=100,
            commit_only_on_success=True,
            capture_previews=False,
            allow_process_create=False,
            max_workspace_files=20,
            max_workspace_bytes=1000,
            preview_bytes=16,
        ))
        self.tx = tx([("modified", "src/a.rs", 10)])

    def test_summary_is_internally_consistent(self):
        report = pm.generate_mutation_report(self.policy, [self.tx], case_insensitive=False)
        s = report["summary"]
        self.assertEqual(report["schema"], "qat-aegis.policy-mutation-report/1")
        self.assertEqual(report["original"]["outcome"], "allow")
        self.assertEqual(report["policy"]["digest"], pm.policy_hash(self.policy))
        self.assertEqual(s["mutants_total"], len(report["mutants"]))
        self.assertEqual(s["mutants_total"], s["mutants_valid"] + s["mutants_invalid"])
        self.assertEqual(s["decision_relevant_valid"], s["decision_relevant_killed"] + s["decision_relevant_survived"])
        self.assertEqual(sum(s["survived_by_field"].values()), s["decision_relevant_survived"])
        self.assertEqual(sum(s["killed_by_field"].values()), s["decision_relevant_killed"])
        self.assertEqual(len(report["surviving_decision_mutants"]), s["decision_relevant_survived"])
        self.assertTrue(0.0 <= s["decision_mutation_score"] <= 1.0)
        self.assertTrue(report["report_digest"].startswith("sha256:"))
        body = dict(report)
        digest = body.pop("report_digest")
        self.assertEqual(digest, "sha256:" + hashlib.sha256(pm.canonical_json(body, allow_floats=True).encode("utf-8")).hexdigest())

    def test_boundary_and_relaxation_mutants(self):
        report = pm.generate_mutation_report(self.policy, [self.tx], case_insensitive=False)
        # max_bytes 100 -> 9 blocks the same 10-byte transaction: killed.
        killed = by_field_to(report, "max_bytes_changed", 9)
        self.assertTrue(killed["killed"])
        self.assertEqual(killed["kill_kind"], "decision_changed")
        self.assertEqual(killed["mutant_outcome"], "block")
        self.assertIn("max_bytes_changed_exceeded", killed["mutant_reasons"])
        # max_bytes 100 -> 10 still allows 10 bytes because the check is strict >: survives.
        boundary = by_field_to(report, "max_bytes_changed", 10)
        self.assertTrue(boundary["surviving"])
        self.assertEqual(boundary["mutant_outcome"], "allow")
        self.assertEqual(boundary["equivalence"], "decision_equivalent_on_observations")
        # relaxation to unbounded survives on this tiny transaction.
        unbounded = by_field_to(report, "max_bytes_changed", pm.MAX_SAFE_INTEGER)
        self.assertTrue(unbounded["surviving"])

    def test_invalid_and_valid_mutants(self):
        report = pm.generate_mutation_report(self.policy, [self.tx], case_insensitive=False)
        zero_files = by_field_to(report, "max_files_changed", 0)
        self.assertFalse(zero_files["valid"])
        self.assertTrue(zero_files["killed"])
        self.assertEqual(zero_files["kill_kind"], "validation_rejected")
        # max_files_changed 4 -> 3 is valid and survives (1 file changed).
        relaxed = by_field_to(report, "max_files_changed", 3)
        self.assertTrue(relaxed["valid"])
        self.assertTrue(relaxed["surviving"])

    def test_allow_write_drop_widening_and_deny_mutants(self):
        report = pm.generate_mutation_report(self.policy, [self.tx], case_insensitive=False)
        drops = [m for m in report["mutants"] if m["field"] == "allow_write" and m["operation"] == "drop_pattern"]
        self.assertEqual(len(drops), 1)
        self.assertTrue(drops[0]["killed"])
        self.assertEqual(drops[0]["mutant_outcome"], "block")
        self.assertIn("write_not_allowed", drops[0]["mutant_reasons"])
        widen = [m for m in report["mutants"] if m["field"] == "allow_write" and m["operation"] == "widen_to_all"][0]
        self.assertTrue(widen["surviving"])  # original already allowed; oracle cannot see extra permission
        deny_drops = [m for m in report["mutants"] if m["field"] == "deny_write" and m["operation"] == "drop_pattern"]
        self.assertEqual(len(deny_drops), 2)
        self.assertTrue(all(m["surviving"] for m in deny_drops))
        append_all = [m for m in report["mutants"] if m["field"] == "deny_write" and m["operation"] == "append_all"][0]
        self.assertTrue(append_all["killed"])
        self.assertEqual(append_all["mutant_reasons"], ["denied_path"])

    def test_non_decision_fields_are_labelled_outside_decision_oracle(self):
        report = pm.generate_mutation_report(self.policy, [self.tx], case_insensitive=False)
        for field in ("allow_process_create", "capture_previews", "preview_bytes", "copy_excludes", "max_workspace_files", "max_workspace_bytes"):
            candidates = [m for m in report["mutants"] if m["field"] == field and m["valid"]]
            self.assertTrue(candidates, field)
            for mutant in candidates:
                self.assertTrue(mutant["surviving"], f"{field} unexpectedly killed by decision oracle")
                self.assertFalse(mutant["decision_relevant"])
                self.assertEqual(mutant["equivalence"], "outside_decision_oracle")
                self.assertTrue(mutant.get("observed_elsewhere"))

    def test_decision_relevant_survivors_and_multi_transaction_kill(self):
        # allow_delete=false; transaction has no delete -> flipping to true survives.
        single = pm.generate_mutation_report(self.policy, [self.tx], case_insensitive=False)
        flip = [m for m in single["mutants"] if m["field"] == "allow_delete"][0]
        self.assertTrue(flip["surviving"])
        self.assertEqual(flip["equivalence"], "decision_equivalent_on_observations")
        self.assertIn(flip["mutant_id"], [m["mutant_id"] for m in single["surviving_decision_mutants"]])
        # add a blocked delete transaction: under the mutant it becomes allowed -> killed on tx index 1.
        delete_tx = tx([("deleted", "src/a.rs", 1)])
        single_orig = single["original"]["outcome"]
        self.assertEqual(single_orig, "allow")
        multi = pm.generate_mutation_report(self.policy, [self.tx, delete_tx], case_insensitive=False)
        flip_multi = [m for m in multi["mutants"] if m["field"] == "allow_delete"][0]
        self.assertTrue(flip_multi["killed"])
        self.assertEqual(flip_multi["killed_on_transactions"], [1])
        self.assertEqual(multi["transactions"][1]["outcome"], "block")
        self.assertEqual(multi["transactions"][1]["reasons"], ["delete_not_allowed"])
        self.assertGreaterEqual(multi["summary"]["decision_relevant_killed"], single["summary"]["decision_relevant_killed"] + 1)

    def test_id_mutant_is_metadata_only(self):
        report = pm.generate_mutation_report(self.policy, [self.tx], case_insensitive=False)
        id_mutants = [m for m in report["mutants"] if m["field"] == "id"]
        self.assertEqual(len(id_mutants), 1)
        self.assertTrue(id_mutants[0]["surviving"])
        self.assertEqual(id_mutants[0]["equivalence"], "outside_decision_oracle")


class CliTests(unittest.TestCase):
    def test_cli_reads_bundle_fixtures_and_emits_summary(self):
        allowed = str(REPO_ROOT / "examples" / "aegis-demo" / "allowed.aegis.json")
        blocked = str(REPO_ROOT / "examples" / "aegis-demo" / "blocked.aegis.json")
        proc = subprocess.run(
            [sys.executable, str(TOOL_DIR / "policy_mutation.py"), "--transaction", allowed, "--transaction", blocked, "--case-sensitive", "--summary"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["schema"], "qat-aegis.policy-mutation-report/1")
        self.assertEqual(summary["original"], "allow")
        self.assertEqual(summary["summary"]["mutants_total"], summary["summary"]["mutants_valid"] + summary["summary"]["mutants_invalid"])
        self.assertGreater(summary["summary"]["decision_relevant_killed"], 0)


if __name__ == "__main__":
    unittest.main()
