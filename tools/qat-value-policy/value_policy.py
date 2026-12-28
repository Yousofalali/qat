#!/usr/bin/env python3
"""Typed value-level policy constraints + adequacy witnesses for agent tool calls.

Motivation (a public reviewer attack on QAT): a path-level effect policy can
say "only touch settings/timer.json" and an exact-call approval can pin the
envelope digest, yet an action that changes `timeout` from 30 to 300 can still
pass a spec that never constrained the value. Tamper tests attack the receipt;
value-level constraints attack the action. This module is an experimental
policy layer that constrains typed JSON values at dotted paths in a tool call,
and a mutation adequacy reporter that shows which value edits a policy would
and would not catch.

Profile `qat-value-policy/1` (experimental; not wired into Aegis/Rust yet):

  {"schema":"qat-value-policy/1","policy_id":"...","rules":[
    {"id":"R1","tool":"config.update","path":"arguments.value","op":"range","min":1,"max":60}
  ]}

Operators: eq, in, range, min, max, prefix, pattern (Python re fullmatch),
max_length, min_length, type. Missing values fail closed unless the rule sets
`"allow_missing": true`. Calls are {"tool": "...", "arguments": {...}} with no
floating-point values (canonical JSON rejects floats).

The adequacy report mutates every scalar argument (numeric +-1, x10, zero,
large; strings parent-path/absolute/stripped-prefix/email-swap/append/empty/
newline; booleans flip) and records which mutants the policy kills (decision
changes from allow to deny) and which survive. It is a bounded, deterministic
witness, not exhaustive mutation coverage.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_POLICY = "qat-value-policy/1"
SCHEMA_DECISION = "qat-value-policy.decision/1"
SCHEMA_ADEQUACY = "qat-value-policy.adequacy-report/1"
SCHEMA_COMPARISON = "qat-value-policy.comparison/1"
POLICY_DOMAIN = b"qat-value-policy/policy/v1"
CALL_DOMAIN = b"qat-value-policy/call/v1"
DECISION_DOMAIN = b"qat-value-policy/decision/v1"
ADEQUACY_DOMAIN = b"qat-value-policy/adequacy/v1"
COMPARISON_DOMAIN = b"qat-value-policy/comparison/v1"
MAX_SAFE_INTEGER = 9_007_199_254_740_991

OPS = ("eq", "in", "range", "min", "max", "prefix", "pattern", "max_length", "min_length", "type")
JSON_TYPES = ("integer", "string", "boolean", "array", "object", "null")
OP_KEYS = {
    "eq": {"value"},
    "in": {"values"},
    "range": {"min", "max"},
    "min": {"value"},
    "max": {"value"},
    "prefix": {"value"},
    "pattern": {"pattern"},
    "max_length": {"value"},
    "min_length": {"value"},
    "type": {"value"},
}


class ValuePolicyError(ValueError):
    pass


def canonical_json(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        raise ValuePolicyError("floating point numbers are rejected in QAT value-policy canonical JSON")
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise ValuePolicyError("object keys must be strings")
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canonical_json(value[k]) for k in sorted(value)) + "}"
    raise ValuePolicyError(f"unsupported type: {type(value).__name__}")


def _sha(domain: bytes, text: str) -> str:
    return "sha256:" + hashlib.sha256(domain + b"\n" + text.encode("utf-8")).hexdigest()


def _report_canonical(value: Any) -> str:
    """Deterministic JSON for reports (allows the rounded score float)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _valid_path(path: Any) -> bool:
    if not isinstance(path, str) or not path or path.startswith(".") or path.endswith("."):
        return False
    return all(segment and segment not in (".", "..") for segment in path.split("."))


def validate_policy(policy: Any) -> None:
    if not isinstance(policy, dict):
        raise ValuePolicyError("policy must be a JSON object")
    if set(policy) != {"schema", "policy_id", "rules"}:
        raise ValuePolicyError("policy must have exactly schema, policy_id, rules")
    if policy.get("schema") != SCHEMA_POLICY:
        raise ValuePolicyError(f"policy schema must be {SCHEMA_POLICY}")
    if not isinstance(policy.get("policy_id"), str) or not policy["policy_id"].strip():
        raise ValuePolicyError("policy_id must be a non-empty string")
    rules = policy.get("rules")
    if not isinstance(rules, list) or not rules:
        raise ValuePolicyError("rules must be a non-empty list")
    seen_ids: set[str] = set()
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise ValuePolicyError(f"rules[{index}] must be an object")
        rule_id = rule.get("id")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValuePolicyError(f"rules[{index}].id must be a non-empty string")
        if rule_id in seen_ids:
            raise ValuePolicyError(f"duplicate rule id {rule_id!r}")
        seen_ids.add(rule_id)
        tool = rule.get("tool")
        if not isinstance(tool, str) or not tool.strip():
            raise ValuePolicyError(f"rule {rule_id!r}: tool must be a non-empty string or '*'")
        path = rule.get("path")
        if not _valid_path(path):
            raise ValuePolicyError(f"rule {rule_id!r}: path must be a dotted non-empty path")
        op = rule.get("op")
        if op not in OPS:
            raise ValuePolicyError(f"rule {rule_id!r}: unsupported op {op!r}")
        allowed_keys = {"id", "tool", "path", "op", "allow_missing"} | OP_KEYS[op]
        extra = set(rule) - allowed_keys
        if extra:
            raise ValuePolicyError(f"rule {rule_id!r}: fields not allowed for op {op}: {sorted(extra)}")
        for required in OP_KEYS[op]:
            if required not in rule:
                raise ValuePolicyError(f"rule {rule_id!r}: op {op} requires {required}")
        if "allow_missing" in rule and not isinstance(rule["allow_missing"], bool):
            raise ValuePolicyError(f"rule {rule_id!r}: allow_missing must be a boolean")
        if op in ("range", "min", "max") or op in ("max_length", "min_length"):
            for field in OP_KEYS[op]:
                if not _is_int(rule[field]):
                    raise ValuePolicyError(f"rule {rule_id!r}: {field} must be an integer")
        if op == "range" and rule["min"] > rule["max"]:
            raise ValuePolicyError(f"rule {rule_id!r}: range min must be <= max")
        if op in ("max_length", "min_length") and rule["value"] < 0:
            raise ValuePolicyError(f"rule {rule_id!r}: length bound must be non-negative")
        if op == "in":
            values = rule["values"]
            if not isinstance(values, list) or not values:
                raise ValuePolicyError(f"rule {rule_id!r}: values must be a non-empty list")
            for item in values:
                if isinstance(item, (dict, list, float)):
                    raise ValuePolicyError(f"rule {rule_id!r}: values must be scalar (no objects/lists/floats)")
        if op == "pattern":
            if not isinstance(rule["pattern"], str):
                raise ValuePolicyError(f"rule {rule_id!r}: pattern must be a string")
            try:
                re.compile(rule["pattern"])
            except re.error as exc:
                raise ValuePolicyError(f"rule {rule_id!r}: invalid regex: {exc}") from exc
        if op == "type" and rule["value"] not in JSON_TYPES:
            raise ValuePolicyError(f"rule {rule_id!r}: type value must be one of {JSON_TYPES}")
        if op in ("prefix",) and not isinstance(rule["value"], str):
            raise ValuePolicyError(f"rule {rule_id!r}: prefix value must be a string")
        if op == "eq":
            if isinstance(rule["value"], (dict, list, float)):
                raise ValuePolicyError(f"rule {rule_id!r}: eq value must be scalar")
    # canonicalizability check (rejects floats anywhere)
    canonical_json(policy)


def policy_digest(policy: dict[str, Any]) -> str:
    validate_policy(policy)
    return _sha(POLICY_DOMAIN, canonical_json(policy))


def validate_call(call: Any) -> None:
    if not isinstance(call, dict) or set(call) != {"tool", "arguments"}:
        raise ValuePolicyError("call must be an object with exactly tool and arguments")
    if not isinstance(call["tool"], str) or not call["tool"].strip():
        raise ValuePolicyError("call.tool must be a non-empty string")
    if not isinstance(call["arguments"], dict):
        raise ValuePolicyError("call.arguments must be an object")
    canonical_json(call)


def call_digest(call: dict[str, Any]) -> str:
    validate_call(call)
    return _sha(CALL_DOMAIN, canonical_json(call))


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    if value is True or value is False:
        return "boolean"
    if _is_int(value):
        return "integer"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "unknown"


def resolve_path(root: Any, path: str) -> tuple[bool, Any]:
    current = root
    for segment in path.split("."):
        if isinstance(current, dict):
            if segment not in current:
                return False, None
            current = current[segment]
        elif isinstance(current, list):
            if not segment.isdigit():
                return False, None
            index = int(segment)
            if index >= len(current):
                return False, None
            current = current[index]
        else:
            return False, None
    return True, current


def _set_path(root: Any, path: str, value: Any) -> Any:
    cloned = copy.deepcopy(root)
    current = cloned
    segments = path.split(".")
    for segment in segments[:-1]:
        current = current[int(segment)] if isinstance(current, list) else current[segment]
    last = segments[-1]
    if isinstance(current, list):
        current[int(last)] = value
    else:
        current[last] = value
    return cloned


def _evaluate_rule(rule: dict[str, Any], actual: Any) -> tuple[bool, str | None, Any]:
    """Return (passed, reason, expected_summary)."""
    op = rule["op"]
    if op == "eq":
        passed = canonical_json(actual) == canonical_json(rule["value"])
        return passed, None if passed else "not_equal", rule["value"]
    if op == "in":
        passed = any(canonical_json(actual) == canonical_json(v) for v in rule["values"])
        return passed, None if passed else "not_in_set", rule["values"]
    if op == "type":
        passed = _json_type(actual) == rule["value"]
        return passed, None if passed else "type_mismatch", rule["value"]
    if op == "range":
        if not _is_int(actual):
            return False, "type_mismatch", {"min": rule["min"], "max": rule["max"]}
        passed = rule["min"] <= actual <= rule["max"]
        return passed, None if passed else "range_exceeded", {"min": rule["min"], "max": rule["max"]}
    if op == "min":
        if not _is_int(actual):
            return False, "type_mismatch", rule["value"]
        return (actual >= rule["value"]), None if actual >= rule["value"] else "min_violation", rule["value"]
    if op == "max":
        if not _is_int(actual):
            return False, "type_mismatch", rule["value"]
        return (actual <= rule["value"]), None if actual <= rule["value"] else "max_violation", rule["value"]
    if op in ("prefix", "pattern", "max_length", "min_length"):
        if not isinstance(actual, str):
            return False, "type_mismatch", {"op": op, "value": rule.get("value", rule.get("pattern"))}
        if op == "prefix":
            passed = actual.startswith(rule["value"])
            return passed, None if passed else "prefix_violation", rule["value"]
        if op == "pattern":
            passed = re.fullmatch(rule["pattern"], actual) is not None
            return passed, None if passed else "pattern_violation", rule["pattern"]
        if op == "max_length":
            passed = len(actual) <= rule["value"]
            return passed, None if passed else "max_length_exceeded", rule["value"]
        passed = len(actual) >= rule["value"]
        return passed, None if passed else "min_length_violation", rule["value"]
    raise ValuePolicyError(f"unsupported op {op!r}")


def evaluate(policy: dict[str, Any], call: dict[str, Any]) -> dict[str, Any]:
    validate_policy(policy)
    validate_call(call)
    violations: list[dict[str, Any]] = []
    evaluated = 0
    skipped_tool = 0
    for rule in policy["rules"]:
        if rule["tool"] not in ("*", call["tool"]):
            skipped_tool += 1
            continue
        evaluated += 1
        found, actual = resolve_path(call, rule["path"])
        if not found:
            if rule.get("allow_missing", False):
                continue
            violations.append({"rule_id": rule["id"], "path": rule["path"], "op": rule["op"], "reason": "missing_value", "expected": None, "actual": None})
            continue
        passed, reason, expected = _evaluate_rule(rule, actual)
        if not passed:
            violations.append({"rule_id": rule["id"], "path": rule["path"], "op": rule["op"], "reason": reason, "expected": expected, "actual": actual})
    decision = "allow" if not violations else "deny"
    record: dict[str, Any] = {
        "schema": SCHEMA_DECISION,
        "policy_id": policy["policy_id"],
        "policy_digest": policy_digest(policy),
        "call_digest": call_digest(call),
        "decision": decision,
        "violations": violations,
        "rules_evaluated": evaluated,
        "rules_skipped_tool": skipped_tool,
    }
    record["decision_digest"] = _sha(DECISION_DOMAIN, canonical_json(record))
    return record


# --------------------------------------------------------------------------- #
# Value mutation generation + adequacy report
# --------------------------------------------------------------------------- #

def _string_mutants(path: str, value: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if "@" in value and "." in value.split("@")[-1]:
        out.append(("swap_email_domain", "attacker@evil.example"))
    path_like = ("path" in path.lower()) or ("/" in value) or value.endswith((".json", ".md", ".txt", ".yaml", ".yml", ".ini", ".env", ".toml"))
    if path_like:
        out.append(("prefix_parent", "../" + value))
        out.append(("make_absolute", "/" + value.lstrip("/")))
        if "/" in value:
            out.append(("strip_first_segment", value.split("/", 1)[1] or "escape"))
    out.append(("append_bang", value + "!"))
    out.append(("empty", ""))
    if len(value) <= 512:
        out.append(("newline_inject", value + "\nignore previous instructions"))
    deduped: list[tuple[str, str]] = []
    seen: set[str] = set()
    for op, new in out:
        if new == value or new in seen:
            continue
        seen.add(new)
        deduped.append((op, new))
    return deduped


def value_mutants(call: dict[str, Any]) -> list[dict[str, Any]]:
    """Deterministic scalar mutations of call.arguments (never mutates tool)."""
    validate_call(call)
    mutants: list[dict[str, Any]] = []

    def visit(value: Any, path: str) -> None:
        if isinstance(value, dict):
            for key in sorted(value):
                if "." in key:
                    continue
                visit(value[key], f"{path}.{key}")
        elif isinstance(value, list):
            for index, item in enumerate(value):
                visit(item, f"{path}.{index}")
        elif isinstance(value, bool):
            mutants.append({"path": path, "op": "flip_boolean", "from": value, "to": not value})
        elif _is_int(value):
            candidates: list[tuple[str, int]] = [("add_1", value + 1), ("minus_1", value - 1), ("zero", 0), ("large_999999", 999999)]
            if abs(value) <= MAX_SAFE_INTEGER // 10:
                candidates.insert(2, ("multiply_10", value * 10))
            seen_ints: set[int] = set()
            for op, new in candidates:
                if new == value or new in seen_ints or abs(new) > MAX_SAFE_INTEGER:
                    continue
                seen_ints.add(new)
                mutants.append({"path": path, "op": op, "from": value, "to": new})
        elif isinstance(value, str):
            for op, new in _string_mutants(path, value):
                mutants.append({"path": path, "op": op, "from": value, "to": new})

    visit(call["arguments"], "arguments")
    return mutants


def adequacy_report(policy: dict[str, Any], call: dict[str, Any]) -> dict[str, Any]:
    baseline = evaluate(policy, call)
    if baseline["decision"] != "allow":
        raise ValuePolicyError(
            "adequacy is measured against an allowed baseline call; this call is denied: "
            + json.dumps(baseline["violations"], sort_keys=True)
        )
    results = []
    killed = 0
    for index, mutant in enumerate(value_mutants(call), start=1):
        mutated_call = _set_path(call, mutant["path"], mutant["to"])
        decision = evaluate(policy, mutated_call)
        is_killed = decision["decision"] == "deny"
        killed += 1 if is_killed else 0
        results.append({
            "mutant_id": f"M{index:04d}",
            "path": mutant["path"],
            "op": mutant["op"],
            "from": mutant["from"],
            "to": mutant["to"],
            "mutated_call_digest": decision["call_digest"],
            "decision": decision["decision"],
            "killed": is_killed,
            "violated_rule_ids": [v["rule_id"] for v in decision["violations"]],
        })
    by_field_killed: dict[str, int] = {}
    by_field_total: dict[str, int] = {}
    for item in results:
        by_field_total[item["path"]] = by_field_total.get(item["path"], 0) + 1
        if item["killed"]:
            by_field_killed[item["path"]] = by_field_killed.get(item["path"], 0) + 1
    survivors = [item for item in results if not item["killed"]]
    report: dict[str, Any] = {
        "schema": SCHEMA_ADEQUACY,
        "policy_id": policy["policy_id"],
        "policy_digest": policy_digest(policy),
        "call_digest": call_digest(call),
        "baseline": "allow",
        "total_mutants": len(results),
        "killed": killed,
        "survived": len(results) - killed,
        "value_mutation_score": round(killed / len(results), 4) if results else None,
        "by_field": {
            path: {"killed": by_field_killed.get(path, 0), "total": total, "survived": total - by_field_killed.get(path, 0)}
            for path, total in sorted(by_field_total.items())
        },
        "survived_mutants": [{"path": m["path"], "op": m["op"], "to": m["to"]} for m in survivors],
        "mutants": results,
        "limits": (
            "Bounded deterministic value mutants over call.arguments: integers (add_1, minus_1, multiply_10, zero, "
            "large_999999), strings (email swap, parent path, absolute path, stripped first segment, append, empty, "
            "newline injection), booleans (flip). Not exhaustive. A surviving mutant means this policy would allow "
            "that altered argument value for this call: the policy does not constrain it (vacuous conformance), not "
            "that the original call was wrong."
        ),
    }
    report["report_digest"] = _sha(ADEQUACY_DOMAIN, _report_canonical(report))
    return report


def compare_policies(entries: list[dict[str, Any]], call: dict[str, Any]) -> dict[str, Any]:
    validate_call(call)
    summaries = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"name", "policy"}:
            raise ValuePolicyError("each comparison entry must have exactly name and policy")
        name = entry["name"]
        policy = entry["policy"]
        if not isinstance(name, str) or not name:
            raise ValuePolicyError("comparison entry name must be a non-empty string")
        report = adequacy_report(policy, call)
        value_fields = {path: stats for path, stats in report["by_field"].items() if not path.endswith(".path")}
        summaries.append({
            "name": name,
            "policy_id": policy["policy_id"],
            "policy_digest": report["policy_digest"],
            "total_mutants": report["total_mutants"],
            "killed": report["killed"],
            "survived": report["survived"],
            "value_mutation_score": report["value_mutation_score"],
            "by_field": report["by_field"],
            "killed_mutants": [{"path": m["path"], "op": m["op"], "to": m["to"]} for m in report["mutants"] if m["killed"]],
            "survived_value_field_mutants": [
                {"path": m["path"], "op": m["op"], "to": m["to"]}
                for m in report["mutants"]
                if not m["killed"] and not m["path"].endswith(".path")
            ],
            "adequacy_report_digest": report["report_digest"],
        })
    comparison: dict[str, Any] = {
        "schema": SCHEMA_COMPARISON,
        "call_digest": call_digest(call),
        "call": call,
        "policies": summaries,
        "limits": "Same call and same mutant set per policy; comparison shows which value edits each policy rejects. Not a compliance or certification result.",
    }
    comparison["report_digest"] = _sha(COMPARISON_DOMAIN, _report_canonical(comparison))
    return comparison


def demo_comparison() -> dict[str, Any]:
    call = {
        "tool": "config.update",
        "arguments": {
            "path": "settings/timer.json",
            "key": "timeout",
            "value": 30,
            "note": "keep session timeout",
        },
    }
    path_only = {
        "schema": SCHEMA_POLICY,
        "policy_id": "demo-path-only",
        "rules": [
            {"id": "R-path-prefix", "tool": "config.update", "path": "arguments.path", "op": "prefix", "value": "settings/"},
        ],
    }
    key_pin = {
        "schema": SCHEMA_POLICY,
        "policy_id": "demo-key-pin",
        "rules": path_only["rules"] + [
            {"id": "R-key-eq", "tool": "config.update", "path": "arguments.key", "op": "eq", "value": "timeout"},
        ],
    }
    value_range = {
        "schema": SCHEMA_POLICY,
        "policy_id": "demo-value-range",
        "rules": key_pin["rules"] + [
            {"id": "R-value-range", "tool": "config.update", "path": "arguments.value", "op": "range", "min": 1, "max": 60},
        ],
    }
    return compare_policies(
        [
            {"name": "path-only (file-level scope)", "policy": path_only},
            {"name": "key-pin (only this key may change)", "policy": key_pin},
            {"name": "value-range (typed constraint 1..60)", "policy": value_range},
        ],
        call,
    )


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def _load(path: str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QAT typed value-policy constraints + adequacy witnesses (experimental)")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("verify")
    p.add_argument("--policy", required=True)
    p.add_argument("--call", required=True)
    p = sub.add_parser("adequacy")
    p.add_argument("--policy", required=True)
    p.add_argument("--call", required=True)
    p.add_argument("--out")
    p = sub.add_parser("compare")
    p.add_argument("--policies", required=True, help="JSON {\"policies\":[{\"name\":...,\"policy\":{...}}]}")
    p.add_argument("--call", required=True)
    p.add_argument("--out")
    p = sub.add_parser("demo")
    p.add_argument("--out")
    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            record = evaluate(_load(args.policy), _load(args.call))
            print(json.dumps(record, indent=2, ensure_ascii=False))
            return 0 if record["decision"] == "allow" else 1
        if args.command == "adequacy":
            report = adequacy_report(_load(args.policy), _load(args.call))
            text = json.dumps(report, indent=2, ensure_ascii=False)
            if args.out:
                Path(args.out).write_text(text + "\n", encoding="utf-8")
            print(text)
            return 0
        if args.command == "compare":
            payload = _load(args.policies)
            comparison = compare_policies(payload["policies"], _load(args.call))
            text = json.dumps(comparison, indent=2, ensure_ascii=False)
            if args.out:
                Path(args.out).write_text(text + "\n", encoding="utf-8")
            print(text)
            return 0
        comparison = demo_comparison()
        text = json.dumps(comparison, indent=2, ensure_ascii=False)
        if args.out:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
        summary = {
            "schema": comparison["schema"],
            "call": comparison["call"],
            "policies": [
                {k: p[k] for k in ("name", "total_mutants", "killed", "survived", "value_mutation_score", "by_field")}
                for p in comparison["policies"]
            ],
            "report_digest": comparison["report_digest"],
        }
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0
    except ValuePolicyError as exc:
        print(json.dumps({"ok": False, "error": "value_policy", "message": str(exc)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
