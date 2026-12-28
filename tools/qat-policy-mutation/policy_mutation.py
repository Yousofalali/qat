#!/usr/bin/env python3
"""Policy-adequacy mutation reporter for QAT Aegis effect policies.

Given an `qat-aegis.policy/1` policy and one or more observed transactions
(effects + execution facts, or a full `qat-aegis.bundle/1` receipt), this tool:

  1. re-evaluates the recorded decision with a faithful Python port of
     `qat_aegis::receipt::evaluate_effects_with_case` and the Aegis glob
     matcher;
  2. generates typed mutants of the bounded policy fields (numeric limits,
     boolean switches, glob lists);
  3. reports, per mutant, whether the observed evidence *kills* it (decision
     outcome or reason list changes on at least one transaction, or the mutant
     policy is structurally invalid) or whether it *survives* (same observable
     decision). Surviving mutants show which policy boundaries the observed
     transaction never exercised.

It does not prove policy correctness or completeness. It is a measurement of
how much a given evidence set constrains the policy that produced it.
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import sys
from pathlib import Path
from typing import Any

SCHEMA_POLICY = "qat-aegis.policy/1"
SCHEMA_REPORT = "qat-aegis.policy-mutation-report/1"
MAX_SAFE_INTEGER = 9_007_199_254_740_991
POLICY_DOMAIN = "qat-aegis/policy/v1"

DEFAULT_ALLOW_WRITE = ["src/**", "docs/**", "tests/**", "README.md"]
DEFAULT_DENY_WRITE = [
    "**/.env", "**/.env.*", "**/.git/**", "**/.ssh/**", "**/id_rsa*", "**/id_ed25519*",
    "**/*.pem", "**/*.key", "**/.qat/**", "**/.aegis/**", "**/secrets/**", "**/credentials*",
]
DEFAULT_COPY_EXCLUDES = [
    "**/.git/**", "**/target/**", "**/node_modules/**", "**/.qat/**", "**/.aegis/**",
    "**/.env", "**/.env.*", "**/.ssh/**", "**/id_rsa*", "**/id_ed25519*", "**/*.pem",
    "**/*.key", "**/secrets/**", "**/credentials*",
]

DEFAULT_POLICY: dict[str, Any] = {
    "schema": SCHEMA_POLICY,
    "id": "qat-aegis/default",
    "allow_write": list(DEFAULT_ALLOW_WRITE),
    "deny_write": list(DEFAULT_DENY_WRITE),
    "allow_delete": False,
    "max_files_changed": 64,
    "max_bytes_changed": 2 * 1024 * 1024,
    "allow_process_create": False,
    "capture_previews": False,
    "preview_bytes": 1024,
    "copy_excludes": list(DEFAULT_COPY_EXCLUDES),
    "max_workspace_files": 2000,
    "max_workspace_bytes": 64 * 1024 * 1024,
    "commit_only_on_success": True,
}

POLICY_FIELDS = set(DEFAULT_POLICY) | {"capture_previews"}
NUMERIC_FIELDS = ["max_files_changed", "max_bytes_changed", "max_workspace_files", "max_workspace_bytes", "preview_bytes"]
BOOL_FIELDS = ["allow_delete", "allow_process_create", "capture_previews", "commit_only_on_success"]
LIST_FIELDS = ["allow_write", "deny_write", "copy_excludes"]

# Fields that `evaluate_effects` actually consumes, and where the others are
# observed (or not) instead.
DECISION_RELEVANT = {
    "allow_write": True,
    "deny_write": True,
    "allow_delete": True,
    "max_files_changed": True,
    "max_bytes_changed": True,
    "commit_only_on_success": True,
    "allow_process_create": False,
    "capture_previews": False,
    "preview_bytes": False,
    "copy_excludes": False,
    "max_workspace_files": False,
    "max_workspace_bytes": False,
    "id": False,
}
OBSERVED_ELSEWHERE = {
    "allow_process_create": "process confinement gate (engine), not evaluate_effects",
    "capture_previews": "receipt content (preview capture), not the decision",
    "preview_bytes": "receipt preview length (engine), not the decision",
    "copy_excludes": "trial workspace snapshot pre-flight, not the decision",
    "max_workspace_files": "workspace snapshot pre-flight, not the decision",
    "max_workspace_bytes": "workspace snapshot pre-flight, not the decision",
    "id": "policy label only",
}

_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


# --------------------------------------------------------------------------- #
# Aegis glob port (crates/qat-aegis/src/glob.rs)
# --------------------------------------------------------------------------- #

def normalize(path: str) -> str:
    value = path.replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    return value.rstrip("/")


def _fold(value: str, case_insensitive: bool) -> str:
    return value.translate(_ASCII_LOWER) if case_insensitive else value


def _segment_matches(pattern: str, text: str) -> bool:
    # The Rust matcher operates on UTF-8 bytes, so `?` counts one byte, not
    # one Unicode code point (e.g. `é` needs `??`).
    p = pattern.encode("utf-8")
    t = text.encode("utf-8")
    n, m = len(p), len(t)
    dp = [[False] * (m + 1) for _ in range(n + 1)]
    dp[0][0] = True
    for i in range(1, n + 1):
        if p[i - 1] == 0x2A:  # '*'
            dp[i][0] = dp[i - 1][0]
    for i in range(1, n + 1):
        for j in range(1, m + 1):
            ch = p[i - 1]
            if ch == 0x2A:  # '*'
                dp[i][j] = dp[i - 1][j] or dp[i][j - 1]
            elif ch == 0x3F:  # '?'
                dp[i][j] = dp[i - 1][j - 1]
            else:
                dp[i][j] = ch == t[j - 1] and dp[i - 1][j - 1]
    return dp[n][m]


def _segments_match(pattern: list[str], path: list[str]) -> bool:
    p_len, s_len = len(pattern), len(path)
    dp = [[False] * (s_len + 1) for _ in range(p_len + 1)]
    dp[p_len][s_len] = True
    for i in range(p_len - 1, -1, -1):
        for j in range(s_len, -1, -1):
            if pattern[i] == "**":
                dp[i][j] = dp[i + 1][j] or (j < s_len and dp[i][j + 1])
            else:
                dp[i][j] = j < s_len and _segment_matches(pattern[i], path[j]) and dp[i + 1][j + 1]
    return dp[0][0]


def matches_with(pattern: str, path: str, case_insensitive: bool) -> bool:
    pattern = _fold(normalize(pattern), case_insensitive)
    path = _fold(normalize(path), case_insensitive)
    if path.startswith("/") or any(segment in ("..", ".") for segment in path.split("/")):
        return False
    p = [segment for segment in pattern.split("/") if segment]
    s = [segment for segment in path.split("/") if segment]
    if not p:
        return not s
    return _segments_match(p, s)


def matches_any(patterns: list[str], path: str, case_insensitive: bool) -> bool:
    return any(matches_with(pattern, path, case_insensitive) for pattern in patterns)


# --------------------------------------------------------------------------- #
# Policy load / validation / hash
# --------------------------------------------------------------------------- #

def canonical_json(value: Any, *, allow_floats: bool = False) -> str:
    """Compact, recursively key-sorted JSON (matches qat_ledger::canonical_json for policy shapes)."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not allow_floats:
            raise ValueError("floats are not valid in Aegis policies")
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError("non-finite float")
        return json.dumps(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(item, allow_floats=allow_floats) for item in value) + "]"
    if isinstance(value, dict):
        items = []
        for key in sorted(value):
            items.append(json.dumps(key, ensure_ascii=False) + ":" + canonical_json(value[key], allow_floats=allow_floats))
        return "{" + ",".join(items) + "}"
    raise ValueError(f"unsupported type: {type(value).__name__}")


def policy_hash(policy: dict[str, Any]) -> str:
    payload = POLICY_DOMAIN + "\n" + canonical_json(policy)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def normalize_policy(raw: dict[str, Any]) -> dict[str, Any]:
    """Apply serde defaults and keep only known fields (unknown fields are reported by validate)."""
    policy = dict(DEFAULT_POLICY)
    for key, value in raw.items():
        policy[key] = value
    return policy


def validate_policy(policy: Any, *, strict_unknown: bool = True) -> list[str]:
    errors: list[str] = []
    if not isinstance(policy, dict):
        return ["policy must be a JSON object"]
    if strict_unknown:
        unknown = sorted(set(policy) - set(DEFAULT_POLICY))
        if unknown:
            errors.append(f"unknown fields refused: {', '.join(unknown)}")
    if policy.get("schema") != SCHEMA_POLICY:
        errors.append(f"unsupported schema {policy.get('schema')!r}")
    if not isinstance(policy.get("id"), str) or not policy.get("id", "").strip():
        errors.append("policy id must be non-empty")
    for field in NUMERIC_FIELDS:
        value = policy.get(field)
        if not isinstance(value, int) or isinstance(value, bool):
            errors.append(f"{field} must be an integer")
            continue
        if value < 0:
            errors.append(f"{field} must be non-negative")
        if value > MAX_SAFE_INTEGER:
            errors.append(f"{field} above 2^53-1 is refused")
    for field in BOOL_FIELDS:
        if not isinstance(policy.get(field), bool):
            errors.append(f"{field} must be a boolean")
    if isinstance(policy.get("max_files_changed"), int) and not isinstance(policy.get("max_files_changed"), bool):
        if policy["max_files_changed"] == 0:
            errors.append("max_files_changed must be greater than zero")
    for field in ("max_workspace_files", "max_workspace_bytes"):
        value = policy.get(field)
        if isinstance(value, int) and not isinstance(value, bool) and value == 0:
            errors.append("workspace limits must be greater than zero")
    if isinstance(policy.get("preview_bytes"), int) and policy["preview_bytes"] > 64 * 1024:
        errors.append("preview_bytes above 65536 is refused")
    for field in LIST_FIELDS:
        patterns = policy.get(field)
        if not isinstance(patterns, list) or not all(isinstance(p, str) for p in patterns):
            errors.append(f"{field} must be a list of strings")
            continue
        for pattern in patterns:
            normal = normalize(pattern)
            if not normal:
                errors.append(f"{field} pattern {pattern!r}: pattern must not be empty")
            elif normal.startswith("/") or ":" in normal:
                errors.append(f"{field} pattern {pattern!r}: pattern must be relative")
            elif any(segment == ".." for segment in normal.split("/")):
                errors.append(f"{field} pattern {pattern!r}: pattern must not contain '..'")
    return errors


# --------------------------------------------------------------------------- #
# Decision evaluation port (crates/qat-aegis/src/receipt.rs)
# --------------------------------------------------------------------------- #

def _execution_from_receipt(execution: dict[str, Any]) -> dict[str, Any]:
    return {
        "exit_code": execution.get("exit_code"),
        "timed_out": bool(execution.get("timed_out", False)),
    }


def normalize_transaction(raw: dict[str, Any]) -> dict[str, Any]:
    """Accept a `qat-aegis.transaction/1` object, a receipt, or a full bundle."""
    if not isinstance(raw, dict):
        raise ValueError("transaction must be a JSON object")
    if isinstance(raw, dict) and "receipt" in raw and isinstance(raw["receipt"], dict):
        raw = raw["receipt"]
    effects_raw = raw.get("effects")
    execution_raw = raw.get("execution")
    if not isinstance(effects_raw, list) or not isinstance(execution_raw, dict):
        raise ValueError("transaction must contain effects[] and execution{}")
    effects = []
    for item in effects_raw:
        if not isinstance(item, dict):
            raise ValueError("each effect must be an object")
        kind = item.get("kind")
        if not isinstance(kind, str) or kind.lower() not in ("created", "modified", "deleted"):
            raise ValueError(f"unsupported effect kind: {kind!r}")
        path = item.get("path")
        if not isinstance(path, str) or not path:
            raise ValueError("effect path must be a non-empty string")
        bytes_changed = item.get("bytes_changed", 0)
        if not isinstance(bytes_changed, int) or isinstance(bytes_changed, bool) or bytes_changed < 0:
            raise ValueError("effect bytes_changed must be a non-negative integer")
        effects.append({"kind": kind.lower(), "path": path, "bytes_changed": bytes_changed})
    execution = _execution_from_receipt(execution_raw)
    if execution["exit_code"] is not None and (not isinstance(execution["exit_code"], int) or isinstance(execution["exit_code"], bool)):
        raise ValueError("execution.exit_code must be an integer or null")
    return {"effects": effects, "execution": execution}


def evaluate(policy: dict[str, Any], transaction: dict[str, Any], *, case_insensitive: bool = False) -> dict[str, Any]:
    """Deterministic port of `evaluate_effects_with_case`."""
    effects_out = []
    decision_reasons: list[str] = []

    def push_unique(reason: str) -> None:
        if reason not in decision_reasons:
            decision_reasons.append(reason)

    for effect in transaction["effects"]:
        reasons: list[str] = []
        if matches_any(policy["deny_write"], effect["path"], case_insensitive):
            reasons.append("denied_path")
        else:
            if not matches_any(policy["allow_write"], effect["path"], case_insensitive):
                reasons.append("write_not_allowed")
            if effect["kind"] == "deleted" and not policy["allow_delete"]:
                reasons.append("delete_not_allowed")
        allowed = not reasons
        effects_out.append({"kind": effect["kind"], "path": effect["path"], "bytes_changed": effect["bytes_changed"], "allowed": allowed, "reasons": reasons})
        for reason in reasons:
            push_unique(reason)

    total_files = len(transaction["effects"])
    total_bytes = sum(effect["bytes_changed"] for effect in transaction["effects"])
    execution = transaction["execution"]
    global_reasons: list[str] = []
    if total_files > policy["max_files_changed"]:
        global_reasons.append("max_files_changed_exceeded")
    if total_bytes > policy["max_bytes_changed"]:
        global_reasons.append("max_bytes_changed_exceeded")
    if execution["timed_out"]:
        global_reasons.append("execution_timed_out")
    elif policy["commit_only_on_success"]:
        succeeded = (not execution["timed_out"]) and execution["exit_code"] == 0
        if not succeeded:
            global_reasons.append("command_exited_nonzero" if execution["exit_code"] is not None else "command_not_successful")
    for reason in global_reasons:
        push_unique(reason)
    outcome = "allow" if all(effect["allowed"] for effect in effects_out) and not global_reasons else "block"
    return {
        "outcome": outcome,
        "reasons": decision_reasons,
        "effects": effects_out,
        "total_files": total_files,
        "total_bytes": total_bytes,
        "global_reasons": global_reasons,
    }


# --------------------------------------------------------------------------- #
# Mutation generation
# --------------------------------------------------------------------------- #

def _mutant(field: str, operation: str, old: Any, new: Any, kind: str, note: str | None = None) -> dict[str, Any]:
    record = {"field": field, "operation": operation, "from": old, "to": new, "kind": kind}
    if note:
        record["note"] = note
    return record


def generate_mutants(policy: dict[str, Any], transactions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    mutants: list[dict[str, Any]] = []
    total_files = [len(tx["effects"]) for tx in transactions]
    total_bytes = [sum(e["bytes_changed"] for e in tx["effects"]) for tx in transactions]
    max_files = max(total_files) if total_files else 0
    max_bytes = max(total_bytes) if total_bytes else 0

    for field in NUMERIC_FIELDS:
        value = policy[field]
        candidates: list[tuple[Any, str]] = []
        if field == "max_files_changed":
            candidates += [
                (max(value - 1, 0), "tighten_by_1"),
                (value + 1, "loosen_by_1"),
                (0, "zero"),
                (value * 2, "double"),
                (max_files, "observed_files_boundary"),
                (max(max_files - 1, 0), "observed_files_minus_1"),
                (MAX_SAFE_INTEGER, "max_safe_integer_unbounded"),
            ]
        elif field == "max_bytes_changed":
            candidates += [
                (max(value - 1, 0), "tighten_by_1"),
                (value + 1, "loosen_by_1"),
                (0, "zero"),
                (value * 2, "double"),
                (max_bytes, "observed_bytes_boundary"),
                (max(max_bytes - 1, 0), "observed_bytes_minus_1"),
                (max_bytes + 1, "observed_bytes_plus_1"),
                (MAX_SAFE_INTEGER, "max_safe_integer_unbounded"),
            ]
        elif field == "preview_bytes":
            candidates += [
                (max(value - 1, 0), "tighten_by_1"),
                (value + 1, "loosen_by_1"),
                (0, "zero"),
                (value * 2, "double"),
                (64 * 1024, "contract_maximum"),
            ]
        else:
            candidates += [
                (max(value - 1, 0), "tighten_by_1"),
                (value + 1, "loosen_by_1"),
                (0, "zero"),
                (value * 2, "double"),
                (MAX_SAFE_INTEGER, "max_safe_integer_unbounded"),
            ]
        seen: set[Any] = set()
        for new, note in candidates:
            if new == value or new in seen or new < 0 or new > MAX_SAFE_INTEGER:
                continue
            seen.add(new)
            mutants.append(_mutant(field, "replace", value, new, "numeric", note))

    for field in BOOL_FIELDS:
        value = policy[field]
        mutants.append(_mutant(field, "flip", value, not value, "boolean"))

    for field in LIST_FIELDS:
        patterns = list(policy[field])
        for index, pattern in enumerate(patterns):
            remaining = patterns[:index] + patterns[index + 1 :]
            mutants.append(_mutant(field, "drop_pattern", patterns, remaining, "glob_list", f"dropped pattern[{index}] {pattern!r}"))
        if patterns:
            mutants.append(_mutant(field, "clear", patterns, [], "glob_list"))
        if field == "allow_write":
            if patterns != ["**"]:
                mutants.append(_mutant(field, "widen_to_all", patterns, ["**"], "glob_list"))
            if patterns and any(p != "**" for p in patterns):
                mutants.append(_mutant(field, "replace_each_with_all", patterns, ["**" for _ in patterns], "glob_list"))
        if field in ("deny_write", "copy_excludes") and patterns != ["**"]:
            mutants.append(_mutant(field, "append_all", patterns, patterns + ["**"], "glob_list"))

    mutants.append(_mutant("id", "replace", policy["id"], policy["id"] + ".mutant", "metadata"))

    deduped: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    for item in mutants:
        key = canonical_json({"field": item["field"], "op": item["operation"], "to": item["to"]})
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped.append(item)
    return deduped


def _decision_signature(decision: dict[str, Any]) -> tuple[str, tuple[str, ...]]:
    return decision["outcome"], tuple(decision["reasons"])


def generate_mutation_report(
    policy: dict[str, Any],
    transactions: list[dict[str, Any]],
    *,
    case_insensitive: bool = False,
) -> dict[str, Any]:
    if not transactions:
        raise ValueError("at least one transaction is required")
    if not isinstance(policy, dict):
        raise ValueError("invalid policy: policy must be a JSON object")
    unknown = sorted(set(policy) - set(DEFAULT_POLICY))
    normalized_policy = normalize_policy(policy)
    base_errors = ([f"unknown fields refused: {', '.join(unknown)}"] if unknown else []) + validate_policy(normalized_policy)
    if base_errors:
        raise ValueError("invalid policy: " + "; ".join(base_errors))
    if not isinstance(transactions, list):
        raise ValueError("transactions must be a list")
    try:
        transactions = [normalize_transaction(tx) for tx in transactions]
    except ValueError as exc:
        raise ValueError(f"invalid transaction: {exc}") from exc

    original_decisions = [evaluate(normalized_policy, tx, case_insensitive=case_insensitive) for tx in transactions]
    original_signatures = [_decision_signature(d) for d in original_decisions]
    base_digest = policy_hash(normalized_policy)

    results = []
    for index, mutant in enumerate(generate_mutants(normalized_policy, transactions), start=1):
        candidate = normalize_policy(normalized_policy)
        candidate[mutant["field"]] = mutant["to"]
        errors = validate_policy(candidate)
        valid = not errors
        result: dict[str, Any] = {
            "mutant_id": f"M{index:04d}",
            "field": mutant["field"],
            "operation": mutant["operation"],
            "from": mutant["from"],
            "to": mutant["to"],
            "kind": mutant["kind"],
            "note": mutant.get("note"),
            "decision_relevant": DECISION_RELEVANT.get(mutant["field"], False),
            "valid": valid,
            "validation_errors": errors,
            "original_outcome": original_decisions[0]["outcome"],
            "original_reasons": original_decisions[0]["reasons"],
            "mutant_outcome": None,
            "mutant_reasons": None,
            "killed": False,
            "kill_kind": None,
            "surviving": False,
            "equivalence": None,
        }
        if not valid:
            result["killed"] = True
            result["kill_kind"] = "validation_rejected"
        else:
            result["mutant_policy_hash"] = policy_hash(candidate)
            differing: list[int] = []
            decisions = []
            for tx_index, tx in enumerate(transactions):
                decision = evaluate(candidate, tx, case_insensitive=case_insensitive)
                decisions.append(decision)
                if _decision_signature(decision) != original_signatures[tx_index]:
                    differing.append(tx_index)
            if mutant["field"] not in ("id", "schema"):
                result["mutant_outcome"] = decisions[0]["outcome"]
                result["mutant_reasons"] = decisions[0]["reasons"]
            if differing:
                result["killed"] = True
                result["kill_kind"] = "decision_changed"
                result["killed_on_transactions"] = differing
            else:
                result["surviving"] = True
                if not result["decision_relevant"]:
                    result["equivalence"] = "outside_decision_oracle"
                    result["observed_elsewhere"] = OBSERVED_ELSEWHERE.get(mutant["field"], "not asserted here")
                else:
                    result["equivalence"] = "decision_equivalent_on_observations"
                    if result["mutant_outcome"] is None:
                        result["mutant_outcome"] = original_decisions[0]["outcome"]
                        result["mutant_reasons"] = original_decisions[0]["reasons"]
        results.append(result)

    valid_results = [r for r in results if r["valid"]]
    decision_results = [r for r in valid_results if r["decision_relevant"]]
    invalid_results = [r for r in results if not r["valid"]]
    decision_killed = [r for r in decision_results if r["killed"]]
    decision_survived = [r for r in decision_results if r["surviving"]]
    outside_survived = [r for r in valid_results if r["surviving"] and not r["decision_relevant"]]
    transaction_digests = []
    for tx, decision in zip(transactions, original_decisions):
        transaction_digests.append({
            "transaction_sha256": hashlib.sha256(canonical_json(tx).encode("utf-8")).hexdigest(),
            "outcome": decision["outcome"],
            "reasons": decision["reasons"],
            "total_files": decision["total_files"],
            "total_bytes": decision["total_bytes"],
        })

    report: dict[str, Any] = {
        "schema": SCHEMA_REPORT,
        "policy": {
            "id": normalized_policy["id"],
            "digest": base_digest,
            "digest_prefix": "qat-aegis/policy/v1",
        },
        "case_insensitive_globs": case_insensitive,
        "transactions": transaction_digests,
        "original": {
            "outcome": original_decisions[0]["outcome"],
            "reasons": original_decisions[0]["reasons"],
            "effects": original_decisions[0]["effects"],
            "total_files": original_decisions[0]["total_files"],
            "total_bytes": original_decisions[0]["total_bytes"],
        },
        "summary": {
            "mutants_total": len(results),
            "mutants_valid": len(valid_results),
            "mutants_invalid": len(invalid_results),
            "decision_relevant_valid": len(decision_results),
            "decision_relevant_killed": len(decision_killed),
            "decision_relevant_survived": len(decision_survived),
            "non_decision_surviving": len(outside_survived),
            "decision_mutation_score": round(len(decision_killed) / len(decision_results), 4) if decision_results else None,
            "survived_by_field": _count_by_field(decision_survived),
            "killed_by_field": _count_by_field(decision_killed),
        },
        "surviving_decision_mutants": decision_survived,
        "mutants": results,
        "limits": (
            "A surviving mutant is not a bug: it means these observations cannot distinguish the original policy "
            "from that mutant (the boundary was not exercised). Non-decision fields (previews, process-create, "
            "workspace pre-flight limits, copy excludes, id) are outside evaluate_effects and are reported as "
            "outside_decision_oracle. This is a single-oracle (recorded decision/reasons) measurement, not policy "
            "correctness, not a completeness proof, and it does not check whether the receipt is authentic."
        ),
    }
    report["report_digest"] = "sha256:" + hashlib.sha256(canonical_json(report, allow_floats=True).encode("utf-8")).hexdigest()
    return report


def _count_by_field(items: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        counts[item["field"]] = counts.get(item["field"], 0) + 1
    return dict(sorted(counts.items()))


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def _load_json(path: str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QAT Aegis policy-adequacy mutation reporter")
    parser.add_argument("--policy", help="Aegis policy JSON (defaults to each receipt's embedded policy if omitted)")
    parser.add_argument("--transaction", action="append", default=[], help="transaction JSON, receipt, or bundle (repeatable)")
    parser.add_argument("--out", help="write report JSON here (also printed)")
    parser.add_argument("--case-sensitive", action="store_true", help="use case-sensitive glob semantics (default: Windows-style case-insensitive)")
    parser.add_argument("--summary", action="store_true", help="print a short summary instead of the full report")
    args = parser.parse_args(argv)
    if not args.transaction:
        parser.error("at least one --transaction is required")

    raw_transactions = [_load_json(path) for path in args.transaction]
    transactions = [normalize_transaction(raw) for raw in raw_transactions]
    if args.policy:
        policy_raw = _load_json(args.policy)
    else:
        first = raw_transactions[0]
        receipt = first.get("receipt", first) if isinstance(first, dict) else {}
        policy_raw = receipt.get("policy")
        if not isinstance(policy_raw, dict):
            parser.error("no --policy given and the first transaction carries no embedded policy")

    report = generate_mutation_report(policy_raw, transactions, case_insensitive=not args.case_sensitive)
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.summary:
        print(json.dumps({"schema": report["schema"], "policy": report["policy"], "original": report["original"]["outcome"], "summary": report["summary"], "report_digest": report["report_digest"]}, indent=2, sort_keys=True))
    else:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
