#!/usr/bin/env python3
"""Run completeness / terminal-outcome / coverage-manifest verifier (QAT profile).

A signed receipt proves one recorded transaction. It does not prove that no
other action was dropped, truncated, or left ambiguous. This profile verifies a
run-level record instead:

  * a pre-dispatch intent WAL with contiguous, monotonic `seq` starting at 1;
  * exactly one terminal record per intent with outcome in
    `done | refused | failed | unknown`;
  * `unknown` (timeout/crash) is a first-class outcome and is never upgraded;
  * an optional dual-sided cross-check against target-side audit records
    (supplied as trusted input; their signatures are not verified here);
  * a coverage declaration: `claimed_complete` is accepted only when the run is
    closed within a declared observed scope and no declared surface is
    unobserved.

This is a QAT profile, not a standard. Completeness is only ever relative to
the declared scope and to the records actually supplied.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

SCHEMA_REPORT = "qat-run-coverage.report/1"
PROFILE = "qat-run-coverage/1"
TERMINAL_OUTCOMES = ("done", "refused", "failed", "unknown")
MAX_ENUMERATED_GAPS = 1000


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class _Issues:
    def __init__(self) -> None:
        self.items: list[dict[str, str]] = []

    def error(self, code: str, detail: str) -> None:
        self.items.append({"severity": "error", "code": code, "detail": detail})

    def warning(self, code: str, detail: str) -> None:
        self.items.append({"severity": "warning", "code": code, "detail": detail})

    def has_errors(self) -> bool:
        return any(item["severity"] == "error" for item in self.items)


def verify_run_coverage(
    *,
    gate_log: Any,
    terminals: Any,
    target_records: Any | None = None,
    coverage: Any | None = None,
) -> dict[str, Any]:
    """Return a `qat-run-coverage.report/1` verification report."""
    issues = _Issues()
    outcome_counts = {name: 0 for name in TERMINAL_OUTCOMES}
    missing_terminal_seqs: list[int] = []
    seq_gaps: list[int] = []
    seq_gap_count = 0
    seq_duplicates: list[int] = []
    declared_complete = bool(isinstance(coverage, dict) and coverage.get("claimed_complete") is True)
    surfaces_observed: list[str] = []
    surfaces_unobserved: list[str] = []
    run_id: str | None = None

    # ---- coverage declaration ------------------------------------------- #
    if coverage is None:
        if declared_complete:
            # unreachable (declared_complete requires dict) but kept explicit
            issues.error("coverage.declaration_required", "claimed_complete requires a coverage declaration")
    elif not isinstance(coverage, dict):
        issues.error("coverage.declaration_required", "coverage must be an object")
    else:
        run_id = coverage.get("run_id") if isinstance(coverage.get("run_id"), str) else None
        observed = coverage.get("surfaces_observed")
        unobserved = coverage.get("surfaces_unobserved", [])
        if not isinstance(observed, list) or not all(isinstance(item, str) for item in observed) or not observed:
            issues.error("coverage.scope_required", "coverage.surfaces_observed must be a non-empty list of strings")
        else:
            surfaces_observed = sorted(set(observed))
        if not isinstance(unobserved, list) or not all(isinstance(item, str) for item in unobserved):
            issues.error("coverage.scope_invalid", "coverage.surfaces_unobserved must be a list of strings")
        else:
            surfaces_unobserved = sorted(set(unobserved))
        if declared_complete:
            if not isinstance(observed, list) or not observed:
                issues.error("coverage.claimed_complete_without_scope", "claimed_complete requires declared observed surfaces")
            if isinstance(unobserved, list) and unobserved:
                issues.error(
                    "coverage.unobserved_surfaces_claim",
                    "claimed_complete is refused while declared unobserved surfaces exist: " + ", ".join(str(x) for x in unobserved),
                )

    # ---- intent WAL ------------------------------------------------------ #
    intents_by_seq: dict[int, dict[str, Any]] = {}
    intents_by_action: dict[str, dict[str, Any]] = {}
    declared_count = None
    if isinstance(coverage, dict) and "declared_count" in coverage:
        declared_count = coverage.get("declared_count")
        if not _is_int(declared_count) or declared_count < 0:
            issues.error("coverage.declaration_invalid", "coverage.declared_count must be a non-negative integer")
            declared_count = None

    if not isinstance(gate_log, list) or not gate_log:
        issues.error("coverage.gate_log_empty", "gate_log must be a non-empty list of intent records")
        gate_log = []

    seen_seqs: set[int] = set()
    previous_seq = 0
    for index, intent in enumerate(gate_log):
        if not isinstance(intent, dict):
            issues.error("coverage.bad_intent", f"intent[{index}] is not an object")
            continue
        seq = intent.get("seq")
        if not _is_int(seq) or seq < 1:
            issues.error("coverage.bad_seq", f"intent[{index}] seq must be a positive integer")
            continue
        if seq in seen_seqs:
            seq_duplicates.append(seq)
            issues.error("coverage.seq_duplicate", f"duplicate intent seq {seq}")
            continue
        seen_seqs.add(seq)
        action_id = intent.get("action_id")
        intent_id = intent.get("intent_id")
        if not isinstance(action_id, str) or not action_id:
            issues.error("coverage.bad_intent", f"intent seq {seq} lacks a non-empty action_id")
        elif action_id in intents_by_action:
            issues.error("coverage.action_duplicate", f"action_id {action_id!r} appears in more than one intent")
        if not isinstance(intent_id, str) or not intent_id:
            issues.error("coverage.bad_intent", f"intent seq {seq} lacks a non-empty intent_id")
        intents_by_seq[seq] = intent
        if isinstance(action_id, str) and action_id:
            intents_by_action.setdefault(action_id, intent)

        # order in the log must be the dispatch order: strictly increasing
        if seq <= previous_seq:
            issues.error("coverage.seq_order", f"intent seq {seq} appears after seq {previous_seq}; WAL order must be strictly increasing")
        previous_seq = max(previous_seq, seq)

    def note_gap_range(start: int, end: int) -> None:
        """Count a missing-seq range without ever materializing an unbounded range."""
        nonlocal seq_gap_count
        if end < start:
            return
        seq_gap_count += end - start + 1
        room = MAX_ENUMERATED_GAPS - len(seq_gaps)
        if room > 0:
            seq_gaps.extend(range(start, min(end, start + room - 1) + 1))

    ordered_seqs = sorted(intents_by_seq)
    if ordered_seqs:
        if ordered_seqs[0] != 1:
            note_gap_range(1, ordered_seqs[0] - 1)
        for left, right in zip(ordered_seqs, ordered_seqs[1:]):
            if right > left + 1:
                note_gap_range(left + 1, right - 1)
        if seq_gap_count:
            shown = "" if seq_gap_count <= len(seq_gaps) else f" (showing first {len(seq_gaps)})"
            issues.error("coverage.seq_gap", f"intent sequence has {seq_gap_count} missing seq value(s): {seq_gaps}{shown}")
        expected_count = ordered_seqs[-1]
        if declared_count is not None and declared_count != expected_count:
            issues.error(
                "coverage.declared_count_mismatch",
                f"coverage.declared_count={declared_count} but highest intent seq is {expected_count}",
            )
        if declared_count is not None and expected_count < declared_count and seq_gap_count == 0:
            note_gap_range(expected_count + 1, declared_count)
            issues.error("coverage.truncated_tail", f"declared_count={declared_count} but log ends at seq {expected_count}")
    elif declared_count:
        issues.error("coverage.truncated_tail", f"declared_count={declared_count} but the gate log is empty")

    # ---- terminals ------------------------------------------------------- #
    terminal_by_seq: dict[int, dict[str, Any]] = {}
    if not isinstance(terminals, list):
        issues.error("coverage.bad_terminals", "terminals must be a list")
        terminals = []
    for index, terminal in enumerate(terminals):
        if not isinstance(terminal, dict):
            issues.error("coverage.bad_terminal", f"terminal[{index}] is not an object")
            continue
        seq = terminal.get("seq")
        if not _is_int(seq) or seq < 1:
            issues.error("coverage.bad_terminal", f"terminal[{index}] lacks a positive integer seq")
            continue
        if seq not in intents_by_seq:
            issues.error("coverage.terminal_without_intent", f"terminal references seq {seq} with no pre-dispatch intent record")
            continue
        intent = intents_by_seq[seq]
        if "intent_id" in terminal and terminal.get("intent_id") != intent.get("intent_id"):
            issues.error("coverage.terminal_mismatch", f"terminal seq {seq} intent_id does not match the intent record")
        if "action_id" in terminal and terminal.get("action_id") != intent.get("action_id"):
            issues.error("coverage.terminal_mismatch", f"terminal seq {seq} action_id does not match the intent record")
        if seq in terminal_by_seq:
            issues.error("coverage.duplicate_terminal", f"seq {seq} has more than one terminal record")
            continue
        outcome = terminal.get("outcome")
        if outcome not in TERMINAL_OUTCOMES:
            issues.error("coverage.bad_outcome", f"terminal seq {seq} outcome {outcome!r} is not one of {TERMINAL_OUTCOMES}")
            continue
        if outcome == "unknown" and terminal.get("reconciled_as") is not None:
            issues.error(
                "coverage.unknown_upgraded",
                f"terminal seq {seq} outcome unknown must not carry reconciled_as without a separate reconciliation record",
            )
        terminal_by_seq[seq] = terminal
        outcome_counts[outcome] += 1

    for seq in ordered_seqs:
        if seq not in terminal_by_seq:
            missing_terminal_seqs.append(seq)
    if missing_terminal_seqs:
        if declared_complete:
            issues.error("coverage.missing_terminal", f"intents without a terminal record: {missing_terminal_seqs}")
        else:
            issues.warning("coverage.missing_terminal", f"intents without a terminal record (run not marked complete): {missing_terminal_seqs}")

    closed = bool(ordered_seqs) and not missing_terminal_seqs and not seq_gaps
    if declared_complete:
        if outcome_counts["unknown"] > 0:
            issues.error(
                "coverage.unknown_outcome_unresolved",
                f"{outcome_counts['unknown']} terminal outcome(s) are unknown; claimed_complete requires every intent to close as done/refused/failed",
            )
        if not closed:
            issues.error("coverage.claimed_complete_unclosed", "claimed_complete requires a contiguous intent log with exactly one terminal per intent")

    # ---- optional dual-sided cross-check -------------------------------- #
    dual_sided: dict[str, Any] = {"checked": False}
    if target_records is not None:
        dual_sided = {"checked": True, "target_record_count": None, "issues": []}
        if not isinstance(target_records, list):
            issues.error("coverage.bad_target_records", "target_records must be a list when supplied (may be empty)")
            dual_sided["issues"].append("target_records not a list")
        else:
            dual_sided["target_record_count"] = len(target_records)
            target_by_action: dict[str, dict[str, Any]] = {}
            for index, record in enumerate(target_records):
                if not isinstance(record, dict):
                    issues.error("coverage.bad_target_record", f"target_records[{index}] is not an object")
                    continue
                action_id = record.get("action_id")
                if not isinstance(action_id, str) or not action_id:
                    issues.error("coverage.bad_target_record", f"target_records[{index}] lacks a non-empty action_id")
                    continue
                if action_id in target_by_action:
                    issues.error("coverage.target_duplicate", f"target audit records contain duplicate action_id {action_id!r}")
                    continue
                target_by_action[action_id] = record

            for action_id, intent in intents_by_action.items():
                terminal = terminal_by_seq.get(intent["seq"])
                outcome = terminal.get("outcome") if terminal else None
                target = target_by_action.get(action_id)
                if outcome == "done" and target is None:
                    issues.error(
                        "coverage.target_record_missing",
                        f"gate terminal says done for action {action_id!r} but no target-side audit record exists",
                    )
                if target is not None and outcome in ("done", None):
                    continue
                if target is not None and outcome in ("refused", "failed", "unknown"):
                    issues.error(
                        "coverage.target_effect_without_done_terminal",
                        f"target audit record exists for action {action_id!r} but gate terminal outcome is {outcome!r}",
                    )
            for action_id in target_by_action:
                if action_id not in intents_by_action:
                    issues.error(
                        "coverage.unrecorded_target_effect",
                        f"target audit record for action {action_id!r} has no matching gate intent",
                    )
            dual_sided["issues"] = [item["code"] for item in issues.items if item["code"].startswith("coverage.target") or item["code"] == "coverage.unrecorded_target_effect" or item["code"] == "coverage.bad_target_record"]

    # ---- report ---------------------------------------------------------- #
    # Completeness is only asserted after every check has run: a valid
    # declared scope, no errors (duplicates, mismatches, target disagreements,
    # gaps, missing terminals), every terminal known and closed.
    scope_error = any(item["code"] in ("coverage.scope_required", "coverage.scope_invalid", "coverage.declaration_required") for item in issues.items)
    has_declared_scope = isinstance(coverage, dict) and bool(surfaces_observed) and not scope_error
    complete_within_scope = (
        closed
        and outcome_counts["unknown"] == 0
        and has_declared_scope
        and not issues.has_errors()
    )
    status = "valid" if not issues.has_errors() else "invalid"
    report: dict[str, Any] = {
        "schema": SCHEMA_REPORT,
        "profile": PROFILE,
        "run_id": run_id,
        "valid": not issues.has_errors(),
        "status": status,
        "claimed_complete": declared_complete,
        "claimed_complete_accepted": declared_complete and not issues.has_errors(),
        "complete_within_declared_scope": complete_within_scope,
        "intent_count": len(intents_by_seq),
        "terminal_count": len(terminal_by_seq),
        "outcome_counts": outcome_counts,
        "declared_count": declared_count,
        "highest_seq": ordered_seqs[-1] if ordered_seqs else None,
        "seq_gaps": seq_gaps,
        "seq_gap_count": seq_gap_count,
        "seq_duplicates": seq_duplicates,
        "missing_terminal_seqs": missing_terminal_seqs,
        "scope": {"surfaces_observed": surfaces_observed, "surfaces_unobserved": surfaces_unobserved},
        "dual_sided": dual_sided,
        "issues": issues.items,
        "counts": {
            "errors": sum(1 for item in issues.items if item["severity"] == "error"),
            "warnings": sum(1 for item in issues.items if item["severity"] == "warning"),
        },
        "limits": (
            "Completeness is only relative to the declared observed scope and the records supplied. "
            "Intent -> terminal closure plus contiguous seq detects dropped/truncated gate records only if the "
            "gate WAL itself is trusted; an unrecorded effect on an undeclared surface cannot be detected. "
            "Target-side audit records are trusted input here: their signatures are not verified by this profile. "
            "unknown is never upgraded; reconciliation is out of scope."
        ),
    }
    report["report_digest"] = "sha256:" + hashlib.sha256(_canonical_json(report).encode("utf-8")).hexdigest()
    return report


def _load(path: str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QAT run completeness / terminal outcome / coverage verifier")
    parser.add_argument("--gate-log", required=True, help="JSON list of pre-dispatch intent records")
    parser.add_argument("--terminals", required=True, help="JSON list of terminal outcome records")
    parser.add_argument("--target-records", help="optional JSON list of target-side audit records")
    parser.add_argument("--coverage", help="optional coverage declaration JSON")
    parser.add_argument("--out", help="write report JSON here")
    args = parser.parse_args(argv)
    report = verify_run_coverage(
        gate_log=_load(args.gate_log),
        terminals=_load(args.terminals),
        target_records=_load(args.target_records) if args.target_records else None,
        coverage=_load(args.coverage) if args.coverage else None,
    )
    text = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
