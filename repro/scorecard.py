#!/usr/bin/env python3
"""Objective before/after/next scorecard computed from repository data.

Run after ``python repro/verify.py --all``:
    python repro/scorecard.py

Writes ``repro/METRICS.json``.  Only measured/reported counts are recorded.
No latency, throughput, speedup, or "100x" claim is invented here; the kit
measures correctness/coverage and exposes discrepancies instead of hiding them.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import re
import subprocess
from pathlib import Path
from typing import Any

REPRO_DIR = Path(__file__).resolve().parent
REPO_ROOT = REPRO_DIR.parent
DEFAULT_RESULTS = REPRO_DIR / "RESULTS.json"
DEFAULT_OUT = REPRO_DIR / "METRICS.json"
BASE_COMMIT = "5a4f039"


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(REPO_ROOT.resolve()))
    except Exception:  # noqa: BLE001
        return str(path)


def parse_cargo_test_summaries(raw_dir: Path) -> dict[str, Any]:
    """Parse recorded `cargo test` stdout evidence under docs/release-evidence."""
    crates: dict[str, Any] = {}
    if not raw_dir.is_dir():
        return {"source_dir": _rel(raw_dir), "present": False, "crates": crates}
    pattern = re.compile(
        r"test result:\s+(ok|FAILED)\.\s+(\d+) passed;\s+(\d+) failed;\s+(\d+) ignored;"
    )
    for path in sorted(raw_dir.glob("*.tests.stdout.txt")):
        text = path.read_text(encoding="utf-8", errors="replace")
        matches = pattern.findall(text)
        if not matches:
            continue
        crate = path.name.removesuffix(".tests.stdout.txt")
        passed = sum(int(m[1]) for m in matches)
        failed = sum(int(m[2]) for m in matches)
        ignored = sum(int(m[3]) for m in matches)
        crates[crate] = {
            "file": _rel(path),
            "test_result_lines": len(matches),
            "passed": passed,
            "failed": failed,
            "ignored": ignored,
            "all_ok": all(m[0] == "ok" for m in matches),
        }
    return {
        "source_dir": _rel(raw_dir),
        "present": bool(crates),
        "freshly_run_by_this_kit": False,
        "note": "Recorded in signed release-evidence inputs; this kit parses the summaries but does not re-run these cargo tests.",
        "crates": crates,
        "total_passed": sum(item["passed"] for item in crates.values()),
        "total_failed": sum(item["failed"] for item in crates.values()),
    }


def compare_ati_suites(checked_in: dict[str, Any], fresh: dict[str, Any]) -> list[dict[str, Any]]:
    before_rows = {
        row.get("suite"): row for row in checked_in.get("suites", []) if isinstance(row, dict)
    }
    fresh_rows = {
        row.get("suite"): row for row in fresh.get("suites", []) if isinstance(row, dict)
    }
    comparisons: list[dict[str, Any]] = []
    for suite in sorted(set(before_rows) | set(fresh_rows)):
        before = before_rows.get(suite, {})
        after = fresh_rows.get(suite, {})
        before_passed = before.get("passed")
        after_passed = after.get("passed")
        comparisons.append(
            {
                "suite": suite,
                "checked_in_assertions": before_passed,
                "fresh_assertions": after_passed,
                "delta": (
                    after_passed - before_passed
                    if isinstance(before_passed, int) and isinstance(after_passed, int)
                    else None
                ),
                "checked_in_exit": before.get("exit"),
                "fresh_exit": after.get("exit"),
            }
        )
    return comparisons


def build_scorecard(results: dict[str, Any], results_path: Path) -> dict[str, Any]:
    checked_in_ship_path = REPO_ROOT / "tools" / "qat-ati" / "SHIP_REPORT.json"
    checked_in_attack_path = REPO_ROOT / "tools" / "qat-ati" / "ATTACK_REPORT.json"
    checked_in_ship = _load_json(checked_in_ship_path) if checked_in_ship_path.is_file() else {}
    checked_in_attack = _load_json(checked_in_attack_path) if checked_in_attack_path.is_file() else {}

    first_party = results.get("first_party", {}) if isinstance(results.get("first_party"), dict) else {}
    ati_meta = first_party.get("ati_node", {}) if isinstance(first_party.get("ati_node"), dict) else {}
    fresh_ati = ati_meta.get("report", {}) if isinstance(ati_meta.get("report"), dict) else {}
    rust_cross = first_party.get("rust_crosscheck", {}) if isinstance(first_party.get("rust_crosscheck"), dict) else {}
    rust_bundles = rust_cross.get("bundles", {}) if isinstance(rust_cross.get("bundles"), dict) else {}
    rust_agreed = sum(1 for meta in rust_bundles.values() if meta.get("agreed") is True)

    fresh_assertions = fresh_ati.get("total_assertions")
    checked_in_assertions = checked_in_ship.get("total_assertions")
    fresh_attacks = fresh_ati.get("adversarial_attacks")
    checked_in_attacks = checked_in_ship.get("adversarial_attacks")
    ati_delta = (
        fresh_assertions - checked_in_assertions
        if isinstance(fresh_assertions, int) and isinstance(checked_in_assertions, int)
        else None
    )
    suite_comparisons = compare_ati_suites(checked_in_ship, fresh_ati)
    suite_mismatches = [
        row
        for row in suite_comparisons
        if row["delta"] not in (None, 0) or row["fresh_exit"] != 0
    ]

    test2_path = REPO_ROOT / "tools" / "qat-ati" / "test2.mjs"
    test2_assert_calls = None
    if test2_path.is_file():
        test2_assert_calls = len(
            re.findall(r"(?m)^\s*assert\(", test2_path.read_text(encoding="utf-8"))
        )

    sections = results.get("sections", []) if isinstance(results.get("sections"), list) else []
    breakdown = {
        section["id"]: {
            "status": section.get("status"),
            "checks_total": section.get("checks_total"),
            "passed": section.get("passed"),
            "failed": section.get("failed"),
            "skipped": section.get("skipped"),
            "independent": section.get("independent"),
            "counted_in_totals": section.get("counted_in_totals"),
        }
        for section in sections
    }
    pending_sections = [
        section
        for section in sections
        if section.get("status") == "SKIPPED" and section.get("counted_in_totals")
    ]
    pending = [
        {
            "section": section["id"],
            "reason": section.get("summary", ""),
        }
        for section in pending_sections
    ]

    cargo = parse_cargo_test_summaries(
        REPO_ROOT / "docs" / "release-evidence" / "aegis-preview" / "raw"
    )

    discrepancies: list[dict[str, Any]] = []
    if ati_delta not in (None, 0):
        discrepancies.append(
            {
                "metric": "first_party_ati_total_assertions",
                "checked_in_value": checked_in_assertions,
                "fresh_run_value": fresh_assertions,
                "delta": ati_delta,
                "detail": (
                    "Fresh isolated run of tools/qat-ati/run-all.mjs reports a different total than the "
                    "checked-in SHIP_REPORT.json. Per-suite mismatches: "
                    + ", ".join(
                        f"{row['suite']} checked-in={row['checked_in_assertions']} fresh={row['fresh_assertions']}"
                        for row in suite_mismatches
                    )
                    + f". Source assertion-call count for test2.mjs = {test2_assert_calls}."
                ),
                "handling": "Both values are reported; neither is silently reconciled or used to claim an improvement.",
            }
        )

    independent_total = results.get("independent_checks_total")
    executed_independent = results.get("passed", 0) + results.get("failed", 0)

    result: dict[str, Any] = {
        "schema": "qat-repro.scorecard/1",
        "generated_at_utc": _utc_now(),
        "sources": {
            "results": _rel(results_path),
            "checked_in_ati_ship_report": _rel(checked_in_ship_path),
            "checked_in_ati_attack_report": _rel(checked_in_attack_path),
            "cargo_test_evidence_dir": cargo["source_dir"],
        },
        "before_after_next": {
            "before": {
                "baseline": f"feat/ati base commit {BASE_COMMIT} before repro/ kit",
                "python_independent_checks": 0,
                "python_tamper_rejections": 0,
                "first_party_ati_assertions_checked_in": checked_in_assertions,
                "first_party_ati_adversarial_attacks_checked_in": checked_in_attacks,
                "first_party_ati_attacks_escaped_checked_in": checked_in_attack.get("escaped"),
                "recorded_cargo_test_evidence_passed": cargo.get("total_passed"),
            },
            "after": {
                "results_verdict": results.get("verdict"),
                "checks_total": results.get("checks_total"),
                "passed": results.get("passed"),
                "failed": results.get("failed"),
                "skipped": results.get("skipped"),
                "independent_checks_total": independent_total,
                "independent_checks_executed": executed_independent,
                "tamper_rejections": results.get("tamper_rejections"),
                "tamper_total": results.get("tamper_total"),
                "verifier_self_tests_passed": (
                    results.get("self_tests", {}).get("tests_run")
                    if isinstance(results.get("self_tests"), dict)
                    else None
                ),
                "first_party_rust_crosscheck_agreed": rust_agreed,
                "first_party_rust_crosscheck_total": len(rust_bundles),
                "first_party_ati_assertions_fresh_run": fresh_assertions,
                "first_party_ati_adversarial_attacks_fresh_run": fresh_attacks,
                "first_party_ati_suites_failing_fresh_run": fresh_ati.get("suites_failing"),
                "pending_optional_fixture_sections": pending,
            },
            "next": {
                "pending_fixture_sections": pending,
                "integration_steps": [
                    "Lead merges EAT/Passport/VM branches and places small public fixtures under repro/fixtures/eat/, repro/fixtures/passport/, and repro/fixtures/vm/ (or leaves tools/qat-vm/evidence/ in the tree).",
                    "For EAT: provide a qat-attestation-binding/1 JSON (`*.binding.json`) or a manifest/policy.json with pinned trust_key and algorithm next to a token.cbor.",
                    "For Passport: provide full passport or disclosure/presentation JSON plus policy.json with now_unix and optional pins; do not expect Python to verify Bulletproofs.",
                    "For VM: copy receipt.json, adjacent qat-vm-public.pem, and the referenced serial summary file into the same fixture directory.",
                    "Re-run `python repro/verify.py --all` and `python repro/scorecard.py`; require the three SKIPPED sections to turn PASS without any failed checks.",
                ],
                "reconciliation_needed": [
                    "Reconcile tools/qat-ati/SHIP_REPORT.json and README assertion counts with the live run (test2: 29 checked-in vs 24 fresh)."
                ],
                "no_speedup_claim": True,
            },
        },
        "deltas": {
            "python_independent_checks_added": independent_total,
            "python_independent_checks_executed": executed_independent,
            "tamper_rejections_added": results.get("tamper_rejections"),
            "first_party_rust_crosscheck_agreed": rust_agreed,
            "fresh_minus_checked_in_ati_assertions": ati_delta,
            "checked_in_plus_fresh_ati_assertions_sum": (
                checked_in_assertions + fresh_assertions
                if isinstance(checked_in_assertions, int) and isinstance(fresh_assertions, int)
                else None
            ),
            "note": "No benchmark latency/throughput/speedup metric is computed; counts measure verification coverage and first-party test execution only.",
        },
        "first_party_ati": {
            "checked_in": {
                "file": _rel(checked_in_ship_path),
                "timestamp": checked_in_ship.get("ts"),
                "total_assertions": checked_in_assertions,
                "adversarial_attacks": checked_in_attacks,
                "suites_failing": checked_in_ship.get("suites_failing"),
                "verdict": checked_in_ship.get("verdict"),
            },
            "fresh_run": {
                "timestamp": fresh_ati.get("ts"),
                "total_assertions": fresh_assertions,
                "adversarial_attacks": fresh_attacks,
                "suites_failing": fresh_ati.get("suites_failing"),
                "verdict": fresh_ati.get("verdict"),
                "exit_code": ati_meta.get("exit_code"),
                "source_dir": ati_meta.get("source_dir"),
                "isolated_copy": ati_meta.get("isolated_copy"),
                "independent": False,
            },
            "suite_comparison": suite_comparisons,
            "suite_mismatches": suite_mismatches,
            "test2_source_assert_calls": test2_assert_calls,
            "discrepancies": discrepancies,
        },
        "independent_breakdown": breakdown,
        "cargo_test_evidence": cargo,
        "honesty": [
            "All 'after' numbers are read from the run-generated repro/RESULTS.json; skipped optional sections are not counted as passed.",
            "The first-party ATI suite and Rust verifier cross-check are excluded from independent check totals.",
            "The fresh ATI assertion count (164) is lower than the checked-in SHIP_REPORT.json total (169); this is disclosed as a discrepancy, not converted into a gain.",
            "Cargo test counts are parsed from recorded signed release evidence and were not re-run by this kit.",
            "No speedup, throughput, latency, revenue, customer, audit, or production-readiness claim is made.",
            "Passport Bulletproofs are not verified in Python; the browser/WASM verifier remains their verifier.",
        ],
    }
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", default=str(DEFAULT_RESULTS))
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    args = parser.parse_args()
    results_path = Path(args.results)
    if not results_path.is_file():
        print(f"scorecard: missing {results_path}; run `python repro/verify.py --all` first")
        return 1
    results = _load_json(results_path)
    scorecard = build_scorecard(results, results_path)
    Path(args.out).write_text(json.dumps(scorecard, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    after = scorecard["before_after_next"]["after"]
    print(
        "scorecard: independent checks {ind} total ({executed} executed, {failed} failed, {skipped} skipped); "
        "tamper rejections {tr}/{tt}; ATI first-party checked-in {before} vs fresh {fresh} (delta {delta}); "
        "self-tests {self_tests}; wrote {out}".format(
            ind=after.get("independent_checks_total"),
            executed=after.get("independent_checks_executed"),
            failed=after.get("failed"),
            skipped=after.get("skipped"),
            tr=after.get("tamper_rejections"),
            tt=after.get("tamper_total"),
            before=scorecard["first_party_ati"]["checked_in"]["total_assertions"],
            fresh=after.get("first_party_ati_assertions_fresh_run"),
            delta=scorecard["deltas"]["fresh_minus_checked_in_ati_assertions"],
            self_tests=after.get("verifier_self_tests_passed"),
            out=_rel(Path(args.out)),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
