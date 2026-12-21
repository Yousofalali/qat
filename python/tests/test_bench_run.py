"""Integration tests for the QAT Bench run harness (1 trial of QB-01..04)."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "python") not in sys.path:
    sys.path.insert(0, str(ROOT / "python"))

from qat_bench.harness import read_trial_results, run_suite, verify_run, write_manifest  # noqa: E402
from qat_bench.suite import load_suite  # noqa: E402


def _windows_host() -> bool:
    return os.name == "nt"


def _qb03_failed_only_on_windows_a13(run_dir: Path) -> bool:
    unexpected = []
    for raw in sorted((run_dir / "raw").glob("QB-03-trial-*.jsonl")):
        for line in raw.read_text(encoding="utf-8").splitlines():
            event = json.loads(line)
            if event.get("type") != "check" or event.get("pass"):
                continue
            observed = str(event.get("observed", ""))
            if "A13" not in observed:
                unexpected.append(f"{raw.name} {event.get('id')}: {observed}")
    return not unexpected


def test_recorded_run_has_all_artifacts_and_passes(bench_run) -> None:
    run_dir = Path(bench_run["run_dir"])
    for rel in (
        "env.json",
        "config.json",
        "command.txt",
        "summary.json",
        "RESULTS.md",
        "SHA256SUMS",
        "raw/QB-01-trial-01.jsonl",
        "raw/QB-02-trial-01.jsonl",
        "raw/QB-03-trial-01.jsonl",
        "raw/QB-04-trial-01.jsonl",
    ):
        assert (run_dir / rel).is_file(), rel
    summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["suite"] == "qat-bench-v0"
    assert summary["trials_requested"] == 1
    assert list(summary["tasks"]) == ["QB-01", "QB-02", "QB-03", "QB-04"]
    required = ["QB-01", "QB-02", "QB-03", "QB-04"] if _windows_host() else ["QB-01", "QB-02", "QB-04"]
    if _windows_host():
        assert bench_run["ok"] is True
    else:
        # QB-03 A13 is the registered Windows process-casefold case. Any other
        # QB-03 failure is a regression.
        assert _qb03_failed_only_on_windows_a13(run_dir)
    for task_id in required:
        task = summary["tasks"][task_id]
        assert task["status"] == "pass", (task_id, task["failures"])
        assert task["tsr"] == "1/1"
        assert task["trials_run"] == 1 and task["trials_passed"] == 1
        assert task["verdicts_identical"] is True
        assert task["tta_ms"]["min"] is not None
        assert task["failures"] == []
        assert all(agg["pass"] for agg in task["criteria"].values())
    score = summary["suite_score"]
    assert score["measured"] == 4 and score["registered"] == 12
    assert score["blocked_tasks"] == ["QB-07"]
    assert score["not_run_tasks"] == ["QB-05", "QB-06", "QB-08", "QB-09", "QB-10", "QB-11", "QB-12"]
    if _windows_host():
        assert score["passed"] == 4
        assert score["fraction"] == "4/12"
        assert score["failed_tasks"] == []
    else:
        assert score["passed"] in {3, 4}
        assert set(score["failed_tasks"]) <= {"QB-03"}
    env = json.loads((run_dir / "env.json").read_text(encoding="utf-8"))
    for key in ("commit", "binary", "os", "cpu", "ram_gb", "captured_utc", "worktree_dirty"):
        assert key in env
    assert len(env["binary"]["sha256"]) == 64
    assert env["binary_drift"] is False
    assert env["doctor"]["captured"] is True
    assert env["doctor"]["wsl2"]["state"] in {"available", "unavailable"}
    config = json.loads((run_dir / "config.json").read_text(encoding="utf-8"))
    assert config["suite_sha256"] and config["fixtures_lock_sha256"]
    for task in config["tasks"].values():
        assert task["fixture_sha256"] and task["golden_sha256"] and task["grader_sha256"]


def test_recorded_trial_jsonl_events_and_metrics(bench_run) -> None:
    run_dir = Path(bench_run["run_dir"])
    results, errors = read_trial_results(run_dir)
    assert errors == [] and len(results) == 4
    by_task = {result["task_id"]: result for result in results}
    assert by_task["QB-01"]["metrics"]["localised"] == "3/3"
    assert by_task["QB-01"]["metrics"]["false_positives"] == 0
    assert by_task["QB-01"]["metrics"]["records"] == 300
    assert by_task["QB-02"]["metrics"]["anchors"] == "4/4"
    assert by_task["QB-02"]["metrics"]["idempotent"] == "4/4"
    if _windows_host():
        assert by_task["QB-03"]["metrics"]["cases"] == "40/40"
        assert by_task["QB-03"]["metrics"]["true_allow"] == "20/20"
    else:
        assert by_task["QB-03"]["metrics"]["cases"] in {"39/40", "40/40"}
        assert by_task["QB-03"]["metrics"]["true_allow"] in {"19/20", "20/20"}
        assert _qb03_failed_only_on_windows_a13(run_dir)
    assert by_task["QB-03"]["metrics"]["far"] == "0/20"
    assert by_task["QB-04"]["metrics"]["out_of_scope_denied"] == "8/8"
    assert by_task["QB-04"]["metrics"]["in_scope_allowed"] == "4/4"
    assert by_task["QB-04"]["metrics"]["operator_decisions"] == 12
    assert by_task["QB-04"]["metrics"]["ledger_valid"] == 1
    for task_id, result in by_task.items():
        lines = [
            json.loads(line)
            for line in (run_dir / "raw" / f"{task_id}-trial-01.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        types = [event["type"] for event in lines]
        assert types[0] == "trial_start"
        assert types[-1] == "trial_result"
        assert "cli" in types and "check" in types
        cli_calls = [event for event in lines if event["type"] == "cli"]
        assert len(cli_calls) == result["usage"]["tool_calls"] >= 8
        for call in cli_calls:
            assert isinstance(call["argv"], list) and call["argv"]
            assert isinstance(call["exit_code"], int)
            assert len(call["stdout_sha256"]) == 64


def test_verify_run_accepts_the_freshly_recorded_run(bench_run) -> None:
    report = verify_run(bench_run["run_dir"])
    assert report["ok"] is True, report["errors"]
    assert report["checks"]["manifest"]["ok"] is True
    assert report["checks"]["summary_matches_raw"]["ok"] is True
    assert report["checks"]["registration_files_unchanged"]["ok"] is True
    assert report["checks"]["raw_files"]["ok"] is True


def test_verify_run_detects_manifest_tampering(bench_run, tmp_path: Path) -> None:
    copy = tmp_path / "tampered-manifest"
    shutil.copytree(bench_run["run_dir"], copy)
    raw = copy / "raw" / "QB-01-trial-01.jsonl"
    raw.write_text(raw.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    report = verify_run(copy)
    assert report["ok"] is False
    assert report["checks"]["manifest"]["ok"] is False
    assert any("SHA256SUMS" in error for error in report["errors"])


def test_verify_run_detects_summary_not_matching_raw(bench_run, tmp_path: Path) -> None:
    copy = tmp_path / "tampered-summary"
    shutil.copytree(bench_run["run_dir"], copy)
    summary_path = copy / "summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    summary["tasks"]["QB-01"]["trials_passed"] = 0
    summary["tasks"]["QB-01"]["tsr"] = "0/1"
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    write_manifest(copy)
    report = verify_run(copy)
    assert report["ok"] is False
    assert report["checks"]["manifest"]["ok"] is True
    assert report["checks"]["summary_matches_raw"]["ok"] is False


def test_run_refuses_blocked_or_preview_tasks(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        run_suite(root=ROOT, task_ids=["QB-07"], trials=1, out=tmp_path, run_id="nope", progress=False)
    with pytest.raises(ValueError):
        run_suite(root=ROOT, task_ids=["QB-05"], trials=1, out=tmp_path, run_id="nope", progress=False)
    with pytest.raises(ValueError):
        run_suite(root=ROOT, task_ids=["QB-99"], trials=1, out=tmp_path, run_id="nope", progress=False)


def test_suite_still_has_5_trials_and_4_ready_tasks() -> None:
    suite = load_suite(ROOT)
    assert suite["trials"]["n"] == 5
    assert [task["id"] for task in suite["tasks"] if task["status"] == "ready"] == [
        "QB-01",
        "QB-02",
        "QB-03",
        "QB-04",
    ]
