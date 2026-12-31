"""Tests for QAT Bench v0 registration, task cards, criteria and fixture lock."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "python") not in sys.path:
    sys.path.insert(0, str(ROOT / "python"))

from qat_bench.graders import GRADERS  # noqa: E402
from qat_bench.suite import load_lock, load_suite, verify_lock  # noqa: E402

SUITE_DIR = ROOT / "bench" / "qat-bench-v0"
READY = ["QB-01", "QB-02", "QB-03", "QB-04"]
PREVIEW = ["QB-05", "QB-06", "QB-08", "QB-09", "QB-10", "QB-11", "QB-12"]


def _suite() -> dict:
    return load_suite(ROOT)


def test_twelve_task_cards_registered_in_order() -> None:
    suite = _suite()
    assert suite["suite"] == "qat-bench-v0"
    assert suite["suite_version"] == "0.1.0"
    assert suite["status"] == "pre_registered"
    assert suite["task_order"] == [f"QB-{index:02d}" for index in range(1, 13)]
    assert [task["id"] for task in suite["tasks"]] == suite["task_order"]
    assert suite["trials"]["n"] == 5
    assert suite["trials"]["seed"] == 1337
    assert suite["registered_utc"].endswith("Z")
    assert "QB-01" in suite["task_order"] and "QB-12" in suite["task_order"]


def test_fixed_pass_bars_and_statuses() -> None:
    tasks = {task["id"]: task for task in _suite()["tasks"]}
    for task_id in READY:
        task = tasks[task_id]
        assert task["status"] == "ready"
        assert task["time_cap_s"] > 0
        assert task["pass_bar"].strip()
        assert len(task["criteria"]) >= 5
        ids = [item["id"] for item in task["criteria"]]
        assert len(ids) == len(set(ids))
        assert ids[-1].endswith("within_time_cap")
        assert task["grader"].startswith("python/qat_bench/graders/")
        assert (ROOT / task["grader"]).is_file()
        assert task_id in GRADERS
        for rel in task["fixture_files"] + task["golden_files"]:
            assert rel.startswith("bench/qat-bench-v0/")
            assert (ROOT / rel).is_file(), rel

    for task_id in PREVIEW:
        task = tasks[task_id]
        assert task["status"] == "not_run", task_id
        assert task.get("gate"), f"{task_id} preview card needs a gate"
        assert "not run" in task.get("registration_note", "").lower() or "no trial was run" in task.get("registration_note", "").lower() or task_id == "QB-05"
        assert task["pass_bar"].strip()
        assert task["criteria"] == []
        assert task_id not in GRADERS


def test_qb07_is_explicitly_blocked_by_missing_wsl2() -> None:
    task = {item["id"]: item for item in _suite()["tasks"]}["QB-07"]
    assert task["status"] == "blocked"
    note = (task["registration_note"] + " " + task["gate"]).lower()
    assert "wsl2" in note
    assert "not installed" in note
    assert "linux" in note
    assert task["time_cap_s"] == 900
    assert task["criteria"] == []


def test_no_measured_results_embedded_in_registration() -> None:
    suite = _suite()
    assert suite["comparative_claims"].startswith("none")
    assert suite["baselines"]["B0"]["status"] == "not_run"
    assert suite["baselines"]["B1"]["status"] == "not_run"
    assert suite["baselines"]["B2"]["status"] == "qatt"
    for task in suite["tasks"]:
        assert "tsr" not in task
        assert "measured" not in task.get("status", "")


def test_fixture_lock_covers_suite_goldens_generators_graders_and_harness() -> None:
    report = verify_lock(ROOT)
    assert report["ok"], report
    lock = load_lock(ROOT)
    paths = {entry["path"]: entry for entry in lock["files"]}
    assert "bench/qat-bench-v0/suite.json" in paths
    assert "bench/qat-bench-v0/tools/reference_ledger.py" in paths
    assert "bench/qat-bench-v0/tools/build_suite.py" in paths
    assert "bench/qat-bench-v0/tasks/QB-01-tamper/golden/expected-ledger.json" in paths
    assert "python/qat_bench/graders/qb01_tamper.py" in paths
    assert "python/qat_bench/harness.py" in paths
    assert "schemas/sijill-proof.schema.json" in paths
    roles = {entry["role"] for entry in lock["files"]}
    assert {"suite", "fixture", "golden", "grader", "generator", "harness", "schema"} <= roles
    for entry in lock["files"]:
        assert entry["sha256"] and len(entry["sha256"]) == 64
        assert entry["bytes"] > 0


def test_lock_tamper_detection_on_a_temp_copy(tmp_path: Path) -> None:
    """A changed locked file must be reported (pure function, no repo mutation)."""
    import shutil

    from qat_bench import suite as suite_mod

    fake_root = tmp_path / "qat"
    shutil.copytree(SUITE_DIR, fake_root / "bench" / "qat-bench-v0")
    (fake_root / "schemas").mkdir()
    for path in (ROOT / "schemas").glob("*.json"):
        shutil.copy2(path, fake_root / "schemas" / path.name)
    (fake_root / "python" / "qat_bench" / "graders").mkdir(parents=True)
    for path in (ROOT / "python" / "qat_bench").glob("*.py"):
        shutil.copy2(path, fake_root / "python" / "qat_bench" / path.name)
    for path in (ROOT / "python" / "qat_bench" / "graders").glob("*.py"):
        shutil.copy2(path, fake_root / "python" / "qat_bench" / "graders" / path.name)
    assert suite_mod.verify_lock(fake_root)["ok"]
    target = fake_root / "bench" / "qat-bench-v0" / "tasks" / "QB-01-tamper" / "golden" / "expected-ledger.json"
    target.write_text(target.read_text(encoding="utf-8") + " ", encoding="utf-8")
    report = suite_mod.verify_lock(fake_root)
    assert not report["ok"]
    assert any(item["path"].endswith("expected-ledger.json") for item in report["mismatches"])
