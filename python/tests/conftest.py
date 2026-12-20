from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "python") not in sys.path:
    sys.path.insert(0, str(ROOT / "python"))

from qat_bench import QatRunner, find_qat_binary  # noqa: E402


@pytest.fixture(scope="session")
def qat_binary() -> Path:
    return find_qat_binary(ROOT)


@pytest.fixture()
def qat(qat_binary: Path, tmp_path: Path) -> QatRunner:
    home = tmp_path / "home"
    home.mkdir()
    return QatRunner(binary=qat_binary, home=home)


@pytest.fixture(scope="session")
def bench_run(qat_binary: Path, tmp_path_factory: pytest.TempPathFactory) -> dict:
    """One recorded 1-trial run of QB-01..QB-04 used by integration/schema tests."""
    from qat_bench.harness import run_suite

    out = tmp_path_factory.mktemp("bench-results")
    return run_suite(
        root=ROOT,
        task_ids=["QB-01", "QB-02", "QB-03", "QB-04"],
        trials=1,
        out=out,
        run_id="pytest-n1",
        binary=qat_binary,
        progress=False,
    )
