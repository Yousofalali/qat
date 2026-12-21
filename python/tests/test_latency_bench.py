"""The latency bench must emit structured, reproducible measurements."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_latency_bench_emits_medians_and_throughput(qat_binary: Path, tmp_path: Path) -> None:
    out = tmp_path / "latency.json"
    completed = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "bench_latency.py"),
            "--qat",
            str(qat_binary),
            "--out",
            str(out),
            "--iterations",
            "8",
            "--warmup",
            "2",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["schema"] == "qat.latency-bench.v1"
    assert report["iterations"] == 8
    for name in ("brain_decide_cli", "ledger_append_cli", "proof_verify_cli"):
        measurement = report["measurements"][name]
        assert measurement["count"] == 8
        assert measurement["median_ns"] > 0
        assert measurement["p95_ns"] >= measurement["median_ns"]
        # CLI round-trips include process spawn. A 5 s median would mean the
        # binary hung; healthy hosts finish well below that ceiling.
        assert measurement["median_ns"] < 5_000_000_000
        assert report["throughput_per_sec"][name] > 0
