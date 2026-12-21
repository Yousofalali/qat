#!/usr/bin/env python3
"""Reproducible QAT latency and throughput measurement.

Single-host, single-run. Not a QAT Bench claim. Writes JSON with medians,
percentiles and throughput for:

* ``qat brain decide`` CLI round-trip
* ledger append
* proof verify

Usage::

    python scripts/bench_latency.py --qat target/release/qat --out /tmp/qat-latency.json
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


ALLOW_REQUEST = {
    "action": "recon",
    "target": "127.0.0.1",
    "scope": {
        "allowed_cidrs": ["127.0.0.1/32"],
        "allowed_domains": ["localhost"],
        "allowed_operations": ["recon"],
    },
    "evidence": "observed",
    "risk": "low",
    "operator_decision": True,
}


def percentile(samples: list[float], pct: float) -> float:
    if not samples:
        raise ValueError("no samples")
    ordered = sorted(samples)
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * pct
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    weight = rank - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def summarize(samples_ns: list[int]) -> dict[str, float]:
    values = [float(item) for item in samples_ns]
    return {
        "count": len(values),
        "min_ns": min(values),
        "median_ns": statistics.median(values),
        "p95_ns": percentile(values, 0.95),
        "max_ns": max(values),
        "mean_ns": statistics.fmean(values),
    }


def run(qat: Path, args: list[str], env: dict[str, str], stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        [str(qat), *args],
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=False,
    )
    if completed.returncode not in {0, 3}:
        raise RuntimeError(
            f"qat {' '.join(args)} exited {completed.returncode}\n{completed.stderr}"
        )
    return completed


def measure(qat: Path, iterations: int, warmup: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="qat-latency-") as tmp:
        home = Path(tmp) / "home"
        home.mkdir()
        env = os.environ.copy()
        env["QAT_HOME"] = str(home)
        env["QAT_FORCE_LOCAL"] = "1"
        request_path = Path(tmp) / "allow.json"
        request_path.write_text(json.dumps(ALLOW_REQUEST), encoding="utf-8")

        decide_samples: list[int] = []
        for index in range(warmup + iterations):
            started = time.perf_counter_ns()
            completed = run(qat, ["brain", "decide", "--input", str(request_path)], env)
            elapsed = time.perf_counter_ns() - started
            if completed.returncode != 0:
                raise RuntimeError(f"allow decide exited {completed.returncode}")
            if index >= warmup:
                decide_samples.append(elapsed)

        append_samples: list[int] = []
        for index in range(warmup + iterations):
            started = time.perf_counter_ns()
            completed = run(
                qat,
                [
                    "ledger",
                    "append",
                    "--kind",
                    "host",
                    "--label",
                    f"bench-{index}",
                    "--json",
                ],
                env,
            )
            elapsed = time.perf_counter_ns() - started
            if completed.returncode != 0:
                raise RuntimeError(f"ledger append exited {completed.returncode}")
            if index >= warmup:
                append_samples.append(elapsed)

        proof = Path(tmp) / "bench.qat-proof"
        run(qat, ["replay", "--proof", str(proof)], env)
        verify_samples: list[int] = []
        for index in range(warmup + iterations):
            started = time.perf_counter_ns()
            completed = run(qat, ["proof", "verify", str(proof)], env)
            elapsed = time.perf_counter_ns() - started
            if completed.returncode != 0:
                raise RuntimeError(f"proof verify exited {completed.returncode}")
            if index >= warmup:
                verify_samples.append(elapsed)

        decide = summarize(decide_samples)
        append = summarize(append_samples)
        verify = summarize(verify_samples)
        return {
            "schema": "qat.latency-bench.v1",
            "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "note": "single host, single run; not a QAT Bench claim; CLI numbers include process spawn",
            "host": {
                "os": platform.system(),
                "release": platform.release(),
                "machine": platform.machine(),
                "python": platform.python_version(),
            },
            "iterations": iterations,
            "warmup": warmup,
            "qat": str(qat),
            "measurements": {
                "brain_decide_cli": decide,
                "ledger_append_cli": append,
                "proof_verify_cli": verify,
            },
            "throughput_per_sec": {
                "brain_decide_cli": 1_000_000_000.0 / decide["median_ns"],
                "ledger_append_cli": 1_000_000_000.0 / append["median_ns"],
                "proof_verify_cli": 1_000_000_000.0 / verify["median_ns"],
            },
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qat", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--iterations", type=int, default=20)
    parser.add_argument("--warmup", type=int, default=3)
    args = parser.parse_args()
    if not args.qat.is_file():
        print(f"qat binary not found: {args.qat}", file=sys.stderr)
        return 1
    report = measure(args.qat, args.iterations, args.warmup)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["measurements"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
