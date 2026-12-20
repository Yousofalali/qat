#!/usr/bin/env python3
"""QAT silicon shootout — honest, single-host, reproducible measurements.

Measures what exists on this host (2026-12-20):
  1. qat-brain T0 in-process (native CPU, release)  -> measure_latency example JSON
  2. qat-brain T0 via the CLI round-trip             -> `qat brain decide --input <fixture>`
  3. qat-brain T0 compiled to wasm32-wasip1 and run in wasmtime (Python)
  4. ONNX/NPU: reported from `qat doctor --json`; NOT benchmarked (no ONNX model active)

Outputs benchmarks/RESULTS.json (+ prints a markdown table).

This is NOT a QAT Bench claim: single host, single run, no baseline. Numbers are
recorded with host/date/command so anyone can re-run. wasm32-wasip2 (component)
is the format used by qat-rsi; the wasip1 core module is used here for the
browser/benchmark path (wasmtime-py runs core modules, not components).

Run:
    python benchmarks/run_shootout.py
    python benchmarks/run_shootout.py --iterations 50 --json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "crates" / "qat-brain" / "fixtures" / "allow.json"
OUT = Path(__file__).resolve().parent / "RESULTS.json"


def find_qat() -> Path | None:
    for c in (ROOT / "target" / "release" / "qat.exe", ROOT / "target" / "debug" / "qat.exe",
              ROOT / "dist" / "qat" / "qat.exe", ROOT / "target" / "release" / "qat"):
        if c.exists():
            return c
    return None


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], timeout: int = 120, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout, **kw)


def parse_last_json(text: str):
    """Extract the first balanced JSON object from a blob of text."""
    start = text.find("{")
    if start < 0:
        return None
    dec = json.JSONDecoder()
    try:
        obj, _ = dec.raw_decode(text[start:])
        return obj
    except Exception:
        return None


def measure_latency(qat: Path | None) -> dict:
    """In-process native CPU timing: run the built measure_latency example."""
    exe = ROOT / "target" / "release" / "examples" / "measure_latency.exe"
    if not exe.exists():
        exe2 = ROOT / "target" / "release" / "examples" / "measure_latency"
        exe = exe2 if exe2.exists() else exe
    if not exe.exists():
        return {"status": "not measured", "reason": "measure_latency example binary not built"}
    p = run([str(exe), str(FIXTURE)], timeout=180)
    if p.returncode != 0:
        return {"status": "error", "reason": p.stderr.strip()[:300]}
    j = parse_last_json(p.stdout)
    if not j:
        return {"status": "error", "reason": "could not parse measure_latency JSON"}
    return {
        "status": "measured",
        "source": "target/release/examples/measure_latency.exe crates/qat-brain/fixtures/allow.json",
        "artifact_sha256": sha256(exe),
        "host": j.get("host"), "measured_at_utc": j.get("measured_at_utc"),
        "iterations": j.get("iterations") or (j.get("decide_parsed_request") or {}).get("iterations"),
        "warmup_iterations": j.get("warmup_iterations"),
        "profile": j.get("profile"), "tier": j.get("tier"),
        "verdict": j.get("verdict"), "policy_version": j.get("policy_version"),
        "decision_hash": j.get("decision_hash"),
        "decide_parsed_request_ns": (j.get("decide_parsed_request") or {}).get("per_decision_ns"),
        "decide_json_parse_plus_decide_ns": (j.get("decide_json_parse_plus_decide") or {}).get("per_decision_ns"),
        "elapsed_ns_parsed": (j.get("decide_parsed_request") or {}).get("elapsed_ns"),
        "elapsed_ns_json": (j.get("decide_json_parse_plus_decide") or {}).get("elapsed_ns"),
    }


def measure_cli(qat: Path | None, iterations: int) -> dict:
    if not qat or not FIXTURE.exists():
        return {"status": "not measured", "reason": "qat binary or fixture missing"}
    times = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        p = run([str(qat), "brain", "decide", "--input", str(FIXTURE)], timeout=60)
        dt = (time.perf_counter() - t0) * 1000.0
        if p.returncode != 0:
            return {"status": "error", "reason": f"exit {p.returncode}: {p.stderr[:200]}"}
        times.append(dt)
    times.sort()
    return {"status": "measured", "source": f"{qat.name} brain decide --input <fixture> × {iterations}",
            "iterations": iterations, "median_ms": round(statistics.median(times), 2),
            "min_ms": round(min(times), 2), "max_ms": round(max(times), 2)}


def measure_wasm(iterations: int) -> dict:
    wasm = ROOT / "target" / "wasm32-wasip1" / "release" / "examples" / "wasm_cli.wasm"
    wasm2 = ROOT / "target" / "wasm32-wasip2" / "release" / "examples" / "wasm_cli.wasm"
    res = {"status": "not measured", "wasm32_wasip1": None, "wasm32_wasip2": None}
    if wasm2.exists():
        res["wasm32_wasip2"] = {"artifact": str(wasm2.relative_to(ROOT)), "bytes": wasm2.stat().st_size,
                                 "sha256": sha256(wasm2), "note": "component (qat-rsi format); not runnable by wasmtime-py"}
    if not wasm.exists():
        res["reason"] = "wasm32-wasip1 wasm_cli.wasm not built"
        return res
    res["wasm32_wasip1"] = {"artifact": str(wasm.relative_to(ROOT)), "bytes": wasm.stat().st_size, "sha256": sha256(wasm)}
    try:
        from wasmtime import Store, Module, Linker, WasiConfig
    except Exception as exc:
        res["reason"] = f"wasmtime Python module unavailable: {exc}"
        return res
    req = FIXTURE.read_text(encoding="utf-8")
    times = []
    out = None
    with tempfile.TemporaryDirectory() as td:
        of = Path(td) / "out.txt"; ef = Path(td) / "err.txt"; inf = Path(td) / "in.txt"; inf.write_text(req, encoding="utf-8")
        for _ in range(iterations):
            t0 = time.perf_counter()
            store = Store()
            module = Module.from_file(store.engine, str(wasm))
            linker = Linker(store.engine)
            linker.define_wasi()
            cfg = WasiConfig()
            cfg.argv = ["wasm_cli"]; cfg.stdin_file = str(inf); cfg.stdout_file = str(of); cfg.stderr_file = str(ef)
            store.set_wasi(cfg)
            inst = linker.instantiate(store, module)
            inst.exports(store)["_start"](store)
            dt = (time.perf_counter() - t0) * 1000.0
            times.append(dt)
            out = of.read_text(encoding="utf-8", errors="replace")
    times.sort()
    return {"status": "measured", "source": "wasmtime-py: instantiate wasm32-wasip1 wasm_cli + run T0 decide",
            "iterations": iterations, "median_ms": round(statistics.median(times), 2),
            "min_ms": round(min(times), 2), "max_ms": round(max(times), 2),
            "verdict_output_ok": '"verdict":"allow"' in (out or ""),
            "output_head": (out or "")[:200]}


def onnx_npu(qat: Path | None) -> dict:
    if not qat:
        return {"status": "not measured", "reason": "qat binary not found"}
    p = run([str(qat), "doctor", "--json"], timeout=60)
    j = parse_last_json(p.stdout)
    if not j:
        return {"status": "not measured", "reason": "doctor --json not parseable"}
    rt = j.get("runtime", {}) or {}
    lb = rt.get("local_backend", {}) or {}
    hw = j.get("hardware", {}) or {}
    return {
        "status": "not benchmarked (no ONNX model active)",
        "ort_runtime_available": lb.get("ort_runtime_available"),
        "ort_version": lb.get("ort_version"),
        "directml_build_supported": lb.get("directml_build_supported"),
        "directml_active": lb.get("directml_active"),
        "embedding_model": (lb.get("embedding") or {}).get("state"),
        "anomaly_model": (lb.get("anomaly") or {}).get("state"),
        "embedding_backend": lb.get("embedding_backend"),
        "anomaly_backend": lb.get("anomaly_backend"),
        "gpus": hw.get("gpus"), "npus": hw.get("npus"),
        "note": "doctor: no optional ONNX model is active; embeddings use hashing-trick, anomaly is statistical.",
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iterations", type=int, default=20)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    qat = find_qat()

    res = {
        "schema": "qat.silicon-shootout.v1",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": {"machine": platform.machine(), "os": platform.system(), "release": platform.release(),
                 "python": platform.python_version(), "node": None},
        "note": "single host, single run; not a QAT Bench claim; no baseline; Linux/Ring-0 UNVERIFIED",
        "measurements": {
            "cpu_t0_inprocess": measure_latency(qat),
            "cli_roundtrip": measure_cli(qat, args.iterations),
            "wasm32_wasip1_wasmtime": measure_wasm(args.iterations),
            "onnx_npu": onnx_npu(qat),
        },
    }
    OUT.write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        m = res["measurements"]
        print("QAT silicon shootout —", res["generated_utc"])
        print("host:", res["host"]["machine"], res["host"]["os"], res["host"]["release"])
        c = m["cpu_t0_inprocess"]
        if c.get("status") == "measured":
            print(f"CPU in-process T0 (parsed): median {c['decide_parsed_request_ns']['median']} ns  "
                  f"(json+decide median {c['decide_json_parse_plus_decide_ns']['median']} ns, "
                  f"{c['iterations']} iters)")
        else:
            print("CPU in-process:", c.get("status"), c.get("reason", ""))
        cli = m["cli_roundtrip"]
        print("CLI round-trip:", cli.get("status"), cli.get("median_ms"), "ms median" if cli.get("status") == "measured" else "")
        w = m["wasm32_wasip1_wasmtime"]
        print("wasm32-wasip1 (wasmtime):", w.get("status"), w.get("median_ms"), "ms median" if w.get("status") == "measured" else "", w.get("reason", ""))
        print("ONNX/NPU:", m["onnx_npu"].get("status"))
        print("wrote", OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
