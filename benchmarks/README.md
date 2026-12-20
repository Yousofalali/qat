# QAT silicon shootout — what was actually measured

`run_shootout.py` records one reproducible, **single-host** comparison of the `qat-brain` T0
decision core across the runtimes available on this machine. It is **not** a QAT Bench claim
(no baseline, no repeated hosts): read `RESULTS.json` and re-run the command.

```powershell
# from the repo root; needs the release CLI + qat-brain example built
cargo build --release -p qat-cli
cargo build --release -p qat-brain --example measure_latency
python benchmarks/run_shootout.py --iterations 20
```

## Results (2026-12-20, host DESKTOP-SQC5678, Intel Core Ultra 9 285H)

| Path | Median | Notes |
|---|---:|---|
| T0 in-process, parsed request (native CPU, release) | **3,400 ns** | 20,000 iterations, 2,000 warmup |
| T0 JSON parse + decide (native CPU, release) | **5,600 ns** | same run |
| CLI round-trip (`qat brain decide --input fixture`) | **18.47 ms** | process spawn dominates |
| `wasm32-wasip1` core module under `wasmtime` (Python) | **24.71 ms** | instantiate + `_start`, 20 iterations |
| ONNX Runtime / Arc 140T / AI Boost NPU | **not benchmarked** | no ONNX model active (`0/4` loaded); DirectML build-supported but never attempted/active |

Artifacts: `target/wasm32-wasip1/release/examples/wasm_cli.wasm` (212,473 B, core module) and
`target/wasm32-wasip2/release/examples/wasm_cli.wasm` (235,587 B, **component** — the qat-rsi
format). The `wasm32-wasip2` component cannot be loaded by `wasmtime-py` (core-module API);
the wasip1 build is what the benchmark executes. `crates/qat-brain/examples/wasm_cli.rs` is the
stdin→stdout wrapper around `qat_brain::decide_json`.

## Honesty notes

- These are **single-host, single-run** measurements; the in-process numbers match the
  `qat-brain` latency log (3.3–4.0 µs median parsed decision across runs; run-to-run variance).
- The CLI and wasm numbers include process/instance startup; they are not compute costs.
- **ONNX/NPU is not benchmarked**: no ONNX model is bundled or active. `qat doctor` reports
  ONNX Runtime available and DirectML build-supported, `directml_attempted=false`.
- **Linux / Ring-0 is UNVERIFIED** (WSL2 absent). Nothing here changes the claim register;
  see `docs/CLAIMS.md` and `docs/BENCHMARKS.md` for the actual L1 claims.
- A zero-install browser playground **is shipped in v1.1.0**: `docs/index.html` loads
  `docs/wasm/qat_brain.wasm` through a small Wasm shim. The same module also runs under
  wasmtime; no network or model is involved (T0 only).
