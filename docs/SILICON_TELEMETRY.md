# QAT — Silicon & Benchmark Verdict Card

![QAT Silicon & Benchmark Verdict Card — DESKTOP-SQC5678 — 2026-12-20 UTC](assets/qat-verdict.svg)

**Host:** `DESKTOP-SQC5678` · **UTC date:** `2026-12-20` · **QAT:** `1.0.0`

**Verdict basis:** single-host measurement, not a benchmark claim. Every value below is read from local evidence on this host; unknown or missing values are printed as `not measured / unavailable`.

**Source:** `target/release/qat.exe doctor --json` (host / runtime) and `.state/evidence/qat-brain-latency.log` (qat-brain T0 latency); full fields in [Evidence sources](#evidence-sources).

## Silicon

| Component | Reported by host | State | Evidence note |
|---|---|---|---|
| **CPU** | Intel(R) Core(TM) Ultra 9 285H | MEASURED | qat-brain T0 timing host · latency log header |
| **GPU** | Intel(R) Arc(TM) 140T GPU (16GB) | DETECTED · NOT EXERCISED | DirectML · build=true · attempted=false · active=false |
| **NPU** | Intel(R) AI Boost · Microsoft Input Configuration Device | DETECTED · NOT EXERCISED | intel_npu_candidate: true · 2 listed by doctor |

- GPU inference: **not measured** — detected in doctor hardware output, not exercised by a recorded inference run.
- NPU inference: **not measured** — detected in doctor hardware output, not exercised by a recorded inference run.
- GPU metadata: gpu count: 1 · intel_arc_igpu=true · nvidia_cuda_candidate=false.
- NPU metadata: npu count: 2 · intel_npu_candidate=true.

## ONNX, ORT & runtime state

| Item | Value | Detail |
|---|---|---|
| ONNX Runtime | `available` | ort 2.0.0-rc.15 / ONNX Runtime API 31.x |
| ONNX models | `0 / 4 loaded` | absent · embedding, anomaly, whisper encoder, whisper decoder |
| Embedding backend | `hashing-trick:blake3-384` | doctor field `embedding_backend` |
| Anomaly backend | `statistical:online-token-rarity` | doctor field `anomaly_backend` |
| Whisper | unavailable | `whisper_available=false` |
| DirectML | `supported · not attempted` | build=true · attempted=false · active=false · cpu_fallback=false |
| GPU / NPU inference | `not measured` / `not measured` | no GPU/NPU inference result is present in these sources |

ORT available · 0 / 4 loaded · no GPU/NPU inference measured.

## qat-brain T0 latency

| Decision path | min (ns) | median (ns) | mean (ns) | p95 (ns) | p99 (ns) | max (ns) |
|---|---:|---:|---:|---:|---:|---:|
| `decide` — parsed request | 3,100 | **4,000** | 4,125.795 | 4,300 | 4,900 | 152,800 |
| `decide_json` — parse + decide | 5,000 | **6,300** | 6,408.085 | 6,500 | 8,400 | 127,500 |

- **Run:** `release` profile · tier `T0` · policy `qat-brain.t0/1.0.0` · crate `1.0.0` · 20,000 iterations · 2,000 warmup · verdict `allow` · fixture `crates/qat-brain/fixtures/allow.json`.
- **Measured:** `2026-12-20T15:27:21.982Z` · harness `qat-brain/examples/measure_latency.rs` · decision hash `258a5e22e196b6f658eb5d4bf6094d7f1c1a5a40dfe60ef7d7126fcae5d43fd8`.
- **Method note:** Per-decision timing excludes fixture file I/O. Values are nanoseconds on this host and run only.

## WSL2 / Ring-0

| Check | State | Detail |
|---|---|---|
| WSL2 | `unavailable · exit code 50` | Windows Subsystem for Linux is not installed on this host |
| Linux Ring-0 | **UNVERIFIED** | WSL2 is not installed on this host |

> WSL2/Linux is unavailable: Ring-0 eBPF runtime verification is UNVERIFIED; generated policy and host-neutral checks remain usable.

## Evidence sources

| # | Source | Captured | Detail |
|---|---|---|---|
| 01 | `target/release/qat.exe doctor --json` | `2026-12-20T15:52:39.744Z` | generated_utc 2026-12-20T15:52:39.744Z · QAT 1.0.0 · doctor ok=true · 5/6 checks ok · warning: wsl2 |
| 02 | `.state/evidence/qat-brain-latency.log` | `2026-12-20T15:27:21.982Z` | measured_at_utc 2026-12-20T15:27:21.982Z · exit_code 0 · harness qat-brain/examples/measure_latency.rs · fixture crates/qat-brain/fixtures/allow.json · decision_hash 258a5e22e196b6f658eb5d4bf6094d7f1c1a5a40dfe60ef7d7126fcae5d43fd8 · verdict allow |

**Reproduce:** `python scripts/verdict_card.py --out docs/assets/qat-verdict.svg --md docs/SILICON_TELEMETRY.md`

**Scope:** Single-host measurement, not a benchmark claim. Missing values are printed as `not measured / unavailable`. No cross-host ranking or benchmark score is claimed.

Generated 2026-12-20T15:52:38Z by `scripts/verdict_card.py` from the sources above.
