# Hardware and verification matrix

> **v2.2.0 note (2026-12-20):** This matrix preserves the recorded **v1.0.0** doctor run
> below as dated evidence. Since v2.2.0, `qat doctor` also reports TPM presence/readiness
> and hardware-attestation honesty (`tpm`, `signing_key: software-ed25519 (not
> hardware-bound)`, `hardware_attestation: {performed:false, status:"not_performed"}`);
> see [PRIVACY.md](PRIVACY.md) §6. No hardware attestation is claimed or performed, and
> no Linux/Ring-0 runtime verification has been added since this run.

**Host:** `DESKTOP-SQC5678` · Windows 11 Pro for Workstations Insider Preview, x64 (OS build 10.0.26340)  
**Build:** QAT `1.0.0` (`target\release\qat.exe`)  
**Doctor run:** 2026-12-20T15:42:10Z

This is what QAT 1.0.0 actually observed and exercised on one Windows 11 x64 host. It is not a general support statement, benchmark, or certification. Anything marked **UNVERIFIED** has no passing runtime evidence and must not be presented as verified.

Architecture diagram: [`docs/assets/architecture.svg`](assets/architecture.svg) · animated banner: [`docs/assets/hero-banner-animated.svg`](assets/hero-banner-animated.svg)

## Evidence used

- **Primary — current doctor run.** Ran `.\target\release\qat.exe doctor --json` in the repo root on 2026-12-20: exit code `0`, `"ok": true`, generated `2026-12-20T15:42:10.101Z`. The complete output is preserved verbatim in [`.state/evidence/hardware-matrix-doctor.json`](../.state/evidence/hardware-matrix-doctor.json). It is the source for the GPU, NPU, ORT, DirectML, Flutter, wasm32, WSL2 and Ring-0 rows unless a cell notes otherwise.
- **Corroborating — end-to-end smoke.** [`.state/evidence/final-smoke.log`](../.state/evidence/final-smoke.log) has 8/8 `[OK]` steps; [`.state/evidence/final-smoke-summary.json`](../.state/evidence/final-smoke-summary.json) records `"all_ok": true` and `"platform": "windows-x64"`. It ran at 15:17:48Z against a `qat.exe` whose SHA-256 starts `ccb602368bcc`; the doctor run above used the current build, whose SHA-256 starts `b6643e3019e1`. The smoke therefore corroborates the 1.0.0 build lineage but is **not** a hash-identical rerun against the current binary.
- **Supplemental host readout.** WMI (`Win32_OperatingSystem`, `Win32_Processor`) supplied the OS caption/build and CPU model/core counts; `qat doctor` reports `windows` + `x86_64` but not those details. This is labelled as supplemental wherever used.

## Status legend

| Status | Meaning |
|---|---|
| **VERIFIED** | Checked or exercised on this host by the current doctor run, or by the smoke run where noted. |
| **OBSERVED** | Present in a host/doctor readout, but no QAT workload was exercised against it. |
| **BUILD-SUPPORTED** | Compiled/linked capability only; no runtime result. |
| **UNVERIFIED** | No passing runtime evidence. Do not rely on it. |
| **UNAVAILABLE** | The prerequisite is absent on this host. |

## Matrix

| Surface | What the evidence says | Status | Evidence source |
|---|---|---|---|
| **Windows 11 x64 host** | Windows 11 Pro for Workstations Insider Preview, x64, build `10.0.26340` | **VERIFIED** | doctor `platform`: `windows` / `x86_64`; final smoke `platform: windows-x64`, 8/8 steps `[OK]`; OS caption/build from WMI |
| **CPU** | `Intel(R) Core(TM) Ultra 9 285H` · 16 cores, 16 logical processors | **OBSERVED** | WMI `Win32_Processor`; `qat.exe` ran on x64 (doctor exit 0). No CPU benchmark was run. |
| **GPU** | `Intel(R) Arc(TM) 140T GPU (16GB)` | **OBSERVED · compute UNVERIFIED** | doctor `hardware.gpus`; no model was active and `directml_attempted: false`, so no GPU inference was exercised |
| **NPU** | Candidates: `Intel(R) AI Boost`, `Microsoft Input Configuration Device` · `intel_npu_candidate: true` | **OBSERVED candidate · execution UNVERIFIED** | doctor `hardware.npus`; no NPU execution path or result is reported. `Microsoft Input Configuration Device` is verbatim PnP output, not proof of an NPU. |
| **ONNX Runtime (ORT)** | `ort 2.0.0-rc.15 / ONNX Runtime API 31.x` · runtime available | **VERIFIED (available)** | doctor `runtime.local_backend.ort_runtime_available: true`, `ort_runtime_error: null`, `ort_version`. 0 ONNX models were loaded; active fallbacks were `hashing-trick:blake3-384` (embeddings) and `statistical:online-token-rarity` (anomaly). |
| **DirectML** | `directml_build_supported: true` · `directml_attempted: false` · `directml_active: false` · `cpu_fallback_used: false` | **BUILD-SUPPORTED · runtime UNVERIFIED** | doctor `runtime.local_backend`; all optional ONNX models were absent, so the DirectML execution provider was never attempted. `postrelease-directml-gate.log` is a `cargo check` gate only, not a GPU run. |
| **Flutter / HUD** | Flutter `3.50.3` (stable), Dart `3.14.3`; Flutter toolchain check ok; HUD release path check ok | **VERIFIED (toolchain)** | doctor `checks.flutter_toolchain`, `checks.hud_release`, `toolchain.flutter`; final smoke `[OK] hud-launch` on the prior binary (`qat_core.dll` loaded, window + screenshot recorded) |
| **wasm32** | `wasm32-wasip2` target installed | **VERIFIED** | doctor `checks.wasm32_wasip2: ok`, `toolchain.wasm32_wasip2: true`; final smoke `[OK] rsi-wasm-pipeline`: real `cargo build wasm32-wasip2` + sandbox + hot-mount + invoke + hot-swap + signed skill |
| **WSL2** | `state: unavailable` · exit code `50` · "Windows Subsystem for Linux is not installed on this host" | **UNAVAILABLE** | doctor `wsl2` and optional check `checks.wsl2` (`ok: false`); doctor still returns `ok: true`; final smoke doctor line: `WSL2=unavailable` |
| **Linux / Ring-0** | `status: UNVERIFIED` · reason: "WSL2 is not installed on this host" | **UNVERIFIED** | doctor `linux_ring0` and `warnings[0]`: "WSL2/Linux is unavailable: Ring-0 eBPF runtime verification is UNVERIFIED; generated policy and host-neutral checks remain usable." No Linux/Ring-0 runtime test was completed. On Windows, `qat-ring0` decisions are advisory (`enforced=false`); see [ARCHITECTURE.md](ARCHITECTURE.md) and the [qat-ring0 README](../crates/qat-ring0/README.md). |

## Doctor check roll-up

`qat doctor --json` returned `"ok": true`: all required checks passed and one optional check failed (`wsl2`).

| Check | Required | Result | Detail |
|---|---|---|---|
| `ledger_integrity` | yes | **PASS** | `ok: true`; no ledger issues |
| `wasm32_wasip2` | yes | **PASS** | `ok: true`; rustup target present |
| `flutter_toolchain` | no | **PASS** | `ok: true`; Flutter 3.50.3 stable / Dart 3.14.3 |
| `zword` | no | **PASS** | `ok: true`; `tools\zword.exe` found |
| `hud_release` | no | **PASS** | `ok: true`; release HUD executable found |
| `wsl2` | no | **UNAVAILABLE** | `ok: false`, exit 50; WSL2 is not installed |

## What is explicitly not claimed

- **No GPU or NPU inference result.** ORT being available does not mean acceleration was exercised. Zero ONNX models were active on this host, so the deterministic hashing and statistical fallbacks were used.
- **No DirectML runtime verification.** `directml_build_supported: true` is a build capability; `directml_attempted` and `directml_active` are both `false`.
- **No Linux / Ring-0 verification.** WSL2 is absent and the doctor's `linux_ring0.status` is `UNVERIFIED`. On Windows, `qat-ring0` is advisory only (`enforced=false`).
- **No hash-identical rerun of the smoke.** The end-to-end smoke predates the current binary; it is cited as corroboration, while the current doctor output above is the primary evidence for current-run rows.
- **No universal hardware support list.** CPU/GPU/NPU entries describe this one host (`DESKTOP-SQC5678`) at one point in time.

## Reproduce

```powershell
cd C:\Users\Yousof\Desktop\QATT\qat
.\target\release\qat.exe doctor --json
Get-FileHash .\target\release\qat.exe -Algorithm SHA256
```

```text
qat 1.0.0
doctor exit: 0 · ok: true · generated_utc: 2026-12-20T15:42:10.101Z
current qat.exe SHA-256: B6643E3019E14B08AB47A7E980F00A0147B6FDD5C5053AB6F13AA8D9ECFF815F
```
