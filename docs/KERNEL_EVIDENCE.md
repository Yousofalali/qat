# Signed kernel confinement evidence (Aegis receipt v1 additive profile)

**Status:** implemented in `qat-sandbox` + `qat-aegis` (branch `feat/ati`). This is an additive profile inside `qat-aegis.receipt/1`: legacy receipts keep their original bytes and 14/15-check verification; fresh receipts carry the sandbox backend's live report inside the signed JSON and validate it in the existing `schemas` check.

## What is now signed

`EffectReceipt.confinement` carries the five original fields plus optional measured fields copied directly from `qat_sandbox::ConfinementReport` returned for that child:

| Field | Source | Meaning |
|---|---|---|
| `report_schema` | `report.schema` | `qat.sandbox.report/1`; marks the summary as measured rather than legacy |
| `landlock_abi` | `report.landlock_abi` | Landlock ABI negotiated for the child (Linux) |
| `seccomp` | `report.seccomp` | Whether the child was measured with seccomp active (Linux) |
| `bpf_lsm` | `report.bpf_lsm` | Whether cgroup-scoped BPF-LSM programs were attached (Linux privileged backend) |
| `cgroup` | `report.cgroup` | Session cgroup path for the BPF backend (Linux) |
| `appcontainer_sid` | `report.appcontainer_sid` | AppContainer SID created for this Windows child |

`appcontainer_sid`, `landlock_abi`, `cgroup` and the boolean flags are omitted when absent/false, so legacy receipts serialize byte-identically and recompute the same `id`. All measured fields enter `EffectReceipt::compute_id`; the transaction ledger node embeds the exact receipt and is Ed25519-signed. Editing a SID, ABI, seccomp/BPF flag or cgroup changes the receipt id and breaks `transaction-node`/`receipt-id` verification.

## Consistency checks

When `report_schema` (or any measured field) is present, `schemas` rejects:

- measured fields without `report_schema = qat.sandbox.report/1`;
- `windows-appcontainer-job` without an `S-1-15-2-*` AppContainer SID, with Linux-only fields, with `enforced=false`, or claiming `denial_reporting=true`;
- `linux-landlock-seccomp` without Landlock ABI ≥ 1, or `enforced=true` with `seccomp=false`, or carrying BPF/cgroup/Windows fields;
- `linux-landlock-seccomp-bpf-lsm` without Landlock ABI ≥ 1, `seccomp=true`, `bpf_lsm=true`, `enforced=true` and a non-empty cgroup path;
- `unconfined` with `enforced=true`, privileged fields or `denial_reporting=true`;
- unknown backends carrying measured evidence.

Check counts stay **14** for an unbound legacy/new bundle and **15** with the optional authorization binding; the kernel evidence is validated inside `schemas`, not as a separate counter. The report detail names the measured confinement evidence.

## Honesty boundary

These fields are **the recorder's signed copy of the sandbox report for this child**, not remote attestation. A compromised recorder can lie about them, and `enforced` is still self-reported by the host. On Windows, per-operation denial events are not collected; `denial_reporting` is false and the validator rejects `true`. On Linux, Landlock file/network denials are enforced by the kernel without per-operation reporting; seccomp process-creation denials and the BPF backend's events are reported. See `docs/SANDBOX.md` for backend semantics and limits.

TEE/remote attestation of the recorder or host is a separate layer (EAT/CWT attestation binding); kernel evidence does not become hardware-attested because it is signed by the software ledger key.

## Verification

```bash
cargo test -p qat-aegis --locked
cargo test -p qat-sandbox --locked
```

The Windows integration test creates a real AppContainer child, then asserts the fresh receipt contains `report_schema = qat.sandbox.report/1` and a measured `S-1-15-2-*` SID; unit tests cover legacy serialization, every backend rule, denial-reporting rejection and receipt-id sensitivity to SID changes. Linux runtime evidence for Landlock, seccomp and BPF-LSM is collected separately by the Linux kernel test workflow / VM harness.

## Linux runtime evidence (2026-12-28)

The `.github/workflows/linux-sandbox.yml` run at commit `5a4f039` executed on Ubuntu 24.04 kernel `7.0.0-1018-aws` with Landlock ABI 8, seccomp and `bpf` in the active LSM list:

- unprivileged Landlock + seccomp suite: **5 passed, 0 failed** (files, processes, TCP without scope, QAT home/proc/UDP, required confinement fail-closed);
- privileged cgroup-scoped BPF-LSM + cgroup connect test under root: **1 passed, 0 failed** (outside read/connect denied and reported; loopback allowed and reported; host unaffected).

Full logs, kernel/LSM/cgroup facts and sha256 hashes: [`LINUX_SANDBOX_EVIDENCE.md`](LINUX_SANDBOX_EVIDENCE.md) and `docs/release-evidence/linux-sandbox-5a4f039/`.
