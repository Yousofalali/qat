# qat-ring0-ebpf — host-neutral BPF-LSM policy compiler

Workspace member that **builds on Windows**. It holds the cross-platform policy
compiler/evaluator plus a `#[cfg(target_os = "linux")]`-gated aya loader.

| Module | Contents |
|---|---|
| `policy` | `BpfLsmPolicy`, `BpfRule`, `LsmHook`, `BpfAction`, validation, canonical SHA-256 `policy_id`, `policy_for_binary` |
| `evaluator` | default-deny `PolicyEvaluator`, `PolicyRequest`, `PolicyDecision` |
| `capability` | `EnforcementCapability` (`Full` / `AuditOnly` / `Disabled` / `Unsupported`), `probe()`, `probe_report()` |
| `codegen` | `render_ebpf_source(&BpfLsmPolicy) -> String` (clean-room eBPF-LSM C), `STATIC_BPF_SOURCE` |
| `linux` (Linux only) | aya loader: `compile_program`, `load_policy`, `load_object`, `LoadedPolicy`, `LinuxError`; `aya` is a target-specific dependency |

```rust
use qat_ring0_ebpf::{BpfLsmPolicy, BpfAction, LsmHook, PolicyEvaluator, PolicyRequest};

let policy = BpfLsmPolicy::for_binary(sha256, "fuzz-target.exe", "C:\\fuzz\\")?.compile()?;
let source = qat_ring0_ebpf::render_ebpf_source(&policy);
let evaluator = PolicyEvaluator::new(policy)?; // probes host capability
let decision = evaluator.evaluate(&PolicyRequest::new(LsmHook::FileOpen, "openat")
    .process("fuzz-target.exe").path("C:\\fuzz\\target.exe").binary_sha256(sha256));
```

* `compile()` validates (hook/syscall consistency, rule ids, selectors,
  timestamps, expiry) then canonically sorts rules and stores the SHA-256 of the
  JSON preimage (excluding `policy_id`). It is idempotent; a stale/tampered
  `policy_id` is rejected. Mutating a compiled policy requires clearing
  `policy_id` before recompiling.
* Evaluation order: validity window → deny rules win over audit rules → audit
  rule allows → otherwise **default deny** (no rule id). Missing selector
  evidence never matches. On Windows `enforced = false`, `backend = "advisory"`.
* eBPF source: `SEC("lsm/<hook>")` chapters for configured hooks, a
  `qat_hook_actions` array map, a `qat_events` ring buffer, compiled
  `DenyEperm` defaults and `return -EPERM;`. Selector matching stays in the
  host-neutral evaluator; the BPF program enforces the hook-level union.
* Linux loader (not runtime-verified here — no Linux host/WSL2): compiles the
  rendered source with `clang -target bpf` (needs `vmlinux.h`, libbpf headers),
  loads with aya, writes `qat_hook_actions`, resolves `bpf_lsm_<hook>` BTF ids
  and attaches `Lsm` programs. Requires the `Full` capability; otherwise it
  returns `LinuxError::Unavailable` instead of pretending.

Type-check of the Linux-gated code from the Windows host:

```
cargo check --target x86_64-unknown-linux-gnu -p qat-ring0-ebpf
```

## License carve-out

The Rust sources (`src/**`) and this README are **Apache-2.0**. The eBPF kernel
program artifacts — `bpf/qat_lsm.bpf.c`, objects compiled from it, and the C
source emitted by `codegen::render_ebpf_source` — are **GPL-2.0-only**
(`SPDX-License-Identifier: GPL-2.0-only`, kernel license string `"GPL"`). See
[`bpf/README.md`](bpf/README.md) and [`bpf/LICENSE.GPL-2.0`](bpf/LICENSE.GPL-2.0).

## Verification

Windows tests: `cargo test -p qat-ring0-ebpf` (22 unit + 7 contract tests).
The Linux loader is compiled only for Linux targets and has not been run on a
kernel; no kernel enforcement or attachment is claimed.
