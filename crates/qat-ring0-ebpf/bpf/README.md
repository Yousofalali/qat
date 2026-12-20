# QAT BPF-LSM program artifacts — GPL-2.0-only carve-out

This directory holds the **eBPF kernel program** side of `qat-ring0-ebpf`. Its
licensing differs from the rest of the crate:

| Artifact | License |
|---|---|
| `bpf/qat_lsm.bpf.c` (this directory) | **GPL-2.0-only** |
| eBPF C source emitted by `src/codegen.rs::render_ebpf_source` | **GPL-2.0-only** |
| BPF object (`.bpf.o`) compiled from the above | **GPL-2.0-only** |
| `src/**` (Rust host, policy compiler, evaluator, aya loader) | Apache-2.0 (workspace `license.workspace = true`) |
| Everything else in the QAT workspace | Apache-2.0 |

The kernel program declares `char LICENSE[] SEC("license") = "GPL";` and the
generated source carries `SPDX-License-Identifier: GPL-2.0-only`. The `"GPL"`
license string is what the kernel BPF verifier requires for the helpers this
program uses (ring-buffer and tracing helpers are GPL-only). The BPF program is
deliberately a standalone, separable artifact: it is compiled by the Linux aya
loader or with `clang -target bpf` from the emitted source and is not linked
into the Apache-2.0 Rust host.

The full license text is in [`LICENSE.GPL-2.0`](LICENSE.GPL-2.0) with the scope
notice at its top. The Rust sources under `crates/qat-ring0-ebpf/src/` remain
under Apache-2.0 exactly like the rest of the workspace; only the BPF program
source (static and generated) is GPL-2.0-only. If you redistribute a QAT build
that includes a compiled BPF object or the emitted C source, comply with
GPL-2.0-only for that artifact and keep the corresponding source available.

## What the program does

`qat_lsm.bpf.c` is the generic, policy-agnostic reference program. The
policy-specific program is rendered deterministically from a compiled
`BpfLsmPolicy` by `codegen::render_ebpf_source`:

- `SEC("lsm/<hook>")` chapters for `file_open`, `socket_connect`,
  `bprm_check_security` and `task_kill` (only configured hooks are emitted in
  the rendered program);
- a `BPF_MAP_TYPE_ARRAY` named `qat_hook_actions` holding one `u32` action per
  hook (`0` unset / use compiled default, `1` allow, `2` deny with `-EPERM`,
  `3` audit);
- compiled-in defaults so a configured `DenyEperm` hook returns `-EPERM` even
  before the map is populated;
- a `BPF_MAP_TYPE_RINGBUF` named `qat_events` for audit/deny records.

Selector-level matching (`process`, `path_prefix`, `binary_sha256`) is done by
the host-neutral `PolicyEvaluator`; the BPF program enforces the hook-level
union of the policy's rules (any `DenyEperm` rule on a hook denies that hook).
This limitation is stated in the generated header comment so nobody mistakes
the eBPF hook for a full selector engine.

## Building (Linux only)

The program is **never built on Windows**. It is compiled only by the
`cfg(target_os = "linux")` aya loader in `src/linux.rs` (or manually):

```sh
# vmlinux.h is generated once from the running kernel's BTF:
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -DQAT_USE_VMLINUX \
  -I . -I /usr/include -I /usr/include/bpf \
  -c qat_lsm.bpf.c -o qat_lsm.bpf.o
```

Requirements: Linux clang with the BPF target, libbpf headers, kernel headers
with BTF, a kernel built with `CONFIG_BPF_LSM=y`, and the `bpf` LSM enabled
(e.g. `lsm=...,bpf` on the kernel command line). Without `vmlinux.h` the
forward declarations in the source still type-check, but a BTF-enabled kernel
will generally reject the program at load time.

## Verification status

The Linux loader and the BPF program are **not runtime-verified** in this
repository's build environment: the development host is Windows with no WSL2
and no clang/libbpf. They are gated by `cfg(target_os = "linux")` and by the
capability probe (`Full`/`AuditOnly`/`Disabled`/`Unsupported`); the host-neutral
compiler, evaluator and generated-source markers are covered by the Windows
test suite. Do not read a rendered source or a `Full` probe as proof that hooks
were attached.

## Provenance / attribution

Clean-room implementation for PROJECT QAT. The hook/action vocabulary follows
the Aegis-BPF triage notes (Aegis-BPF is Apache-2.0, and the QAT provenance
table records the reference); no upstream BPF-LSM program source was copied.
DNSObelisk (AGPL-3.0) informed only the DNS sinkhole behaviour in the
companion `qat-ring0` crate; no code was copied.
