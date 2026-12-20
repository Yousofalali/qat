# qat-sandbox BPF programs

`qat_sandbox.bpf.c` holds the privileged Linux backend's programs: BPF-LSM
hooks (`file_open`, `socket_connect`, `socket_create`,
`bprm_check_security`), an `fentry` observer on `security_file_open`, and
cgroup `connect4`/`connect6` filters. Every program returns early for tasks
outside the session cgroup recorded in `qat_config`, so loading them never
changes other processes on the host.

Landlock is listed before `bpf` in the kernel LSM order, and the kernel
stops the hook walk at the first refusal. A file open that Landlock denies
therefore never reaches `lsm/file_open`. The fentry observer runs at the
start of `security_file_open` and records that denial. Enforcement of the
open stays with Landlock and, when Landlock allows the open, with
`lsm/file_open`.

`build.rs` compiles the source with `clang -target bpf` when clang, the
libbpf headers and a `vmlinux.h` are available (generated with
`bpftool btf dump file /sys/kernel/btf/vmlinux format c`, or pointed to by
`QAT_VMLINUX_H`). The resulting `qat_sandbox.bpf.o` is embedded in the crate.
`QAT_SANDBOX_SKIP_BPF_BUILD=1` skips the build; the crate then offers only the
unprivileged Landlock + seccomp backend.

## License

`qat_sandbox.bpf.c` and any object compiled from it are **GPL-2.0-only**
(`SPDX-License-Identifier: GPL-2.0-only`, kernel license string `GPL`), the
same carve-out as `crates/qat-ring0-ebpf/bpf`. The Rust code in this crate is
Apache-2.0.
