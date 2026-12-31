// SPDX-License-Identifier: GPL-2.0-only
/*
 * QAT generic BPF-LSM hook program (clean-room implementation).
 *
 * License scope: this BPF C program (and the eBPF source emitted by
 * src/codegen.rs) is GPL-2.0-only. The Rust host compiler in this crate
 * remains Apache-2.0. See README.md and LICENSE.GPL-2.0 in this directory.
 * The kernel-required license string below is "GPL".
 *
 * This is the static, policy-agnostic reference program for the four hooks
 * QAT compiles: file open, socket connect, binary execution and signal
 * delivery. The per-policy program emitted by
 * `qat_ring0_ebpf::codegen::render_ebpf_source` embeds the same map contract
 * and adds the compiled hook-level defaults; the Linux loader writes the
 * `qat_hook_actions` array from the host-neutral policy before attaching.
 *
 * Map value encoding:
 *   0 = unset, 1 = allow, 2 = deny with -EPERM, 3 = audit and allow.
 *
 * Build prerequisites (Linux only): clang with `-target bpf`, libbpf headers,
 * and a `vmlinux.h` generated with `bpftool btf dump file /sys/kernel/btf/vmlinux
 * format c` (define QAT_USE_VMLINUX and add its directory to the include path).
 * Without vmlinux.h the forward declarations below keep the source
 * type-checkable, though a BTF-enabled kernel verifier needs the real types.
 *
 * This file is never compiled on Windows.
 */

#ifdef QAT_USE_VMLINUX
#include "vmlinux.h"
#else
#include <linux/bpf.h>
struct file;
struct linux_binprm;
struct socket;
struct sockaddr;
struct task_struct;
struct kernel_siginfo;
struct cred;
#endif

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define QAT_HOOK_COUNT 4
#define QAT_HOOK_FILE_OPEN 0
#define QAT_HOOK_SOCKET_CONNECT 1
#define QAT_HOOK_BPRM_CHECK 2
#define QAT_HOOK_TASK_KILL 3

#define QAT_ACTION_UNSET 0
#define QAT_ACTION_ALLOW 1
#define QAT_ACTION_DENY_EPERM 2
#define QAT_ACTION_AUDIT 3

struct qat_audit_event {
    __u32 hook;
    __u32 action;
    __u32 rule_index;
    __u32 reserved;
    __u64 pid_tgid;
    __u64 timestamp_ns;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, QAT_HOOK_COUNT);
    __type(key, __u32);
    __type(value, __u32);
} qat_hook_actions SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 12);
} qat_events SEC(".maps");

char LICENSE[] SEC("license") = "GPL";

static __always_inline int qat_emit(__u32 hook, __u32 action)
{
    struct qat_audit_event *event;

    event = bpf_ringbuf_reserve(&qat_events, sizeof(*event), 0);
    if (!event)
        return 0;
    event->hook = hook;
    event->action = action;
    event->rule_index = 0;
    event->reserved = 0;
    event->pid_tgid = bpf_get_current_pid_tgid();
    event->timestamp_ns = bpf_ktime_get_ns();
    bpf_ringbuf_submit(event, 0);
    return 0;
}

static __always_inline int qat_decide(__u32 hook)
{
    __u32 *configured = bpf_map_lookup_elem(&qat_hook_actions, &hook);

    if (configured == 0)
        return 0;
    if (*configured == QAT_ACTION_UNSET || *configured == QAT_ACTION_ALLOW)
        return 0;
    qat_emit(hook, *configured);
    if (*configured == QAT_ACTION_DENY_EPERM)
        return -EPERM;
    return 0;
}

SEC("lsm/file_open")
int BPF_PROG(qat_lsm_file_open, struct file *file)
{
    (void)file;
    return qat_decide(QAT_HOOK_FILE_OPEN);
}

SEC("lsm/socket_connect")
int BPF_PROG(qat_lsm_socket_connect, struct socket *sock,
             struct sockaddr *address, int addrlen)
{
    (void)sock;
    (void)address;
    (void)addrlen;
    return qat_decide(QAT_HOOK_SOCKET_CONNECT);
}

SEC("lsm/bprm_check_security")
int BPF_PROG(qat_lsm_bprm_check, struct linux_binprm *bprm)
{
    (void)bprm;
    return qat_decide(QAT_HOOK_BPRM_CHECK);
}

SEC("lsm/task_kill")
int BPF_PROG(qat_lsm_task_kill, struct task_struct *task,
             struct kernel_siginfo *info, int sig, const struct cred *cred)
{
    (void)task;
    (void)info;
    (void)sig;
    (void)cred;
    return qat_decide(QAT_HOOK_TASK_KILL);
}
