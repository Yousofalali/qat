//! Deterministic, clean-room eBPF-LSM C source generator.
//!
//! [`render_ebpf_source`] turns a compiled [`BpfLsmPolicy`] into a complete
//! BPF-LSM program for the configured hooks. The generated program:
//!
//! * defines a `BPF_MAP_TYPE_ARRAY` (`qat_hook_actions`) so a privileged
//!   loader can override the compiled-in action per hook (0 = unset,
//!   1 = allow, 2 = deny with `-EPERM`, 3 = audit);
//! * compiles the hook-level policy aggregate into a fallback switch so the
//!   configured `DenyEperm` hooks return `-EPERM` even before the map is
//!   populated;
//! * emits structured events on a ring buffer (`qat_events`) for every
//!   configured decision;
//! * attaches one `SEC("lsm/<hook>")` program chapter per configured hook.
//!
//! Selector-level matching (`process`, `path_prefix`, `binary_sha256`) is
//! evaluated by the host-neutral [`crate::PolicyEvaluator`]; the eBPF program
//! enforces the hook-level union: any `DenyEperm` rule on a hook makes that
//! hook return `-EPERM`. The generated comments list the exact rules that
//! contributed so an operator can audit the translation.
//!
//! The program source is valid eBPF C for clang (`-target bpf`) with either a
//! `vmlinux.h` (define `QAT_USE_VMLINUX`, supplied by the Linux loader) or
//! forward declarations for the kernel types it names. Building the object
//! requires Linux clang and libbpf headers; that step is Linux-only and is
//! performed by [`crate::linux`].
//!
//! # License carve-out
//!
//! The Rust compiler in this crate is Apache-2.0. The eBPF kernel program
//! source this module emits — like the static `bpf/qat_lsm.bpf.c` and any
//! object compiled from them — is **GPL-2.0-only** (`SPDX-License-Identifier:
//! GPL-2.0-only`, kernel license string `"GPL"`). See
//! `bpf/README.md` and `bpf/LICENSE.GPL-2.0`.

use std::fmt::Write as _;

use crate::policy::{sha256_hex, BpfAction, BpfLsmPolicy, LsmHook, PolicyError};

/// Marker emitted in generated sources; tests must verify each marker.
pub const GENERATED_HEADER: &str = "QAT BPF-LSM enforcement program (clean-room implementation)";

/// The hook-level aggregate action value rendered into the generated program,
/// expressed as the C constant macro the source defines.
fn action_macro(action: BpfAction) -> &'static str {
    match action {
        BpfAction::DenyEperm => "QAT_ACTION_DENY_EPERM",
        BpfAction::Audit => "QAT_ACTION_AUDIT",
    }
}

/// Escape arbitrary rule text for a C block comment (`*/` and line breaks).
fn comment_safe(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\n' | '\r' | '\t' => out.push(' '),
            '*' => out.push('*'),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out.replace("*/", "* /")
}

/// Basic C identifier for the generated rule comment table.
fn hook_args(hook: LsmHook) -> &'static str {
    match hook {
        LsmHook::FileOpen => "struct file *file",
        LsmHook::SocketConnect => "struct socket *sock, struct sockaddr *address, int addrlen",
        LsmHook::BprmCheck => "struct linux_binprm *bprm",
        LsmHook::TaskKill => "struct task_struct *task, struct kernel_siginfo *info, int sig, const struct cred *cred",
    }
}

fn hook_voids(hook: LsmHook) -> &'static str {
    match hook {
        LsmHook::FileOpen => "(void)file;",
        LsmHook::SocketConnect => "(void)sock; (void)address; (void)addrlen;",
        LsmHook::BprmCheck => "(void)bprm;",
        LsmHook::TaskKill => "(void)task; (void)info; (void)sig; (void)cred;",
    }
}

/// Render a deterministic eBPF-LSM C program for `policy`.
///
/// The output depends only on the policy fields (no clocks, no map iteration
/// order). Callers should supply a compiled policy; an uncompiled policy is
/// still rendered from its rules but the header notes the missing id. Use
/// [`try_render_ebpf_source`] to validate and compile first.
pub fn render_ebpf_source(policy: &BpfLsmPolicy) -> String {
    let configured = policy.configured_hooks();
    let policy_id = if policy.policy_id.is_empty() {
        "uncompiled".to_string()
    } else {
        policy.policy_id.clone()
    };
    let expires = policy
        .expires_at_us
        .map(|value| value.to_string())
        .unwrap_or_else(|| "none".to_string());

    let mut out = String::with_capacity(8192);
    let _ = writeln!(out, "/* SPDX-License-Identifier: GPL-2.0-only */");
    let _ = writeln!(out, "/*");
    let _ = writeln!(out, " * {GENERATED_HEADER}.");
    let _ = writeln!(
        out,
        " * Generated deterministically from qat.ring0.policy/1; do not hand-edit."
    );
    let _ = writeln!(out, " *");
    let _ = writeln!(out, " * policy_id: {policy_id}");
    let _ = writeln!(out, " * revision: {}", policy.revision);
    let _ = writeln!(out, " * version: {}", policy.version);
    let _ = writeln!(out, " * created_at_us: {}", policy.created_at_us);
    let _ = writeln!(out, " * expires_at_us: {expires}");
    let _ = writeln!(out, " * configured_hooks: {}", configured.len());
    let _ = writeln!(out, " *");
    let _ = writeln!(
        out,
        " * Hook-level policy aggregate (deny wins over audit):"
    );
    for hook in LsmHook::ALL {
        match policy.effective_action(hook) {
            Some(action) => {
                let _ = writeln!(
                    out,
                    " *   {} ({}) -> {}",
                    hook.as_str(),
                    hook.section(),
                    action.as_str()
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    " *   {} ({}) -> no rule (default allow in this program)",
                    hook.as_str(),
                    hook.section()
                );
            }
        }
    }
    let _ = writeln!(out, " *");
    let _ = writeln!(out, " * Rule table:");
    for (index, rule) in policy.rules.iter().enumerate() {
        let _ = writeln!(
            out,
            " *   [{index}] id={} hook={} syscall={} action={} selectors={}",
            comment_safe(&rule.id),
            rule.hook.as_str(),
            comment_safe(&rule.syscall),
            rule.action.as_str(),
            comment_safe(&rule.selector_summary()),
        );
    }
    let _ = writeln!(out, " *");
    let _ = writeln!(
        out,
        " * Selector matching is performed by the host-neutral PolicyEvaluator;"
    );
    let _ = writeln!(
        out,
        " * this program enforces the hook-level aggregate above in-kernel."
    );
    let _ = writeln!(out, " */");
    out.push('\n');

    out.push_str(
        r#"#ifdef QAT_USE_VMLINUX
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

#ifndef QAT_HOOK_COUNT
#define QAT_HOOK_COUNT 4
#endif

#define QAT_HOOK_FILE_OPEN 0
#define QAT_HOOK_SOCKET_CONNECT 1
#define QAT_HOOK_BPRM_CHECK 2
#define QAT_HOOK_TASK_KILL 3

/* Map value encoding: 0 = unset (use the compiled default), 1 = allow,
 * 2 = deny with -EPERM, 3 = audit and allow. */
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

/* One u32 action per hook. A privileged loader fills this map from the
 * same policy; unset entries fall back to qat_compiled_action(). */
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
"#,
    );

    let _ = writeln!(
        out,
        "static __always_inline __u32 qat_compiled_action(__u32 hook)"
    );
    out.push_str("{\n    switch (hook) {\n");
    for hook in &configured {
        // `configured_hooks` only returns hooks with an aggregate action.
        if let Some(action) = policy.effective_action(*hook) {
            let _ = writeln!(
                out,
                "    case QAT_HOOK_{}: return {};",
                hook_const(*hook),
                action_macro(action)
            );
        }
    }
    out.push_str("    default: return QAT_ACTION_ALLOW;\n    }\n}\n\n");

    out.push_str(
        r#"static __always_inline int qat_decide(__u32 hook)
{
    __u32 action = qat_compiled_action(hook);
    __u32 *configured = bpf_map_lookup_elem(&qat_hook_actions, &hook);

    if (configured != 0 && *configured != QAT_ACTION_UNSET)
        action = *configured;
    if (action == QAT_ACTION_ALLOW)
        return 0;
    qat_emit(hook, action);
    if (action == QAT_ACTION_DENY_EPERM)
        return -EPERM;
    return 0;
}
"#,
    );

    for hook in &configured {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "/* {}: {} ({} rule(s)) */",
            hook.as_str(),
            policy
                .effective_action(*hook)
                .map(|action| action.as_str())
                .unwrap_or("no rule"),
            policy
                .rules
                .iter()
                .filter(|rule| rule.hook == *hook)
                .count()
        );
        let _ = writeln!(out, "SEC(\"{}\")", hook.section());
        let _ = writeln!(
            out,
            "int BPF_PROG({}, {})",
            hook.program_name(),
            hook_args(*hook)
        );
        out.push_str("{\n");
        let _ = writeln!(out, "    {}", hook_voids(*hook));
        let _ = writeln!(
            out,
            "    return qat_decide(QAT_HOOK_{});",
            hook_const(*hook)
        );
        out.push_str("}\n");
    }

    out
}

/// C macro suffix for a hook (`FILE_OPEN`, `SOCKET_CONNECT`, ...).
fn hook_const(hook: LsmHook) -> &'static str {
    match hook {
        LsmHook::FileOpen => "FILE_OPEN",
        LsmHook::SocketConnect => "SOCKET_CONNECT",
        LsmHook::BprmCheck => "BPRM_CHECK",
        LsmHook::TaskKill => "TASK_KILL",
    }
}

/// Validate and compile `policy`, then render its eBPF-LSM C source.
pub fn try_render_ebpf_source(policy: &BpfLsmPolicy) -> Result<String, PolicyError> {
    let compiled = policy.compile()?;
    Ok(render_ebpf_source(&compiled))
}

/// SHA-256 of the rendered source (for ledger provenance attributes).
pub fn rendered_source_sha256(policy: &BpfLsmPolicy) -> Result<String, PolicyError> {
    Ok(sha256_hex(try_render_ebpf_source(policy)?.as_bytes()))
}

/// The hand-written generic reference program shipped in
/// `bpf/qat_lsm.bpf.c`. The policy-specialised program is produced by
/// [`render_ebpf_source`]; this static source documents and exercises the same
/// map contract with all four hooks and is never built on Windows.
pub const STATIC_BPF_SOURCE: &str = include_str!("../bpf/qat_lsm.bpf.c");

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{BpfRule, POLICY_SCHEMA_VERSION};

    fn mixed_policy() -> BpfLsmPolicy {
        let rules = vec![
            BpfRule::new("deny-shadow", LsmHook::FileOpen, BpfAction::DenyEperm)
                .path_prefix("/etc/shadow")
                .process("curl"),
            BpfRule::new("audit-connect", LsmHook::SocketConnect, BpfAction::Audit).process("curl"),
            BpfRule::new("deny-kill", LsmHook::TaskKill, BpfAction::DenyEperm).process("curl"),
        ];
        BpfLsmPolicy::new(rules, 4, 1_700_000_000_000_000, None)
            .compile()
            .expect("compiles")
    }

    #[test]
    fn generated_source_has_configured_lsm_hooks_and_eperm() {
        let policy = mixed_policy();
        let source = render_ebpf_source(&policy);

        // The eBPF program artifact is GPL-2.0-only; the Rust host is Apache-2.0.
        assert!(source.starts_with("/* SPDX-License-Identifier: GPL-2.0-only */"));
        assert!(source.contains("char LICENSE[] SEC(\"license\") = \"GPL\";"));
        assert!(source.contains(GENERATED_HEADER));
        assert!(source.contains("qat.ring0.policy/1"));
        assert!(source.contains(&policy.policy_id));
        assert!(source.contains("#include <bpf/bpf_helpers.h>"));
        assert!(source.contains("#include <bpf/bpf_tracing.h>"));
        assert!(source.contains("BPF_MAP_TYPE_ARRAY"));
        assert!(source.contains("BPF_MAP_TYPE_RINGBUF"));
        assert!(source.contains("SEC(\"lsm/file_open\")"));
        assert!(source.contains("SEC(\"lsm/socket_connect\")"));
        assert!(source.contains("SEC(\"lsm/task_kill\")"));
        // BprmCheck has no rule in this policy and must not be emitted.
        assert!(!source.contains("SEC(\"lsm/bprm_check_security\")"));
        assert!(source.contains("qat_lsm_file_open"));
        assert!(source.contains("qat_lsm_socket_connect"));
        assert!(source.contains("qat_lsm_task_kill"));
        assert!(source.contains("return -EPERM;"));
        assert!(source.contains("case QAT_HOOK_FILE_OPEN: return QAT_ACTION_DENY_EPERM;"));
        assert!(source.contains("case QAT_HOOK_SOCKET_CONNECT: return QAT_ACTION_AUDIT;"));
        assert!(source.contains("case QAT_HOOK_TASK_KILL: return QAT_ACTION_DENY_EPERM;"));
        assert!(source.contains("deny-shadow"));
        assert!(source.contains("audit-connect"));
        // The audit-only hook must not be turned into a deny by the aggregate.
        assert!(!source.contains("case QAT_HOOK_SOCKET_CONNECT: return QAT_ACTION_DENY_EPERM;"));
    }

    #[test]
    fn generated_source_is_deterministic_and_order_independent() {
        let a = mixed_policy();
        let mut rules = a.rules.clone();
        rules.reverse();
        let b = BpfLsmPolicy::new(rules, 4, 1_700_000_000_000_000, None)
            .compile()
            .expect("compiles");
        assert_eq!(a.policy_id, b.policy_id);
        assert_eq!(render_ebpf_source(&a), render_ebpf_source(&b));
        assert_eq!(
            rendered_source_sha256(&a).unwrap(),
            rendered_source_sha256(&b).unwrap()
        );
        assert_eq!(try_render_ebpf_source(&a).unwrap(), render_ebpf_source(&a));
    }

    #[test]
    fn binary_policy_renders_all_four_hooks() {
        let sha = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
        let policy = BpfLsmPolicy::for_binary(sha, "fuzz-target", "/tmp/fuzz").unwrap();
        let source = render_ebpf_source(&policy);
        for hook in LsmHook::ALL {
            assert!(
                source.contains(&format!("SEC(\"{}\")", hook.section())),
                "missing hook {}",
                hook.section()
            );
        }
        assert_eq!(source.matches("return -EPERM;").count(), 1);
        assert_eq!(source.matches("int BPF_PROG(qat_lsm_").count(), 4);
    }

    #[test]
    fn uncompiled_policy_is_marked_and_validated_by_try_render() {
        let raw = BpfLsmPolicy::new(
            vec![BpfRule::new("r", LsmHook::FileOpen, BpfAction::DenyEperm)],
            1,
            0,
            None,
        );
        let source = render_ebpf_source(&raw);
        assert!(source.contains("policy_id: uncompiled"));
        let rendered = try_render_ebpf_source(&raw).expect("compiles");
        assert!(!rendered.contains("policy_id: uncompiled"));
        assert!(rendered.contains("policy_id: "));
    }

    #[test]
    fn rule_text_cannot_break_out_of_comments() {
        let rule = BpfRule::new("r", LsmHook::FileOpen, BpfAction::DenyEperm)
            .path_prefix("/tmp/*/evil*/inject");
        let policy = BpfLsmPolicy::new(vec![rule], 1, 0, None)
            .compile()
            .expect("compiles");
        let source = render_ebpf_source(&policy);
        assert!(!source.contains("*/inject"));
        assert!(source.contains("path_prefix=/tmp/* /evil* /inject"));
        assert!(comment_safe("a*/b\nc").contains("a* /b c"));
        assert!(!comment_safe("a*/b\nc").contains("*/"));
        assert!(!comment_safe("a*/b\nc").contains('\n'));
    }

    #[test]
    fn static_reference_program_covers_all_hooks() {
        let source = STATIC_BPF_SOURCE;
        assert!(source.contains("SPDX-License-Identifier: GPL-2.0-only"));
        assert!(source.contains("char LICENSE[] SEC(\"license\") = \"GPL\";"));
        for hook in LsmHook::ALL {
            assert!(source.contains(&format!("SEC(\"{}\")", hook.section())));
        }
        assert!(source.contains("return -EPERM;"));
        assert!(source.contains("qat_hook_actions"));
        assert!(source.contains("qat_events"));
        assert_eq!(POLICY_SCHEMA_VERSION, "qat.ring0.policy/1");
    }
}
