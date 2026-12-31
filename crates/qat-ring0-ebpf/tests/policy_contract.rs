//! Contract-level tests for the host-neutral BPF-LSM policy compiler,
//! evaluator, capability probe and eBPF C generator.
//!
//! These are the tests that must stay green on Windows. The Linux aya loader
//! is compiled only under `cfg(target_os = "linux")` and is not runtime
//! verified here.

use std::path::Path;

use qat_ring0_ebpf::{
    policy_for_binary, probe, render_ebpf_source, try_render_ebpf_source, BpfAction, BpfLsmPolicy,
    BpfRule, EnforcementCapability, LsmHook, PolicyError, PolicyEvaluator, PolicyRequest,
    STATIC_BPF_SOURCE,
};

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn sample_rules() -> Vec<BpfRule> {
    vec![
        BpfRule::new("deny-shadow", LsmHook::FileOpen, BpfAction::DenyEperm)
            .path_prefix("/etc/shadow")
            .process("curl"),
        BpfRule::new("audit-connect", LsmHook::SocketConnect, BpfAction::Audit)
            .process("curl")
            .binary_sha256(SHA),
        BpfRule::new("deny-kill", LsmHook::TaskKill, BpfAction::DenyEperm).process("curl"),
    ]
}

fn sample_policy() -> BpfLsmPolicy {
    BpfLsmPolicy::new(sample_rules(), 9, 1_000, Some(10_000_000))
        .compile()
        .expect("sample policy compiles")
}

#[test]
fn policy_compile_is_deterministic_and_content_addressed() {
    let first = sample_policy();
    let mut reordered = sample_rules();
    reordered.reverse();
    reordered.rotate_left(1);
    let second = BpfLsmPolicy::new(reordered, 9, 1_000, Some(10_000_000))
        .compile()
        .expect("reordered policy compiles");

    assert_eq!(first.policy_id, second.policy_id);
    assert_eq!(first.rules, second.rules, "rules are canonically sorted");
    assert_eq!(first.policy_id.len(), 64);
    assert!(first
        .policy_id
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
    assert!(first.verify_policy_id());

    // Recompilation is idempotent; a different revision changes the id.
    assert_eq!(first.compile().expect("recompiles"), first);
    let mut next = first.clone();
    next.revision = 10;
    next.policy_id.clear();
    let next = next.compile().expect("revision compiles");
    assert_ne!(next.policy_id, first.policy_id);

    // JSON round trip keeps the identity.
    let json = first.to_json_pretty().expect("json");
    let decoded = BpfLsmPolicy::from_json(&json).expect("decodes");
    assert_eq!(decoded, first);
}

#[test]
fn policy_validation_rejects_unsafe_or_empty_policies() {
    assert_eq!(
        BpfLsmPolicy::new(Vec::new(), 1, 0, None).compile(),
        Err(PolicyError::EmptyPolicy)
    );
    let duplicate = BpfRule::new("dup", LsmHook::FileOpen, BpfAction::DenyEperm);
    assert_eq!(
        BpfLsmPolicy::new(vec![duplicate.clone(), duplicate], 1, 0, None).compile(),
        Err(PolicyError::DuplicateRuleId("dup".to_string()))
    );
    let wrong_syscall =
        BpfRule::new("bad", LsmHook::TaskKill, BpfAction::DenyEperm).syscall("connect");
    assert!(matches!(
        BpfLsmPolicy::new(vec![wrong_syscall], 1, 0, None).compile(),
        Err(PolicyError::SyscallHookMismatch { .. })
    ));
    let bad_sha =
        BpfRule::new("bad-sha", LsmHook::FileOpen, BpfAction::DenyEperm).binary_sha256("zz");
    assert!(matches!(
        BpfLsmPolicy::new(vec![bad_sha], 1, 0, None).compile(),
        Err(PolicyError::InvalidBinarySha256(_))
    ));
    let bad_process =
        BpfRule::new("bad-proc", LsmHook::FileOpen, BpfAction::DenyEperm).process("bad/process");
    assert!(matches!(
        BpfLsmPolicy::new(vec![bad_process], 1, 0, None).compile(),
        Err(PolicyError::InvalidProcess(_))
    ));
    let mut expired = sample_policy();
    expired.expires_at_us = Some(expired.created_at_us);
    assert!(matches!(
        expired.compile(),
        Err(PolicyError::InvalidTimestamp(_))
    ));

    let mut tampered = sample_policy();
    tampered.policy_id = "0".repeat(64);
    assert!(matches!(
        tampered.compile(),
        Err(PolicyError::PolicyIdMismatch { .. })
    ));
}

#[test]
fn policy_for_binary_is_deterministic_and_denies_all_four_hooks() {
    let a = policy_for_binary(SHA, "fuzz-target", "/tmp/fuzz/").expect("policy");
    let b = BpfLsmPolicy::for_binary(SHA, "fuzz-target", "/tmp/fuzz/").expect("policy");
    assert_eq!(a, b);
    assert_eq!(a.configured_hooks(), LsmHook::ALL.to_vec());
    assert_eq!(a.rules.len(), 4);
    for hook in LsmHook::ALL {
        assert_eq!(a.effective_action(hook), Some(BpfAction::DenyEperm));
    }
    let other = policy_for_binary(SHA, "fuzz-target", "/tmp/other/").expect("policy");
    assert_ne!(other.policy_id, a.policy_id);
    assert!(policy_for_binary("not-a-sha", "fuzz-target", "/tmp/fuzz/").is_err());
}

#[test]
fn evaluator_is_default_deny_and_reports_rules() {
    let policy = sample_policy();
    let evaluator =
        PolicyEvaluator::with_capability(policy, EnforcementCapability::Unsupported).unwrap();
    assert_eq!(evaluator.capability(), EnforcementCapability::Unsupported);
    assert_eq!(evaluator.backend(), "advisory");

    // Matching deny rule.
    let denied = evaluator.evaluate_at(
        &PolicyRequest::new(LsmHook::FileOpen, "openat")
            .process("curl")
            .path("/etc/shadow"),
        2_000,
    );
    assert!(!denied.allowed);
    assert_eq!(denied.action, BpfAction::DenyEperm);
    assert_eq!(denied.rule_id.as_deref(), Some("deny-shadow"));
    assert!(!denied.enforced);
    assert_eq!(denied.backend, "advisory");

    // Non-matching path on the same hook -> default deny, no rule id.
    let default_denied = evaluator.evaluate_at(
        &PolicyRequest::new(LsmHook::FileOpen, "openat")
            .process("curl")
            .path("/etc/passwd"),
        2_000,
    );
    assert!(!default_denied.allowed);
    assert_eq!(default_denied.action, BpfAction::DenyEperm);
    assert_eq!(default_denied.rule_id, None);

    // Missing evidence never implies allow.
    assert!(
        !evaluator
            .evaluate_at(&PolicyRequest::new(LsmHook::FileOpen, "openat"), 2_000)
            .allowed
    );

    // Matching audit rule allows with the rule id reported.
    let audited = evaluator.evaluate_at(
        &PolicyRequest::new(LsmHook::SocketConnect, "connect")
            .process("curl")
            .binary_sha256(SHA),
        2_000,
    );
    assert!(audited.allowed);
    assert_eq!(audited.action, BpfAction::Audit);
    assert_eq!(audited.rule_id.as_deref(), Some("audit-connect"));
    assert!(!audited.enforced);

    // Expiry boundary is fail-closed.
    let expired = evaluator.evaluate_at(
        &PolicyRequest::new(LsmHook::SocketConnect, "connect")
            .process("curl")
            .binary_sha256(SHA),
        10_000_000,
    );
    assert!(!expired.allowed);
    assert_eq!(expired.rule_id, None);

    // Full capability marks decisions as enforced and backend bpf-lsm.
    let full =
        PolicyEvaluator::with_capability(sample_policy(), EnforcementCapability::Full).unwrap();
    let decision = full.evaluate_at(
        &PolicyRequest::new(LsmHook::TaskKill, "kill").process("curl"),
        2_000,
    );
    assert!(decision.enforced);
    assert_eq!(decision.backend, "bpf-lsm");
}

#[test]
fn generated_ebpf_source_has_configured_hooks_and_eperm_returns() {
    let policy = sample_policy();
    let source = render_ebpf_source(&policy);
    assert!(source.contains("QAT BPF-LSM enforcement program (clean-room implementation)"));
    assert!(source.contains(&policy.policy_id));
    assert!(source.contains("#include <bpf/bpf_helpers.h>"));
    assert!(source.contains("#include <bpf/bpf_tracing.h>"));
    assert!(source.contains("BPF_MAP_TYPE_ARRAY"));
    assert!(source.contains("BPF_MAP_TYPE_RINGBUF"));
    assert!(source.contains("SEC(\"lsm/file_open\")"));
    assert!(source.contains("SEC(\"lsm/socket_connect\")"));
    assert!(source.contains("SEC(\"lsm/task_kill\")"));
    assert!(!source.contains("SEC(\"lsm/bprm_check_security\")"));
    assert!(source.contains("return -EPERM;"));
    assert!(source.contains("case QAT_HOOK_FILE_OPEN: return QAT_ACTION_DENY_EPERM;"));
    assert!(source.contains("case QAT_HOOK_SOCKET_CONNECT: return QAT_ACTION_AUDIT;"));
    assert!(source.contains("case QAT_HOOK_TASK_KILL: return QAT_ACTION_DENY_EPERM;"));
    assert_eq!(source.matches("int BPF_PROG(qat_lsm_").count(), 3);
    assert!(source.starts_with("/* SPDX-License-Identifier: GPL-2.0-only */"));
    assert!(source.contains("char LICENSE[] SEC(\"license\") = \"GPL\";"));

    // Deterministic across calls and identical to the validated helper.
    assert_eq!(source, render_ebpf_source(&sample_policy()));
    assert_eq!(try_render_ebpf_source(&policy).unwrap(), source);
}

#[test]
fn binary_policy_source_has_all_four_hooks_and_the_static_reference_is_present() {
    let policy = policy_for_binary(SHA, "fuzz-target", "/tmp/fuzz/").unwrap();
    let source = render_ebpf_source(&policy);
    for hook in LsmHook::ALL {
        assert!(
            source.contains(&format!("SEC(\"{}\")", hook.section())),
            "missing render for {}",
            hook.section()
        );
    }
    assert_eq!(source.matches("int BPF_PROG(qat_lsm_").count(), 4);
    assert_eq!(source.matches("return -EPERM;").count(), 1);

    // The checked-in generic reference program is read from disk and covers
    // every hook as well.
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("bpf/qat_lsm.bpf.c");
    let from_disk = std::fs::read_to_string(&path).expect("bpf/qat_lsm.bpf.c present");
    assert_eq!(from_disk, STATIC_BPF_SOURCE);
    for hook in LsmHook::ALL {
        assert!(from_disk.contains(&format!("SEC(\"{}\")", hook.section())));
    }
    assert!(from_disk.contains("return -EPERM;"));
    assert!(from_disk.contains("BPF_MAP_TYPE_ARRAY"));
    assert!(from_disk.contains("SPDX-License-Identifier: GPL-2.0-only"));
    assert!(from_disk.contains("char LICENSE[] SEC(\"license\") = \"GPL\";"));
}

#[test]
fn capability_probe_is_honest_on_this_host() {
    let capability = probe();
    assert_eq!(
        capability.enforced(),
        capability == EnforcementCapability::Full
    );
    #[cfg(not(target_os = "linux"))]
    {
        assert_eq!(capability, EnforcementCapability::Unsupported);
        assert!(!capability.enforced());
        let report = qat_ring0_ebpf::probe_report();
        assert_eq!(report.capability, EnforcementCapability::Unsupported);
        assert!(!report.kernel_bpf_lsm);
        assert!(!report.btf_available);
        assert!(report.privileged.is_none());
        assert!(report.detail.to_lowercase().contains("linux"));
    }
}
