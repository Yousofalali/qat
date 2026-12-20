//! Enforcement capability vocabulary and honest host probe.
//!
//! QAT never reports kernel enforcement it does not have. On Windows (and
//! every other non-Linux host) [`probe`] returns [`EnforcementCapability::Unsupported`]
//! and every [`crate::PolicyDecision`] carries `enforced = false`; the
//! evaluator still computes deterministic, default-deny advisory decisions.
//!
//! On Linux the probe inspects the `/sys/kernel/security/lsm` list for the
//! `bpf` LSM, checks `/sys/kernel/btf/vmlinux` and the effective uid. The
//! result describes what the kernel *could* enforce with the aya loader in
//! [`crate::linux`]; it is not proof that a policy is currently attached.

use std::fmt;

use serde::{Deserialize, Serialize};

/// What kind of enforcement this host can provide for BPF-LSM policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementCapability {
    /// BPF-LSM is enabled, BTF is available and the process is privileged:
    /// the Linux loader may attach enforcing hooks.
    Full,
    /// BPF-LSM is enabled but this process cannot load programs (e.g. not
    /// root); decisions remain audit/advisory.
    AuditOnly,
    /// The Linux kernel lacks BPF-LSM or BTF, so no hook can be attached.
    Disabled,
    /// This host is not Linux (for example Windows); BPF-LSM does not exist.
    Unsupported,
}

impl EnforcementCapability {
    /// Every capability in declaration order.
    pub const ALL: [EnforcementCapability; 4] = [
        EnforcementCapability::Full,
        EnforcementCapability::AuditOnly,
        EnforcementCapability::Disabled,
        EnforcementCapability::Unsupported,
    ];

    /// Stable lowercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            EnforcementCapability::Full => "full",
            EnforcementCapability::AuditOnly => "audit_only",
            EnforcementCapability::Disabled => "disabled",
            EnforcementCapability::Unsupported => "unsupported",
        }
    }

    /// True only for [`Full`](Self::Full): the kernel can actually deny.
    pub const fn enforced(self) -> bool {
        matches!(self, EnforcementCapability::Full)
    }

    /// True when a BPF-LSM loader is meaningful on this host.
    pub const fn bpf_lsm_capable(self) -> bool {
        matches!(
            self,
            EnforcementCapability::Full | EnforcementCapability::AuditOnly
        )
    }

    /// Short operator-facing explanation.
    pub const fn description(self) -> &'static str {
        match self {
            EnforcementCapability::Full => {
                "BPF-LSM available and privileged: kernel enforcement can be attached on Linux"
            }
            EnforcementCapability::AuditOnly => {
                "BPF-LSM present but not usable for enforcement here; decisions are advisory/audit"
            }
            EnforcementCapability::Disabled => {
                "BPF-LSM or BTF is unavailable on this Linux kernel; decisions are advisory"
            }
            EnforcementCapability::Unsupported => {
                "BPF-LSM requires Linux; this host can only evaluate policy in advisory mode"
            }
        }
    }
}

impl fmt::Display for EnforcementCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Detailed result of probing the host capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityReport {
    /// The capability conclusion.
    pub capability: EnforcementCapability,
    /// Operating system family (`std::env::consts::OS`).
    pub platform: String,
    /// Whether `/sys/kernel/security/lsm` lists the `bpf` LSM (Linux only).
    pub kernel_bpf_lsm: bool,
    /// Whether `/sys/kernel/btf/vmlinux` exists (Linux only).
    pub btf_available: bool,
    /// Effective-uid zero check (Linux only; `None` elsewhere).
    pub privileged: Option<bool>,
    /// Whether a `clang` capable of `-target bpf` was found on PATH (Linux only).
    pub clang_available: bool,
    /// Human-readable explanation.
    pub detail: String,
}

impl CapabilityReport {
    /// A report for a host that cannot run BPF-LSM.
    pub fn unsupported(platform: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            capability: EnforcementCapability::Unsupported,
            platform: platform.into(),
            kernel_bpf_lsm: false,
            btf_available: false,
            privileged: None,
            clang_available: false,
            detail: detail.into(),
        }
    }
}

/// Probe the host and return its BPF-LSM enforcement capability.
///
/// On non-Linux hosts this is always [`EnforcementCapability::Unsupported`].
pub fn probe() -> EnforcementCapability {
    probe_report().capability
}

/// Probe the host and return the full diagnostic report.
pub fn probe_report() -> CapabilityReport {
    #[cfg(target_os = "linux")]
    {
        crate::linux::probe_report()
    }
    #[cfg(not(target_os = "linux"))]
    {
        CapabilityReport::unsupported(
            std::env::consts::OS,
            format!(
                "BPF-LSM requires Linux; host OS is {}. Policies are evaluated in host-neutral advisory mode only (enforced=false).",
                std::env::consts::OS
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforced_flag_matches_capability() {
        assert!(EnforcementCapability::Full.enforced());
        assert!(!EnforcementCapability::AuditOnly.enforced());
        assert!(!EnforcementCapability::Disabled.enforced());
        assert!(!EnforcementCapability::Unsupported.enforced());
        assert_eq!(probe().enforced(), probe() == EnforcementCapability::Full);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_hosts_report_unsupported() {
        let report = probe_report();
        assert_eq!(report.capability, EnforcementCapability::Unsupported);
        assert!(!report.kernel_bpf_lsm);
        assert!(!report.btf_available);
        assert!(report.privileged.is_none());
        assert_eq!(report.platform, std::env::consts::OS);
        assert!(report.detail.contains("Linux"));
        assert_eq!(probe(), EnforcementCapability::Unsupported);
    }
}
