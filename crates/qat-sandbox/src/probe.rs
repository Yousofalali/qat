//! Host capability probe. Describes what the host *can* do; it never claims
//! that anything is enforced (see [`crate::ConfinementReport::enforced`]).

use serde::{Deserialize, Serialize};

/// What confinement mechanisms this host offers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCapabilities {
    /// `std::env::consts::OS`.
    pub platform: String,
    /// Landlock ABI supported by the running kernel (Linux; `None` if absent).
    pub landlock_abi: Option<i32>,
    /// Landlock ABI includes TCP bind/connect rules (ABI >= 4).
    pub landlock_network: bool,
    /// seccomp-bpf filter mode is available (Linux).
    pub seccomp: bool,
    /// The `bpf` LSM is active and kernel BTF is present (Linux).
    pub bpf_lsm: bool,
    /// This process may load and attach BPF programs (root or the needed capabilities).
    pub bpf_privileged: bool,
    /// This process may create a cgroup for the child.
    pub cgroup_delegation: bool,
    /// AppContainer APIs are available (Windows).
    pub appcontainer: bool,
    /// The backend [`crate::spawn`] would pick now.
    pub best_backend: String,
    /// Human-readable detail.
    pub detail: String,
}

/// Probe the host.
pub fn probe() -> HostCapabilities {
    #[cfg(target_os = "linux")]
    {
        crate::linux::probe()
    }
    #[cfg(windows)]
    {
        crate::windows::probe()
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        HostCapabilities {
            platform: std::env::consts::OS.to_string(),
            landlock_abi: None,
            landlock_network: false,
            seccomp: false,
            bpf_lsm: false,
            bpf_privileged: false,
            cgroup_delegation: false,
            appcontainer: false,
            best_backend: crate::Backend::Unconfined.as_str().to_string(),
            detail: format!(
                "no confinement backend is implemented for {}",
                std::env::consts::OS
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_reports_this_platform_and_a_backend_name() {
        let caps = probe();
        assert_eq!(caps.platform, std::env::consts::OS);
        assert!(!caps.best_backend.is_empty());
        assert!(!caps.detail.is_empty());
        if cfg!(target_os = "linux") {
            // Landlock network rules exist exactly from ABI 4.
            assert_eq!(caps.landlock_network, caps.landlock_abi.unwrap_or(0) >= 4);
        } else {
            assert!(caps.landlock_abi.is_none());
        }
        if !cfg!(any(target_os = "linux", windows)) {
            assert_eq!(caps.best_backend, "unconfined");
        }
    }
}
