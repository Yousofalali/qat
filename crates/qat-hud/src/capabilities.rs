//! Real capability probe for the HUD's native surfaces.
//!
//! Each boolean is the outcome of an actual probe, not a platform guess:
//! a real GDI capture attempt, a real UI Automation root read, a real
//! `WH_KEYBOARD_LL` install/uninstall, a real Job Object creation, and the
//! debugger detection pass.

use serde::{Deserialize, Serialize};

/// What this host's HUD native surfaces can currently do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HudCapabilities {
    /// Operating system name from `std::env::consts::OS`.
    pub platform: String,
    /// A GDI primary-screen capture succeeded during the probe.
    pub capture: bool,
    /// UI Automation could be created and its root element read.
    pub uia: bool,
    /// A low-level keyboard hook could be installed and removed.
    pub keyboard_hook: bool,
    /// A Job Object could be created (process isolation available).
    pub job_objects: bool,
    /// Debugger backends detected on this host (`cdb`, `windbg`, `x64dbg`).
    pub debuggers: Vec<String>,
}

/// Probe the current host's HUD capabilities.
///
/// This performs one real capture, one UI Automation root read, a transient
/// keyboard-hook install/uninstall and a Job Object create/close. It is meant
/// for diagnostics and health pages, not for a tight polling loop.
pub fn capabilities() -> HudCapabilities {
    #[cfg(windows)]
    {
        let capture = crate::capture::capture_primary().is_ok();
        let uia = crate::uia::probe_uia();
        let keyboard_hook = match crate::kill_switch::KillSwitchHandle::install() {
            Ok(handle) => handle.uninstall().is_ok(),
            Err(_) => false,
        };
        let job_objects = crate::isolation::probe_job_objects();
        let debuggers = crate::debug_bridge::detect_debuggers()
            .into_iter()
            .map(|installation| installation.backend.as_str().to_string())
            .collect();
        HudCapabilities {
            platform: std::env::consts::OS.to_string(),
            capture,
            uia,
            keyboard_hook,
            job_objects,
            debuggers,
        }
    }
    #[cfg(not(windows))]
    {
        HudCapabilities {
            platform: std::env::consts::OS.to_string(),
            capture: false,
            uia: false,
            keyboard_hook: false,
            job_objects: false,
            debuggers: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_serialize_with_stable_field_names() {
        let caps = HudCapabilities {
            platform: "windows".to_string(),
            capture: true,
            uia: true,
            keyboard_hook: true,
            job_objects: true,
            debuggers: vec!["cdb".to_string()],
        };
        let value = serde_json::to_value(&caps).expect("serialize");
        for field in [
            "platform",
            "capture",
            "uia",
            "keyboard_hook",
            "job_objects",
            "debuggers",
        ] {
            assert!(value.get(field).is_some(), "missing key {field}");
        }
        let back: HudCapabilities = serde_json::from_value(value).expect("deserialize");
        assert_eq!(back, caps);
    }
}
