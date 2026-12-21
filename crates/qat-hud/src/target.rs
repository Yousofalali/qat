//! Private-mode target binding and the frame guard.
//!
//! A pid alone can be reused: [`TargetBinding`] pins one process instance by
//! pairing the pid with the OS creation timestamp. [`FrameGuard`] is a pure
//! state machine that latches closed forever the first time a frame comes from
//! the wrong owner, the target exits, or the pid was reused.

use serde::{Deserialize, Serialize};

use crate::HudError;

/// One app instance. The pid alone can be reused; the start time pins it.
///
/// `start_time` is the Windows process creation FILETIME (100 ns ticks since
/// 1601-01-01 UTC) as a `u64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TargetBinding {
    /// Process identifier.
    pub pid: u32,
    /// OS process start time (Windows: creation FILETIME as `u64`).
    pub start_time: u64,
}

impl TargetBinding {
    /// Bind to the process whose pid is `pid`.
    pub fn bind_pid(pid: u32) -> Result<Self, HudError> {
        bind_pid(pid)
    }

    /// Bind to the first (or foreground) process whose executable name matches.
    ///
    /// `name` may be a bare executable name with or without `.exe`, or a path
    /// whose final component is the executable name. Matching is
    /// case-insensitive. When several processes share the name, the foreground
    /// process is preferred, then the lowest pid.
    pub fn bind_process_name(name: &str) -> Result<Self, HudError> {
        bind_process_name(name)
    }

    /// Probe whether this exact process instance is still alive.
    pub fn is_alive(&self) -> bool {
        process_start_time(self.pid) == Some(self.start_time)
    }

    /// Current start time for the bound pid, or `None` when the process is gone.
    pub fn current_start_time(&self) -> Option<u64> {
        process_start_time(self.pid)
    }
}

/// Bind to `pid`, reading its creation time from the OS.
pub fn bind_pid(pid: u32) -> Result<TargetBinding, HudError> {
    if pid == 0 {
        return Err(HudError::InvalidArgument(
            "process id 0 is the idle process and cannot be bound".to_string(),
        ));
    }
    let start_time = process_start_time(pid).ok_or_else(|| {
        HudError::NotFound(format!(
            "process {pid} does not exist or its start time is not readable"
        ))
    })?;
    Ok(TargetBinding { pid, start_time })
}

/// Bind to a process by executable name (case-insensitive, `.exe` optional).
///
/// When several processes share the name the foreground process is preferred,
/// then the lowest pid; the process must be openable with
/// `PROCESS_QUERY_LIMITED_INFORMATION`. Returns [`HudError::NotFound`] when no
/// process matches.
pub fn bind_process_name(name: &str) -> Result<TargetBinding, HudError> {
    let wanted = normalize_process_name(name)?;
    #[cfg(windows)]
    {
        let matches: Vec<u32> = windows_impl::processes_named(&wanted);
        if matches.is_empty() {
            return Err(HudError::NotFound(format!(
                "no running process matches executable name `{name}`"
            )));
        }
        let foreground = windows_impl::foreground_pid();
        let mut ordered = matches;
        ordered.sort_unstable();
        if let Some(foreground_pid) = foreground {
            if let Some(index) = ordered.iter().position(|pid| *pid == foreground_pid) {
                ordered.remove(index);
                ordered.insert(0, foreground_pid);
            }
        }
        let mut last_error = None;
        for pid in ordered {
            match bind_pid(pid) {
                Ok(binding) => return Ok(binding),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error
            .unwrap_or_else(|| HudError::NotFound(format!("no openable process matches `{name}`"))))
    }
    #[cfg(not(windows))]
    {
        let _ = wanted;
        Err(HudError::Unsupported(
            "binding a process by name requires Windows".to_string(),
        ))
    }
}

/// Current process creation time for `pid`, or `None` when it is not readable
/// (the process is gone, or access is denied).
pub fn process_start_time(pid: u32) -> Option<u64> {
    crate::sys::process_start_time(pid)
}

/// Normalize an executable name for comparison: final path component, lower
/// case, trailing `.exe` removed. Empty names are rejected.
fn normalize_process_name(name: &str) -> Result<String, HudError> {
    let trimmed = name.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err(HudError::InvalidArgument(
            "executable name must not be empty".to_string(),
        ));
    }
    // Split on both separators so a Windows path still yields `cmd` when the
    // HUD crate is unit-tested on Unix. `Path::file_name` only treats `\` as a
    // separator on Windows.
    let file_name = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_lowercase();
    let stem = file_name.strip_suffix(".exe").unwrap_or(&file_name);
    if stem.is_empty() {
        return Err(HudError::InvalidArgument(format!(
            "`{name}` does not contain an executable name"
        )));
    }
    Ok(stem.to_string())
}

/// What a frame observation says about the frame's owner and the bound process.
///
/// This is deliberately a plain value so the guard can be tested without a real
/// desktop: callers pass a synthetic observation to [`FrameGuard::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameObservation {
    /// Process the capture backend says produced the frame (window ownership).
    pub owner: Option<TargetBinding>,
    /// Start time the process probe returned for the bound pid now; `None`
    /// means the process exited or its start time is unreadable.
    pub observed_start_time: Option<u64>,
}

impl FrameObservation {
    /// Construct an observation from its two probes.
    pub fn new(owner: Option<TargetBinding>, observed_start_time: Option<u64>) -> Self {
        Self {
            owner,
            observed_start_time,
        }
    }

    /// A healthy observation for `binding`: the frame came from the bound
    /// process and its start time is unchanged.
    pub fn healthy(binding: TargetBinding) -> Self {
        Self {
            owner: Some(binding),
            observed_start_time: Some(binding.start_time),
        }
    }

    /// A frame owned by another process while the bound process is unchanged.
    pub fn wrong_owner(binding: TargetBinding, owner: TargetBinding) -> Self {
        Self {
            owner: Some(owner),
            observed_start_time: Some(binding.start_time),
        }
    }

    /// A frame that claims to be from the bound instance while the OS probe
    /// reports that the bound pid now has a different start time (pid reuse).
    pub fn pid_reused(binding: TargetBinding, new_start_time: u64) -> Self {
        Self {
            owner: Some(binding),
            observed_start_time: Some(new_start_time),
        }
    }

    /// A frame from the bound process after the bound process exited.
    pub fn target_exited(binding: TargetBinding) -> Self {
        Self {
            owner: Some(binding),
            observed_start_time: None,
        }
    }
}

/// Why a [`FrameGuard`] latched closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameGuardReason {
    /// The frame's owner was not the bound target.
    WrongOwner,
    /// The bound process no longer exists.
    TargetExited,
    /// The bound pid now names a different process instance.
    PidReused,
}

impl FrameGuardReason {
    /// Human-readable reason matching open-skydive's wording.
    pub fn as_str(&self) -> &'static str {
        match self {
            FrameGuardReason::WrongOwner => "frame not from the bound target",
            FrameGuardReason::TargetExited => "target exited",
            FrameGuardReason::PidReused => "target exited or its pid was reused",
        }
    }
}

impl std::fmt::Display for FrameGuardReason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Checks every frame before it is used. The first foreign frame, exit, or pid
/// reuse latches the guard closed for the rest of the session: once latched,
/// no observation can reopen it.
#[derive(Debug, Clone)]
pub struct FrameGuard {
    binding: Option<TargetBinding>,
    latch: Option<FrameGuardReason>,
}

impl FrameGuard {
    /// Guard frames for one bound process instance.
    pub fn new(binding: TargetBinding) -> Self {
        Self {
            binding: Some(binding),
            latch: None,
        }
    }

    /// A guard with no binding; every observation is allowed (full-screen
    /// capture scope). Use [`FrameGuard::new`] for private mode.
    pub fn unbound() -> Self {
        Self {
            binding: None,
            latch: None,
        }
    }

    /// Build a guard from an optional binding.
    pub fn from_binding(binding: Option<TargetBinding>) -> Self {
        Self {
            binding,
            latch: None,
        }
    }

    /// The bound target, if any.
    pub fn binding(&self) -> Option<TargetBinding> {
        self.binding
    }

    /// True once the guard has latched closed.
    pub fn is_latched(&self) -> bool {
        self.latch.is_some()
    }

    /// True once the guard has latched closed.
    pub fn latched(&self) -> bool {
        self.is_latched()
    }

    /// The reason the guard latched, if it has.
    pub fn reason(&self) -> Option<FrameGuardReason> {
        self.latch
    }

    /// The latch reason as the open-skydive wording, if latched.
    pub fn tripped(&self) -> Option<&'static str> {
        self.latch.map(|reason| reason.as_str())
    }

    /// Evaluate a synthetic (or live) observation. Returns `true` when the
    /// frame may be used. Once the guard latches it always returns `false`,
    /// regardless of later observations.
    pub fn observe(&mut self, observation: &FrameObservation) -> bool {
        if self.latch.is_some() {
            return false;
        }
        let Some(binding) = self.binding else {
            return true;
        };
        let failure = if observation.owner != Some(binding) {
            Some(FrameGuardReason::WrongOwner)
        } else {
            match observation.observed_start_time {
                None => Some(FrameGuardReason::TargetExited),
                Some(start_time) if start_time != binding.start_time => {
                    Some(FrameGuardReason::PidReused)
                }
                Some(_) => None,
            }
        };
        if let Some(reason) = failure {
            self.latch = Some(reason);
            false
        } else {
            true
        }
    }

    /// Shorthand for [`FrameGuard::observe`] built from its two probe values.
    pub fn allow(
        &mut self,
        owner: Option<TargetBinding>,
        observed_start_time: Option<u64>,
    ) -> bool {
        self.observe(&FrameObservation::new(owner, observed_start_time))
    }

    /// Probe the OS for the bound process's current start time and evaluate a
    /// frame owned by `owner`. A missing probe result is treated as exit; a
    /// different start time is treated as pid reuse.
    pub fn check_live(&mut self, owner: Option<TargetBinding>) -> bool {
        let observed = self
            .binding
            .and_then(|binding| process_start_time(binding.pid));
        self.allow(owner, observed)
    }
}

#[cfg(windows)]
mod windows_impl {
    use windows::Win32::Foundation::{CloseHandle, HWND};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

    /// All processes whose executable stem equals `wanted` (already lowercase).
    pub(super) fn processes_named(wanted: &str) -> Vec<u32> {
        let mut found = Vec::new();
        unsafe {
            let snapshot = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
                Ok(handle) => handle,
                Err(_) => return found,
            };
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            let mut more = Process32FirstW(snapshot, &mut entry).is_ok();
            while more {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|unit| *unit == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..end]).to_lowercase();
                let stem = name.strip_suffix(".exe").unwrap_or(&name);
                if stem == wanted && entry.th32ProcessID != 0 {
                    found.push(entry.th32ProcessID);
                }
                more = Process32NextW(snapshot, &mut entry).is_ok();
            }
            let _ = CloseHandle(snapshot);
        }
        found
    }

    /// Pid of the current foreground window, when there is one.
    pub(super) fn foreground_pid() -> Option<u32> {
        unsafe {
            let hwnd: HWND = GetForegroundWindow();
            if hwnd.0.is_null() {
                return None;
            }
            let mut pid = 0u32;
            if GetWindowThreadProcessId(hwnd, Some(&mut pid)) == 0 || pid == 0 {
                None
            } else {
                Some(pid)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> TargetBinding {
        TargetBinding {
            pid: 4242,
            start_time: 133_000_000_000_000_000,
        }
    }

    #[test]
    fn healthy_observation_is_allowed_and_guard_stays_open() {
        let target = binding();
        let mut guard = FrameGuard::new(target);
        assert!(guard.observe(&FrameObservation::healthy(target)));
        assert!(!guard.is_latched());
        assert!(guard.reason().is_none());
    }

    #[test]
    fn foreign_frame_latches_forever() {
        let target = binding();
        let other = TargetBinding {
            pid: 999,
            start_time: target.start_time,
        };
        let mut guard = FrameGuard::new(target);
        assert!(!guard.observe(&FrameObservation::wrong_owner(target, other)));
        assert!(guard.is_latched());
        assert_eq!(guard.reason(), Some(FrameGuardReason::WrongOwner));
        // Even a later healthy frame cannot reopen a latched guard.
        assert!(!guard.observe(&FrameObservation::healthy(target)));
        assert_eq!(guard.reason(), Some(FrameGuardReason::WrongOwner));
    }

    #[test]
    fn none_owner_is_a_foreign_frame() {
        let target = binding();
        let mut guard = FrameGuard::new(target);
        assert!(!guard.allow(None, Some(target.start_time)));
        assert_eq!(guard.reason(), Some(FrameGuardReason::WrongOwner));
    }

    #[test]
    fn pid_reuse_latches() {
        let target = binding();
        let mut guard = FrameGuard::new(target);
        assert!(!guard.observe(&FrameObservation::pid_reused(target, target.start_time + 1)));
        assert_eq!(guard.reason(), Some(FrameGuardReason::PidReused));
        assert!(guard.tripped().is_some());
        assert!(!guard.observe(&FrameObservation::healthy(target)));
    }

    #[test]
    fn target_exit_latches() {
        let target = binding();
        let mut guard = FrameGuard::new(target);
        assert!(!guard.observe(&FrameObservation::target_exited(target)));
        assert_eq!(guard.reason(), Some(FrameGuardReason::TargetExited));
    }

    #[test]
    fn unbound_guard_allows_everything() {
        let mut guard = FrameGuard::unbound();
        assert!(guard.allow(None, None));
        assert!(guard.allow(Some(binding()), Some(1)));
        assert!(!guard.is_latched());
        assert!(guard.binding().is_none());
    }

    #[test]
    fn allow_shorthand_matches_observe() {
        let target = binding();
        let mut guard = FrameGuard::new(target);
        assert!(guard.allow(Some(target), Some(target.start_time)));
        assert!(!guard.allow(Some(target), None));
        assert_eq!(guard.reason(), Some(FrameGuardReason::TargetExited));
    }

    #[test]
    fn observation_constructors_are_consistent() {
        let target = binding();
        assert!(FrameObservation::healthy(target).owner == Some(target));
        assert_eq!(
            FrameObservation::target_exited(target).observed_start_time,
            None
        );
        assert_eq!(FrameObservation::pid_reused(target, 7).owner, Some(target));
        assert_eq!(
            FrameObservation::pid_reused(target, 7).observed_start_time,
            Some(7)
        );
    }

    #[test]
    fn process_name_normalization_handles_paths_and_extension() {
        assert_eq!(normalize_process_name("Notepad.EXE").unwrap(), "notepad");
        assert_eq!(
            normalize_process_name(r"C:\Windows\System32\cmd.exe").unwrap(),
            "cmd"
        );
        assert_eq!(normalize_process_name("  ffmpeg ").unwrap(), "ffmpeg");
        assert!(normalize_process_name("").is_err());
        assert!(normalize_process_name("   ").is_err());
        assert!(normalize_process_name(".exe").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn binds_the_current_process_by_pid_and_name() {
        let me = std::process::id();
        let by_pid = TargetBinding::bind_pid(me).expect("bind own pid");
        assert_eq!(by_pid.pid, me);
        assert!(by_pid.start_time > 0, "FILETIME creation time must be set");
        assert!(by_pid.is_alive());
        assert_eq!(by_pid.current_start_time(), Some(by_pid.start_time));

        let exe = std::env::current_exe().expect("current exe");
        let stem = exe
            .file_stem()
            .expect("current exe has a stem")
            .to_string_lossy()
            .to_string();
        let by_name = TargetBinding::bind_process_name(&stem).expect("bind own process name");
        assert_eq!(
            by_name.start_time, by_pid.start_time,
            "name binding should resolve this test process instance"
        );
        assert!(by_name.is_alive());

        // A live guard accepts a frame from the bound instance.
        let mut guard = FrameGuard::new(by_pid);
        assert!(guard.check_live(Some(by_pid)));
        assert!(!guard.is_latched());

        // A frame with no owner is foreign and latches the guard.
        let mut guard = FrameGuard::new(by_pid);
        assert!(!guard.check_live(None));
        assert_eq!(guard.reason(), Some(FrameGuardReason::WrongOwner));
    }

    #[cfg(windows)]
    #[test]
    fn binding_a_missing_process_fails_cleanly() {
        assert!(matches!(
            TargetBinding::bind_pid(0),
            Err(HudError::InvalidArgument(_))
        ));
        let result = TargetBinding::bind_process_name("qat-no-such-process-9f3a7c");
        assert!(matches!(result, Err(HudError::NotFound(_))));
        assert!(process_start_time(0).is_none());
        assert!(process_start_time(u32::MAX).is_none());
    }

    #[test]
    fn serde_round_trip_binding_and_observation() {
        let target = binding();
        let json = serde_json::to_string(&target).expect("serialize");
        let back: TargetBinding = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, target);
        let observation = FrameObservation::healthy(target);
        let json = serde_json::to_string(&observation).expect("serialize");
        let back: FrameObservation = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, observation);
    }
}
