//! Small internal OS helpers shared by the capture, target and isolation code.

use std::time::{SystemTime, UNIX_EPOCH};

/// Microseconds since the Unix epoch (saturating at 0 for a pre-epoch clock).
pub(crate) fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_micros() as u64)
        .unwrap_or(0)
}

#[cfg(windows)]
pub(crate) use windows_impl::*;

#[cfg(windows)]
mod windows_impl {
    use crate::HudError;
    use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// Process creation time as the Windows FILETIME value (100 ns ticks since
    /// 1601-01-01 UTC). This is the second half of a [`crate::TargetBinding`]:
    /// a PID alone can be reused, the creation time pins one instance.
    pub(crate) fn process_start_time(pid: u32) -> Option<u64> {
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let creation = process_start_time_from_handle(process);
            let _ = CloseHandle(process);
            creation.ok()
        }
    }

    pub(crate) fn process_start_time_from_handle(process: HANDLE) -> windows::core::Result<u64> {
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        unsafe {
            GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user)?;
        }
        Ok(((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64)
    }

    /// Format a Windows failure with the operation that produced it.
    pub(crate) fn context(operation: &str) -> HudError {
        HudError::Windows(format!(
            "{operation}: {}",
            windows::core::Error::from_win32()
        ))
    }
}

#[cfg(not(windows))]
pub(crate) fn process_start_time(_pid: u32) -> Option<u64> {
    None
}

#[cfg(not(windows))]
pub(crate) fn context(operation: &str) -> crate::HudError {
    crate::HudError::Unsupported(format!("{operation} requires Windows"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_us_is_after_2020() {
        // 2020-01-01T00:00:00Z in microseconds; any reasonable clock is past it.
        assert!(now_us() > 1_577_836_800_000_000);
    }
}
