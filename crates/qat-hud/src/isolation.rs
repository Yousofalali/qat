//! Isolated child processes: a Windows Job Object with
//! `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
//!
//! The child is created suspended, assigned to its own job, and only then
//! resumed, so no descendant can escape the job. `IsolatedProcess::drop`
//! terminates the job if the process is still running, and closing the job
//! handle kills any stragglers.

use std::ffi::OsStr;
use std::path::Path;
use std::time::Duration;

use crate::HudError;

/// A child process that lives inside a dedicated Job Object.
#[cfg(windows)]
pub struct IsolatedProcess {
    job: windows::Win32::Foundation::HANDLE,
    process: windows::Win32::Foundation::HANDLE,
    pid: u32,
}

/// Non-Windows stand-in: [`IsolatedProcess::spawn`] fails closed.
#[cfg(not(windows))]
#[allow(dead_code)]
pub struct IsolatedProcess {
    _private: (),
}

#[cfg(windows)]
impl IsolatedProcess {
    /// Spawn `program` with `args` in `cwd` (or the current directory), isolated
    /// inside a Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    ///
    /// `program` is resolved through the normal Windows `CreateProcess` search
    /// order. The process is created suspended, assigned to the job, and then
    /// resumed. On any failure the child and job are cleaned up before the
    /// error is returned.
    pub fn spawn(
        program: impl AsRef<OsStr>,
        args: &[impl AsRef<OsStr>],
        cwd: Option<&Path>,
    ) -> Result<Self, HudError> {
        windows_impl::spawn(program.as_ref(), args, cwd)
    }

    /// Process identifier of the direct child.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Wait up to `timeout` for the direct child to exit. Returns its exit code
    /// when it has exited, or `None` when the timeout elapsed first.
    pub fn wait_timeout(&self, timeout: Duration) -> Result<Option<u32>, HudError> {
        windows_impl::wait_timeout(self.process, timeout)
    }

    /// Terminate the whole job (the child and every descendant), then wait for
    /// the direct child to be signaled. Idempotent.
    pub fn terminate(&self) -> Result<(), HudError> {
        windows_impl::terminate(self.job, self.process)
    }

    /// True while the direct child is still running.
    pub fn is_running(&self) -> bool {
        windows_impl::is_running(self.process)
    }

    /// Exit code when the direct child has exited, otherwise `None`.
    pub fn exit_code(&self) -> Option<u32> {
        if self.is_running() {
            None
        } else {
            windows_impl::exit_code(self.process)
        }
    }
}

#[cfg(windows)]
impl Drop for IsolatedProcess {
    fn drop(&mut self) {
        if self.is_running() {
            let _ = self.terminate();
        }
        unsafe {
            use windows::Win32::Foundation::CloseHandle;
            let _ = CloseHandle(self.job);
            let _ = CloseHandle(self.process);
        }
    }
}

// SAFETY: Job and process handles are kernel object handles; wait, terminate
// and close operations are thread-safe. The struct owns the handles and only
// closes them in `Drop`.
#[cfg(windows)]
unsafe impl Send for IsolatedProcess {}
#[cfg(windows)]
unsafe impl Sync for IsolatedProcess {}

#[cfg(windows)]
impl std::fmt::Debug for IsolatedProcess {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IsolatedProcess")
            .field("pid", &self.pid)
            .field("running", &self.is_running())
            .finish()
    }
}

#[cfg(not(windows))]
impl IsolatedProcess {
    /// Windows only: fails closed with [`HudError::Unsupported`].
    pub fn spawn(
        program: impl AsRef<OsStr>,
        args: &[impl AsRef<OsStr>],
        cwd: Option<&Path>,
    ) -> Result<Self, HudError> {
        let _ = (program.as_ref(), args, cwd);
        Err(HudError::Unsupported(
            "Job Object process isolation requires Windows".to_string(),
        ))
    }

    /// Always zero on non-Windows.
    pub fn pid(&self) -> u32 {
        0
    }

    /// Windows only.
    pub fn wait_timeout(&self, _timeout: Duration) -> Result<Option<u32>, HudError> {
        Err(HudError::Unsupported(
            "Job Object process isolation requires Windows".to_string(),
        ))
    }

    /// Windows only.
    pub fn terminate(&self) -> Result<(), HudError> {
        Err(HudError::Unsupported(
            "Job Object process isolation requires Windows".to_string(),
        ))
    }

    /// Always false on non-Windows.
    pub fn is_running(&self) -> bool {
        false
    }

    /// Always `None` on non-Windows.
    pub fn exit_code(&self) -> Option<u32> {
        None
    }
}

#[cfg(windows)]
pub(crate) fn probe_job_objects() -> bool {
    windows_impl::probe()
}

#[cfg(not(windows))]
pub(crate) fn probe_job_objects() -> bool {
    false
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::OsStr;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::time::Duration;

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_BASIC_LIMIT_INFORMATION,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows::Win32::System::Threading::{
        CreateProcessW, GetExitCodeProcess, ResumeThread, TerminateProcess, WaitForSingleObject,
        CREATE_NO_WINDOW, CREATE_SUSPENDED, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION,
        STARTUPINFOW,
    };

    use crate::HudError;

    /// Quote one argument using the MSVC CRT / `CommandLineToArgvW` rules.
    fn quote_os_arg(arg: &OsStr) -> Vec<u16> {
        let units: Vec<u16> = arg.encode_wide().collect();
        let needs_quotes = units.is_empty()
            || units
                .iter()
                .any(|unit| matches!(*unit, 0x20 | 0x09 | 0x0A | 0x0D | 0x22));
        if !needs_quotes {
            return units;
        }
        let mut out = Vec::with_capacity(units.len() + 2);
        out.push(b'"' as u16);
        let mut backslashes = 0usize;
        for unit in units {
            if unit == b'\\' as u16 {
                backslashes += 1;
            } else if unit == b'"' as u16 {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push(b'\\' as u16);
                }
                out.push(b'"' as u16);
                backslashes = 0;
            } else {
                for _ in 0..backslashes {
                    out.push(b'\\' as u16);
                }
                backslashes = 0;
                out.push(unit);
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push(b'\\' as u16);
        }
        out.push(b'"' as u16);
        out
    }

    fn contains_nul(value: &OsStr) -> bool {
        value.encode_wide().any(|unit| unit == 0)
    }

    pub(super) fn spawn(
        program: &OsStr,
        args: &[impl AsRef<OsStr>],
        cwd: Option<&Path>,
    ) -> Result<super::IsolatedProcess, HudError> {
        if program.is_empty() {
            return Err(HudError::InvalidArgument(
                "program must not be empty".to_string(),
            ));
        }
        if contains_nul(program) {
            return Err(HudError::InvalidArgument(
                "program contains an embedded NUL".to_string(),
            ));
        }
        let mut command_line = quote_os_arg(program);
        for arg in args {
            let arg = arg.as_ref();
            if contains_nul(arg) {
                return Err(HudError::InvalidArgument(
                    "argument contains an embedded NUL".to_string(),
                ));
            }
            command_line.push(b' ' as u16);
            command_line.extend(quote_os_arg(arg));
        }
        command_line.push(0);

        let cwd_wide = cwd.map(|path| {
            path.as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect::<Vec<u16>>()
        });
        let cwd_ptr = cwd_wide
            .as_ref()
            .map_or(PCWSTR::null(), |buffer| PCWSTR(buffer.as_ptr()));

        let job = unsafe { CreateJobObjectW(None, PCWSTR::null()) }
            .map_err(|error| HudError::Isolation(format!("CreateJobObjectW failed: {error}")))?;

        // From here on any failure must close the job handle (which also kills
        // anything already assigned).
        let info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
            BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION {
                LimitFlags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                ..Default::default()
            },
            ..Default::default()
        };
        if let Err(error) = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } {
            unsafe {
                let _ = CloseHandle(job);
            }
            return Err(HudError::Isolation(format!(
                "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed: {error}"
            )));
        }

        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut process_info = PROCESS_INFORMATION::default();
        let flags = PROCESS_CREATION_FLAGS(CREATE_SUSPENDED.0 | CREATE_NO_WINDOW.0);
        if let Err(error) = unsafe {
            CreateProcessW(
                PCWSTR::null(),
                Some(PWSTR(command_line.as_mut_ptr())),
                None,
                None,
                false,
                flags,
                None,
                cwd_ptr,
                &startup,
                &mut process_info,
            )
        } {
            unsafe {
                let _ = CloseHandle(job);
            }
            return Err(HudError::Isolation(format!(
                "CreateProcessW failed: {error}"
            )));
        }

        if let Err(error) = unsafe { AssignProcessToJobObject(job, process_info.hProcess) } {
            unsafe {
                let _ = TerminateProcess(process_info.hProcess, 1);
                let _ = CloseHandle(process_info.hThread);
                let _ = CloseHandle(process_info.hProcess);
                let _ = CloseHandle(job);
            }
            return Err(HudError::Isolation(format!(
                "AssignProcessToJobObject failed (the parent job may forbid nesting): {error}"
            )));
        }

        // The main thread was created suspended; resume it only after it is
        // safely inside the job.
        let resumed = unsafe { ResumeThread(process_info.hThread) };
        if resumed == u32::MAX {
            let error = crate::sys::context("ResumeThread");
            unsafe {
                let _ = TerminateJobObject(job, 1);
                let _ = CloseHandle(process_info.hThread);
                let _ = CloseHandle(process_info.hProcess);
                let _ = CloseHandle(job);
            }
            return Err(HudError::Isolation(format!(
                "could not resume isolated process: {error}"
            )));
        }
        let _ = unsafe { CloseHandle(process_info.hThread) };
        Ok(super::IsolatedProcess {
            job,
            process: process_info.hProcess,
            pid: process_info.dwProcessId,
        })
    }

    pub(super) fn is_running(process: HANDLE) -> bool {
        if process.0.is_null() {
            return false;
        }
        // Zero-timeout wait: signaled means the process has exited.
        unsafe { WaitForSingleObject(process, 0) == WAIT_TIMEOUT }
    }

    pub(super) fn wait_timeout(
        process: HANDLE,
        timeout: Duration,
    ) -> Result<Option<u32>, HudError> {
        let millis = timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
        let waited = unsafe { WaitForSingleObject(process, millis) };
        if waited == WAIT_OBJECT_0 {
            exit_code(process).map(Some).ok_or_else(|| {
                HudError::Isolation("GetExitCodeProcess failed after wait".to_string())
            })
        } else if waited == WAIT_TIMEOUT {
            Ok(None)
        } else {
            Err(HudError::Isolation(format!(
                "WaitForSingleObject returned unexpected value {}",
                waited.0
            )))
        }
    }

    pub(super) fn exit_code(process: HANDLE) -> Option<u32> {
        let mut code = 0u32;
        unsafe { GetExitCodeProcess(process, &mut code) }.ok()?;
        Some(code)
    }

    pub(super) fn terminate(job: HANDLE, process: HANDLE) -> Result<(), HudError> {
        if !is_running(process) {
            return Ok(());
        }
        if let Err(job_error) = unsafe { TerminateJobObject(job, 1) } {
            // If the job call is refused, still terminate the direct child.
            if let Err(process_error) = unsafe { TerminateProcess(process, 1) } {
                return Err(HudError::Isolation(format!(
                    "TerminateJobObject failed ({job_error}); TerminateProcess failed ({process_error})"
                )));
            }
        }
        let waited = unsafe { WaitForSingleObject(process, 5_000) };
        if waited == WAIT_TIMEOUT {
            return Err(HudError::Isolation(
                "isolated process did not exit within 5 s of termination".to_string(),
            ));
        }
        if waited != WAIT_OBJECT_0 {
            return Err(HudError::Isolation(format!(
                "WaitForSingleObject after termination returned {}",
                waited.0
            )));
        }
        Ok(())
    }

    pub(crate) fn probe() -> bool {
        unsafe {
            match CreateJobObjectW(None, PCWSTR::null()) {
                Ok(job) => {
                    let _ = CloseHandle(job);
                    true
                }
                Err(_) => false,
            }
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::time::Instant;

    fn comspec() -> String {
        std::env::var("ComSpec")
            .ok()
            .filter(|path| Path::new(path).is_file())
            .unwrap_or_else(|| r"C:\Windows\System32\cmd.exe".to_string())
    }

    fn quick_exit(code: &str) -> String {
        format!("exit {code}")
    }

    #[test]
    fn spawn_waits_and_reports_the_exit_code() {
        let child = IsolatedProcess::spawn(comspec(), &["/C", &quick_exit("7")], None)
            .expect("isolated cmd spawn");
        assert_ne!(child.pid(), 0);
        let exit = child
            .wait_timeout(Duration::from_secs(15))
            .expect("wait succeeds")
            .expect("child exits within 15 s");
        assert_eq!(exit, 7);
        assert!(!child.is_running());
        assert_eq!(child.exit_code(), Some(7));
    }

    #[test]
    fn wait_timeout_returns_none_while_the_child_is_running() {
        let child = IsolatedProcess::spawn(comspec(), &["/C", "ping -n 30 127.0.0.1 >NUL"], None)
            .expect("isolated cmd spawn");
        assert!(child.is_running());
        assert_eq!(
            child
                .wait_timeout(Duration::from_millis(150))
                .expect("wait"),
            None
        );
        assert!(child.is_running());
        child.terminate().expect("terminate job");
        assert!(!child.is_running());
        let exit = child
            .wait_timeout(Duration::from_secs(5))
            .expect("wait after terminate")
            .expect("terminated child is signaled");
        assert_ne!(exit, 0);
    }

    #[test]
    fn drop_terminates_a_running_child() {
        let pid = {
            let child =
                IsolatedProcess::spawn(comspec(), &["/C", "ping -n 30 127.0.0.1 >NUL"], None)
                    .expect("isolated cmd spawn");
            assert!(child.is_running());
            child.pid()
        };
        // Drop has run; the job handle is closed and the process is terminated.
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && crate::target::process_start_time(pid).is_some() {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            crate::target::process_start_time(pid).is_none(),
            "process {pid} should be gone after Drop"
        );
    }

    #[test]
    fn spawn_with_a_missing_program_fails() {
        let result = IsolatedProcess::spawn(
            r"C:\qat-no-such-directory\no-such-program.exe",
            &["/C", "exit 0"],
            None,
        );
        assert!(matches!(result, Err(HudError::Isolation(_))));
    }

    #[test]
    fn spawn_rejects_an_empty_program() {
        let result = IsolatedProcess::spawn("", &["x"], None);
        assert!(matches!(result, Err(HudError::InvalidArgument(_))));
    }

    #[test]
    fn working_directory_is_honoured() {
        let directory = tempfile::tempdir().expect("tempdir");
        let marker = directory.path().join("cwd-marker.txt");
        // A relative redirect avoids embedding quotes in a `cmd /C` command
        // string, where cmd.exe's quote rules differ from the MSVC CRT rules
        // that `CreateProcess` arguments follow.
        let child = IsolatedProcess::spawn(
            comspec(),
            &["/C", "cd > cwd-marker.txt"],
            Some(directory.path()),
        )
        .expect("isolated cmd spawn");
        let exit = child
            .wait_timeout(Duration::from_secs(15))
            .expect("wait")
            .expect("child exits");
        assert_eq!(exit, 0);
        let body = std::fs::read_to_string(&marker).expect("marker written");
        let canonical = std::fs::canonicalize(directory.path()).expect("canonical cwd");
        let expected = canonical.to_string_lossy().to_lowercase();
        // Windows may hand back an 8.3 short path (RUNNER~1) from `cmd /C cd`
        // while `canonicalize` yields the long path (runneradmin); canonicalise
        // both so the comparison is about the directory, not its spelling.
        let body_trimmed = body.trim();
        let body_canonical = std::fs::canonicalize(body_trimmed)
            .map(|p| p.to_string_lossy().to_lowercase())
            .unwrap_or_else(|_| body_trimmed.to_lowercase());
        assert!(
            body_canonical
                .trim_start_matches(r"\\?\")
                .contains(expected.trim_start_matches(r"\\?\")),
            "cwd output `{body}` should contain `{expected}`"
        );
    }

    #[test]
    fn job_object_probe_succeeds_on_windows() {
        assert!(probe_job_objects());
    }
}
