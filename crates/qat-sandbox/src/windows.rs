//! Windows backend: the server runs as an AppContainer with no capabilities
//! (no network access of any kind) inside a Job Object that kills the tree
//! when the proxy exits and, unless the scope grants `execute`, allows only
//! one process. The workspace gets an inheritable ACE for the AppContainer
//! SID, removed when the session ends.

use std::ffi::{c_void, OsStr};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::process::{ChildStderr, ChildStdin, ChildStdout, ExitStatus};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, SetHandleInformation, GENERIC_READ, GENERIC_WRITE, HANDLE,
    HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, DENY_ACCESS, EXPLICIT_ACCESS_W,
    GRANT_ACCESS, REVOKE_ACCESS, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
};
use windows_sys::Win32::Security::{
    FreeSid, ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_ALL_ACCESS, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, OPEN_EXISTING,
    PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND,
};
use windows_sys::Win32::System::Environment::{FreeEnvironmentStringsW, GetEnvironmentStringsW};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, ResumeThread, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use crate::probe::HostCapabilities;
use crate::{
    Backend, ConfinementReport, DenialEvent, Requirement, SandboxError, SpawnSpec, REPORT_SCHEMA,
};

/// Probe Windows capabilities. Creating a throwaway profile is the only
/// reliable check that AppContainer APIs work for this user.
pub fn probe() -> HostCapabilities {
    let appcontainer = appcontainer_available();
    HostCapabilities {
        platform: "windows".to_string(),
        landlock_abi: None,
        landlock_network: false,
        seccomp: false,
        bpf_lsm: false,
        bpf_privileged: false,
        cgroup_delegation: false,
        appcontainer,
        best_backend: if appcontainer {
            Backend::WindowsAppContainerJob.as_str().to_string()
        } else {
            Backend::Unconfined.as_str().to_string()
        },
        detail: format!("appcontainer={appcontainer} job_objects=true"),
    }
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(std::iter::once(0)).collect()
}

/// `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)`.
const PROFILE_ALREADY_EXISTS: i32 = 0x8007_00B7_u32 as i32;

static PROBE_NONCE: AtomicU64 = AtomicU64::new(0);

fn appcontainer_available() -> bool {
    // A fixed profile name races with concurrent probes: the second
    // `CreateAppContainerProfile` fails with already-exists and the host is
    // reported as unable to confine, while a later spawn still succeeds.
    for _ in 0..8 {
        let unique = format!(
            "qat.probe.{}.{}",
            std::process::id(),
            PROBE_NONCE.fetch_add(1, Ordering::Relaxed)
        );
        let name = wide(OsStr::new(&unique));
        let display = wide(OsStr::new("QAT sandbox probe"));
        let mut sid: PSID = ptr::null_mut();
        // SAFETY: valid NUL-terminated strings; sid is written on success.
        let hr = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                display.as_ptr(),
                display.as_ptr(),
                ptr::null(),
                0,
                &mut sid,
            )
        };
        if hr == PROFILE_ALREADY_EXISTS {
            continue;
        }
        if hr < 0 {
            return false;
        }
        // SAFETY: sid was allocated by CreateAppContainerProfile.
        unsafe {
            FreeSid(sid);
            DeleteAppContainerProfile(name.as_ptr());
        }
        return true;
    }
    false
}

/// A confined Windows child.
pub(crate) struct Child {
    process: HANDLE,
    job: HANDLE,
    pid: u32,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    profile_name: Vec<u16>,
    sid: PSID,
    workspace: PathBuf,
    workspace_granted: bool,
    /// Extra paths granted so the server binary can start (revoked on drop).
    extra_grants: Vec<PathBuf>,
    /// Hidden paths that received a deny ACE (revoked on drop).
    hidden_denies: Vec<PathBuf>,
}

// SAFETY: kernel handles and SIDs may be used from any thread; the struct
// owns them and closes them in Drop.
unsafe impl Send for Child {}

impl Child {
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }
    pub(crate) fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.stdin.take()
    }
    pub(crate) fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.stdout.take()
    }
    pub(crate) fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.stderr.take()
    }
    pub(crate) fn drain_events(&mut self) -> Vec<DenialEvent> {
        // AppContainer denials surface in the security audit log only when
        // "Audit File System" / "Filtering Platform" auditing is enabled and
        // the caller can read the Security channel. Not collected here yet.
        Vec::new()
    }
    fn exit_code(&self) -> Option<u32> {
        let mut code = 0u32;
        // SAFETY: valid process handle.
        if unsafe { GetExitCodeProcess(self.process, &mut code) } == 0 {
            return None;
        }
        Some(code)
    }
    fn exited(&self) -> bool {
        // SAFETY: zero-timeout wait on a valid handle.
        unsafe { WaitForSingleObject(self.process, 0) == WAIT_OBJECT_0 }
    }
    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.exited() {
            let code = self.exit_code().unwrap_or(1);
            Ok(Some(exit_status(code)))
        } else {
            Ok(None)
        }
    }
    pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
        // SAFETY: infinite wait on a valid handle.
        let waited = unsafe { WaitForSingleObject(self.process, u32::MAX) };
        if waited != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        Ok(exit_status(self.exit_code().unwrap_or(1)))
    }
    pub(crate) fn kill(&mut self) -> io::Result<()> {
        // SAFETY: valid job handle; terminates every process in the job.
        if unsafe { TerminateJobObject(self.job, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if !self.exited() {
            let _ = self.kill();
            // SAFETY: wait briefly for termination.
            unsafe { WaitForSingleObject(self.process, 5_000) };
        }
        if self.workspace_granted {
            let _ = set_workspace_ace(&self.workspace, self.sid, 0, REVOKE_ACCESS);
        }
        for path in &self.extra_grants {
            let _ = set_workspace_ace(path, self.sid, 0, REVOKE_ACCESS);
        }
        for path in &self.hidden_denies {
            let _ = set_workspace_ace(path, self.sid, 0, REVOKE_ACCESS);
        }
        // SAFETY: handles and SID are owned by this struct.
        unsafe {
            CloseHandle(self.process);
            CloseHandle(self.job);
            FreeSid(self.sid);
            DeleteAppContainerProfile(self.profile_name.as_ptr());
        }
    }
}

fn exit_status(code: u32) -> ExitStatus {
    use std::os::windows::process::ExitStatusExt;
    ExitStatus::from_raw(code)
}

/// Quote one argument with the MSVC CRT rules.
fn quote(arg: &OsStr) -> Vec<u16> {
    let units: Vec<u16> = arg.encode_wide().collect();
    let needs_quotes = units.is_empty()
        || units
            .iter()
            .any(|u| matches!(*u, 0x20 | 0x09 | 0x0A | 0x0D | 0x22));
    if !needs_quotes {
        return units;
    }
    let mut out = vec![b'"' as u16];
    let mut backslashes = 0usize;
    for unit in units {
        if unit == b'\\' as u16 {
            backslashes += 1;
            continue;
        }
        if unit == b'"' as u16 {
            out.extend(std::iter::repeat(b'\\' as u16).take(backslashes * 2 + 1));
        } else {
            out.extend(std::iter::repeat(b'\\' as u16).take(backslashes));
        }
        backslashes = 0;
        out.push(unit);
    }
    out.extend(std::iter::repeat(b'\\' as u16).take(backslashes * 2));
    out.push(b'"' as u16);
    out
}

fn last_error(context: &str) -> SandboxError {
    SandboxError::Spawn(format!("{context}: {}", io::Error::last_os_error()))
}

/// Parent environment with `QAT_HOME` removed. The block is UTF-16 and ends
/// with a double NUL, as `CreateProcessW` requires with
/// `CREATE_UNICODE_ENVIRONMENT`.
fn environment_without_qat_home() -> Vec<u16> {
    // SAFETY: the returned block is owned until FreeEnvironmentStringsW.
    let raw = unsafe { GetEnvironmentStringsW() };
    let mut out = Vec::new();
    if raw.is_null() {
        out.push(0);
        out.push(0);
        return out;
    }
    let mut cursor = raw;
    loop {
        // SAFETY: environment strings are NUL-separated and double-NUL terminated.
        let mut len = 0usize;
        unsafe {
            while *cursor.add(len) != 0 {
                len += 1;
            }
        }
        if len == 0 {
            break;
        }
        let entry = unsafe { std::slice::from_raw_parts(cursor, len) };
        let skip = entry.len() >= 9 && {
            const NAME: [u16; 9] = [
                b'Q' as u16,
                b'A' as u16,
                b'T' as u16,
                b'_' as u16,
                b'H' as u16,
                b'O' as u16,
                b'M' as u16,
                b'E' as u16,
                b'=' as u16,
            ];
            entry[..9].iter().zip(NAME).all(|(got, want)| {
                let upper = if (b'a' as u16..=b'z' as u16).contains(got) {
                    got - 32
                } else {
                    *got
                };
                upper == want
            })
        };
        if !skip {
            out.extend_from_slice(entry);
            out.push(0);
        }
        cursor = unsafe { cursor.add(len + 1) };
    }
    // SAFETY: raw came from GetEnvironmentStringsW.
    unsafe { FreeEnvironmentStringsW(raw) };
    out.push(0);
    if out.len() == 1 {
        out.push(0);
    }
    out
}

/// Stop `path` inheriting the workspace grant, revoke the AppContainer SID,
/// and deny that SID. An inherited allow comes back while the DACL stays
/// unprotected, and a deny on the directory alone does not cover files that
/// already inherited the workspace grant.
fn hide_acl(path: &Path, sid: PSID, deny: u32, inheritance: u32) -> Result<(), String> {
    let wide_path = wide(path.as_os_str());
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: valid path; outputs are freed with LocalFree.
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(format!("GetNamedSecurityInfoW failed: {status}"));
    }
    let trustee = TRUSTEE_W {
        pMultipleTrustee: ptr::null_mut(),
        MultipleTrusteeOperation: 0,
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_UNKNOWN,
        ptstrName: sid as *mut u16,
    };
    let revoke = EXPLICIT_ACCESS_W {
        grfAccessPermissions: 0,
        grfAccessMode: REVOKE_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: trustee,
    };
    let mut revoked: *mut ACL = ptr::null_mut();
    // SAFETY: revoke and the current DACL are valid.
    let status = unsafe { SetEntriesInAclW(1, &revoke, dacl, &mut revoked) };
    let result = if status != 0 {
        Err(format!("SetEntriesInAclW revoke failed: {status}"))
    } else {
        let deny_entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: deny,
            grfAccessMode: DENY_ACCESS,
            grfInheritance: inheritance,
            Trustee: trustee,
        };
        let mut denied: *mut ACL = ptr::null_mut();
        // SAFETY: deny_entry and the revoked ACL are valid.
        let status = unsafe { SetEntriesInAclW(1, &deny_entry, revoked, &mut denied) };
        let written = if status != 0 {
            Err(format!("SetEntriesInAclW deny failed: {status}"))
        } else {
            // PROTECTED stops the parent workspace ACE from being inherited
            // back onto this object after the revoke.
            // SAFETY: denied was built above.
            let status = unsafe {
                SetNamedSecurityInfoW(
                    wide_path.as_ptr() as *mut u16,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    denied,
                    ptr::null_mut(),
                )
            };
            if status != 0 {
                Err(format!("SetNamedSecurityInfoW failed: {status}"))
            } else {
                Ok(())
            }
        };
        // SAFETY: denied is null when SetEntriesInAclW failed.
        unsafe {
            if !denied.is_null() {
                LocalFree(denied as *mut c_void);
            }
        }
        written
    };
    // SAFETY: free allocations from the security APIs.
    unsafe {
        if !revoked.is_null() {
            LocalFree(revoked as *mut c_void);
        }
        LocalFree(descriptor as *mut c_void);
    }
    result
}

/// Hide `path` and every current descendant from the AppContainer.
fn hide_tree(
    path: &Path,
    sid: PSID,
    deny: u32,
    hidden: &mut Vec<PathBuf>,
) -> Result<(), SandboxError> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|error| SandboxError::Spawn(format!("reading {}: {error}", path.display())))?;
    let directory = meta.is_dir() && !meta.file_type().is_symlink();
    let inheritance = if directory {
        SUB_CONTAINERS_AND_OBJECTS_INHERIT
    } else {
        NO_INHERITANCE
    };
    hide_acl(path, sid, deny, inheritance).map_err(|error| {
        SandboxError::Spawn(format!(
            "hiding {} from the AppContainer: {error}",
            path.display()
        ))
    })?;
    hidden.push(path.to_path_buf());
    if directory {
        let entries = std::fs::read_dir(path)
            .map_err(|error| SandboxError::Spawn(format!("listing {}: {error}", path.display())))?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                SandboxError::Spawn(format!("listing {}: {error}", path.display()))
            })?;
            hide_tree(&entry.path(), sid, deny, hidden)?;
        }
    }
    Ok(())
}

/// Grant or revoke the AppContainer SID's access to the workspace.
fn set_workspace_ace(workspace: &Path, sid: PSID, access: u32, mode: i32) -> Result<(), String> {
    let path = wide(workspace.as_os_str());
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: valid path; outputs are freed with LocalFree.
    let status = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(format!("GetNamedSecurityInfoW failed: {status}"));
    }
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: access,
        grfAccessMode: mode,
        grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT | NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid as *mut u16,
        },
    };
    let mut new_acl: *mut ACL = ptr::null_mut();
    // SAFETY: entry and old ACL are valid.
    let status = unsafe { SetEntriesInAclW(1, &entry, dacl, &mut new_acl) };
    let result = if status != 0 {
        Err(format!("SetEntriesInAclW failed: {status}"))
    } else {
        // SAFETY: new_acl was built above.
        let status = unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr() as *mut u16,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                new_acl,
                ptr::null_mut(),
            )
        };
        if status != 0 {
            Err(format!("SetNamedSecurityInfoW failed: {status}"))
        } else {
            Ok(())
        }
    };
    // SAFETY: free allocations from the security APIs.
    unsafe {
        if !new_acl.is_null() {
            LocalFree(new_acl as *mut c_void);
        }
        LocalFree(descriptor as *mut c_void);
    }
    result
}

/// Parent ends of the child's stdio pipes must be overlapped: `ChildStdin`,
/// `ChildStdout` and `ChildStderr` read and write through asynchronous APIs.
/// The child end stays synchronous and inheritable.
fn overlapped_pipe(
    read: &mut HANDLE,
    write: &mut HANDLE,
    inherit_read: bool,
) -> Result<(), SandboxError> {
    static NEXT_PIPE: AtomicU64 = AtomicU64::new(1);
    let unique = NEXT_PIPE.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let name = wide(OsStr::new(&format!(
        r"\\.\pipe\qat-sandbox-{}-{}-{}",
        std::process::id(),
        nanos,
        unique
    )));
    // The parent keeps the overlapped server end. The child gets the
    // synchronous client end.
    let (open_mode, child_access) = if inherit_read {
        (PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED, GENERIC_READ)
    } else {
        (PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED, GENERIC_WRITE)
    };
    // SAFETY: unique local pipe name; default security.
    let server = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            open_mode | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            65536,
            65536,
            0,
            ptr::null(),
        )
    };
    if server == INVALID_HANDLE_VALUE {
        return Err(last_error("CreateNamedPipeW"));
    }
    // SAFETY: server handle is open; child end is synchronous.
    let client = unsafe {
        CreateFileW(
            name.as_ptr(),
            child_access,
            0,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if client == INVALID_HANDLE_VALUE {
        // SAFETY: close the server end we created.
        unsafe { CloseHandle(server) };
        return Err(last_error("CreateFileW(pipe)"));
    }
    // inherit_read: parent writes stdin, child reads it.
    // Otherwise the child writes stdout/stderr and the parent reads it.
    let (read_end, write_end) = if inherit_read {
        (client, server)
    } else {
        (server, client)
    };
    *read = read_end;
    *write = write_end;
    let child_end = client;
    let parent_end = server;
    // SAFETY: valid handles. The child inherits only its end.
    unsafe {
        SetHandleInformation(child_end, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        SetHandleInformation(parent_end, HANDLE_FLAG_INHERIT, 0);
    }
    Ok(())
}

fn child_stdio(handle: HANDLE) -> OwnedHandle {
    // SAFETY: `handle` is an owned pipe end created for this parent process.
    unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) }
}

pub(crate) fn spawn(spec: &SpawnSpec) -> Result<(Child, ConfinementReport), SandboxError> {
    let caps = probe();
    let policy_id = spec.policy.policy_id();
    if !caps.appcontainer {
        if spec.requirement == Requirement::Required {
            return Err(SandboxError::Unavailable(
                "AppContainer profiles cannot be created for this user".into(),
            ));
        }
        return plain_spawn(spec, &policy_id);
    }

    // Unique profile per session.
    let unique = format!(
        "qat.sandbox.{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let profile_name = wide(OsStr::new(&unique));
    let display = wide(OsStr::new("QAT confined MCP server"));
    let mut sid: PSID = ptr::null_mut();
    // SAFETY: valid strings; no capabilities.
    let hr = unsafe {
        CreateAppContainerProfile(
            profile_name.as_ptr(),
            display.as_ptr(),
            display.as_ptr(),
            ptr::null(),
            0,
            &mut sid,
        )
    };
    if hr < 0 {
        return Err(SandboxError::Spawn(format!(
            "CreateAppContainerProfile failed: HRESULT {hr:#x}"
        )));
    }

    let workspace = spec.policy.workspace.clone();
    let ws_rule = spec
        .policy
        .paths
        .iter()
        .find(|rule| rule.path == workspace)
        .cloned();
    let mut access = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    if ws_rule.as_ref().map(|r| r.write).unwrap_or(false) {
        access |= FILE_GENERIC_WRITE | DELETE;
    }
    if let Err(error) = set_workspace_ace(&workspace, sid, access, GRANT_ACCESS) {
        // SAFETY: cleanup on failure.
        unsafe {
            FreeSid(sid);
            DeleteAppContainerProfile(profile_name.as_ptr());
        }
        return Err(SandboxError::Spawn(format!(
            "granting the AppContainer access to the workspace: {error}"
        )));
    }

    // The AppContainer cannot execute a binary that lives outside the
    // workspace unless that path is granted. Runtime system directories are
    // already readable by ALL APPLICATION PACKAGES.
    let mut extra_grants = Vec::new();
    if let Some(program) = crate::policy::resolve_program(&spec.program) {
        let rx = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        if program != workspace && !program.starts_with(&workspace) {
            if set_workspace_ace(&program, sid, rx, GRANT_ACCESS).is_ok() {
                extra_grants.push(program.clone());
            }
        }
        if let Some(dir) = program.parent() {
            if dir != workspace && !dir.starts_with(&workspace) {
                if set_workspace_ace(dir, sid, rx, GRANT_ACCESS).is_ok() {
                    extra_grants.push(dir.to_path_buf());
                }
            }
        }
    }

    // A workspace grant is inherited by existing children, including a QAT
    // home that lives inside the workspace. Protect each hidden DACL so that
    // inherited allow cannot return, then deny the AppContainer SID.
    let mut hidden_denies = Vec::new();
    let deny = FILE_ALL_ACCESS;
    for path in &spec.policy.hidden_paths {
        if path == &workspace || !path.exists() {
            continue;
        }
        if let Err(error) = hide_tree(path, sid, deny, &mut hidden_denies) {
            let _ = set_workspace_ace(&workspace, sid, 0, REVOKE_ACCESS);
            for granted in &extra_grants {
                let _ = set_workspace_ace(granted, sid, 0, REVOKE_ACCESS);
            }
            for hidden in &hidden_denies {
                let _ = set_workspace_ace(hidden, sid, 0, REVOKE_ACCESS);
            }
            // SAFETY: cleanup on failure.
            unsafe {
                FreeSid(sid);
                DeleteAppContainerProfile(profile_name.as_ptr());
            }
            return Err(error);
        }
    }

    match spawn_in_container(
        spec,
        sid,
        &profile_name,
        &workspace,
        &extra_grants,
        &hidden_denies,
    ) {
        Ok((child, mut report)) => {
            report.policy_id = policy_id;
            Ok((child, report))
        }
        Err(error) => {
            let _ = set_workspace_ace(&workspace, sid, 0, REVOKE_ACCESS);
            for path in &extra_grants {
                let _ = set_workspace_ace(path, sid, 0, REVOKE_ACCESS);
            }
            for path in &hidden_denies {
                let _ = set_workspace_ace(path, sid, 0, REVOKE_ACCESS);
            }
            // SAFETY: cleanup on failure.
            unsafe {
                FreeSid(sid);
                DeleteAppContainerProfile(profile_name.as_ptr());
            }
            Err(error)
        }
    }
}

fn spawn_in_container(
    spec: &SpawnSpec,
    sid: PSID,
    profile_name: &[u16],
    workspace: &Path,
    extra_grants: &[PathBuf],
    hidden_denies: &[PathBuf],
) -> Result<(Child, ConfinementReport), SandboxError> {
    // Job object.
    // SAFETY: unnamed job with default security.
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if job.is_null() {
        return Err(last_error("CreateJobObjectW"));
    }
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    if !spec.policy.allow_process_create {
        limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
    }
    // Optional kernel-enforced memory ceiling. The setting is explicit and
    // fail-closed: a malformed value refuses the spawn instead of silently
    // running without the requested limit.
    let memory_limit_mib = match std::env::var("QAT_SANDBOX_MAX_MEMORY_MB") {
        Ok(raw) if !raw.trim().is_empty() => match raw.trim().parse::<u64>() {
            Ok(mib) if mib > 0 && mib <= 1_048_576 => Some(mib),
            _ => {
                // SAFETY: closing the job we created.
                unsafe { CloseHandle(job) };
                return Err(SandboxError::Policy(format!(
                    "QAT_SANDBOX_MAX_MEMORY_MB must be a positive integer number of MiB (1..=1048576), got {raw:?}"
                )));
            }
        },
        _ => None,
    };
    if let Some(mib) = memory_limit_mib {
        let bytes = (mib * 1024 * 1024) as usize;
        limits.BasicLimitInformation.LimitFlags |=
            JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY;
        limits.ProcessMemoryLimit = bytes;
        limits.JobMemoryLimit = bytes;
    }
    // SAFETY: valid job and limits struct.
    let ok = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &limits as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        // SAFETY: closing the job we created.
        unsafe { CloseHandle(job) };
        return Err(last_error("SetInformationJobObject"));
    }

    // Pipes: child inherits its ends only.
    let (mut in_read, mut in_write) = (ptr::null_mut(), ptr::null_mut());
    let (mut out_read, mut out_write) = (ptr::null_mut(), ptr::null_mut());
    let (mut err_read, mut err_write) = (ptr::null_mut(), ptr::null_mut());
    overlapped_pipe(&mut in_read, &mut in_write, true)?;
    overlapped_pipe(&mut out_read, &mut out_write, false)?;
    overlapped_pipe(&mut err_read, &mut err_write, false)?;

    // Attribute list: security capabilities + handle list.
    let mut size = 0usize;
    // SAFETY: first call queries the size.
    unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 2, 0, &mut size) };
    let mut attribute_buffer = vec![0u8; size];
    let attributes = attribute_buffer.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
    // SAFETY: buffer of the queried size.
    if unsafe { InitializeProcThreadAttributeList(attributes, 2, 0, &mut size) } == 0 {
        return Err(last_error("InitializeProcThreadAttributeList"));
    }
    let capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: sid,
        Capabilities: ptr::null_mut::<SID_AND_ATTRIBUTES>(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    // SAFETY: capabilities lives until CreateProcessW returns.
    let ok = unsafe {
        UpdateProcThreadAttribute(
            attributes,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            &capabilities as *const _ as *const c_void,
            std::mem::size_of::<SECURITY_CAPABILITIES>(),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    if ok == 0 {
        return Err(last_error(
            "UpdateProcThreadAttribute(SECURITY_CAPABILITIES)",
        ));
    }
    let handles: [HANDLE; 3] = [in_read, out_write, err_write];
    // SAFETY: handles array lives until CreateProcessW returns.
    let ok = unsafe {
        UpdateProcThreadAttribute(
            attributes,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            handles.as_ptr() as *const c_void,
            std::mem::size_of_val(&handles),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    if ok == 0 {
        return Err(last_error("UpdateProcThreadAttribute(HANDLE_LIST)"));
    }

    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = in_read;
    startup.StartupInfo.hStdOutput = out_write;
    startup.StartupInfo.hStdError = err_write;
    startup.lpAttributeList = attributes;

    let resolved = crate::policy::resolve_program(&spec.program)
        .unwrap_or_else(|| PathBuf::from(&spec.program));
    let application = wide(resolved.as_os_str());
    let mut command_line: Vec<u16> = quote(resolved.as_os_str());
    for arg in &spec.args {
        command_line.push(b' ' as u16);
        command_line.extend(quote(arg));
    }
    command_line.push(0);
    let cwd = spec.cwd.clone().unwrap_or_else(|| workspace.to_path_buf());
    let cwd_wide = wide(cwd.as_os_str());
    let mut environment = environment_without_qat_home();

    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: all pointers reference live buffers; the child is created
    // suspended so it joins the job before running. The environment block
    // omits QAT_HOME so the child cannot locate the key directory by name.
    let ok = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_SUSPENDED
                | CREATE_NO_WINDOW
                | CREATE_UNICODE_ENVIRONMENT,
            environment.as_mut_ptr() as *mut c_void,
            cwd_wide.as_ptr(),
            &startup as *const _ as *const _,
            &mut info,
        )
    };
    // SAFETY: attribute list and child pipe ends are no longer needed by the parent.
    unsafe {
        DeleteProcThreadAttributeList(attributes);
        CloseHandle(in_read);
        CloseHandle(out_write);
        CloseHandle(err_write);
    }
    if ok == 0 {
        // SAFETY: close remaining handles.
        unsafe {
            CloseHandle(in_write);
            CloseHandle(out_read);
            CloseHandle(err_read);
            CloseHandle(job);
        }
        return Err(last_error("CreateProcessW(AppContainer)"));
    }
    // SAFETY: valid handles from CreateProcessW.
    let assigned = unsafe { AssignProcessToJobObject(job, info.hProcess) };
    if assigned == 0 {
        // SAFETY: abort the suspended child.
        unsafe {
            TerminateProcess(info.hProcess, 1);
            CloseHandle(info.hThread);
            CloseHandle(info.hProcess);
            CloseHandle(job);
        }
        return Err(last_error("AssignProcessToJobObject"));
    }
    // SAFETY: resume the main thread.
    if unsafe { ResumeThread(info.hThread) } == u32::MAX {
        // SAFETY: abort.
        unsafe {
            TerminateJobObject(job, 1);
            CloseHandle(info.hThread);
            CloseHandle(info.hProcess);
            CloseHandle(job);
        }
        return Err(last_error("ResumeThread"));
    }
    // SAFETY: thread handle no longer needed.
    unsafe { CloseHandle(info.hThread) };

    // Parent pipe ends become owned std handles. `ChildStdin` and friends do
    // not implement `FromRawHandle`; they convert from `OwnedHandle`.
    let stdin = ChildStdin::from(child_stdio(in_write));
    let stdout = ChildStdout::from(child_stdio(out_read));
    let stderr = ChildStderr::from(child_stdio(err_read));

    let sid_string = sid_to_string(sid);
    let mut notes = vec![
        "AppContainer with no capabilities: no network access (loopback included), no access to user files outside the workspace and ALL APPLICATION PACKAGES locations".to_string(),
        if spec.policy.allow_process_create {
            "job object: KILL_ON_JOB_CLOSE".to_string()
        } else {
            "job object: KILL_ON_JOB_CLOSE, ACTIVE_PROCESS=1 (the server cannot start another process)".to_string()
        },
        "denial reporting from the Windows audit log is not implemented; denials are enforced but not recorded per operation".to_string(),
    ];
    if let Some(mib) = memory_limit_mib {
        notes.push(format!(
            "job object: PROCESS_MEMORY and JOB_MEMORY limit = {mib} MiB (kernel-enforced; over-limit allocations fail or terminate the child)"
        ));
    }
    notes.extend(spec.policy.limitations.iter().cloned());
    let report = ConfinementReport {
        schema: REPORT_SCHEMA.to_string(),
        backend: Backend::WindowsAppContainerJob,
        enforced: true,
        policy_id: String::new(),
        landlock_abi: None,
        seccomp: false,
        bpf_lsm: false,
        cgroup: None,
        appcontainer_sid: Some(sid_string),
        denial_reporting: false,
        notes,
    };
    Ok((
        Child {
            process: info.hProcess,
            job,
            pid: info.dwProcessId,
            stdin: Some(stdin),
            stdout: Some(stdout),
            stderr: Some(stderr),
            profile_name: profile_name.to_vec(),
            sid,
            workspace: workspace.to_path_buf(),
            workspace_granted: true,
            extra_grants: extra_grants.to_vec(),
            hidden_denies: hidden_denies.to_vec(),
        },
        report,
    ))
}

fn sid_to_string(sid: PSID) -> String {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    let mut raw: *mut u16 = ptr::null_mut();
    // SAFETY: valid SID; raw is freed with LocalFree.
    if unsafe { ConvertSidToStringSidW(sid, &mut raw) } == 0 || raw.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: NUL-terminated string.
    unsafe {
        while *raw.add(len) != 0 {
            len += 1;
        }
    }
    // SAFETY: slice of the string.
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(raw, len) });
    // SAFETY: free the string.
    unsafe { LocalFree(raw as *mut c_void) };
    text
}

fn plain_spawn(
    _spec: &SpawnSpec,
    policy_id: &str,
) -> Result<(Child, ConfinementReport), SandboxError> {
    Err(SandboxError::Unavailable(format!(
        "unconfined Windows spawn is not offered by qat-sandbox (policy {policy_id}); use std::process when confinement is not requested"
    )))
}
