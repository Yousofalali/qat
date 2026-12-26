//! Windows same-account custody: a deny ACE for a fresh SID, plus a restricted
//! token whose restricting SID list contains that SID. `CreateRestrictedToken`
//! ignores a deny-only SID that is not already in the source token, so the
//! fresh SID is installed as a restricting SID. The proxy process keeps its
//! own token, so it can still read the home. The MCP server cannot.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Mutex;

use anyhow::{anyhow, Context, Result};

type Handle = *mut std::ffi::c_void;
type Bool = i32;
type Dword = u32;

const TOKEN_ASSIGN_PRIMARY: Dword = 0x0001;
const TOKEN_DUPLICATE: Dword = 0x0002;
const TOKEN_QUERY: Dword = 0x0008;
const TOKEN_ADJUST_DEFAULT: Dword = 0x0080;
const TOKEN_ADJUST_GROUPS: Dword = 0x0040;
const DISABLE_MAX_PRIVILEGE: Dword = 0x1;
const SE_FILE_OBJECT: Dword = 1;
const SE_KERNEL_OBJECT: Dword = 6;
const DACL_SECURITY_INFORMATION: Dword = 0x0000_0004;
const GRANT_ACCESS: i32 = 1;
const DENY_ACCESS: i32 = 3;
const REVOKE_ACCESS: i32 = 4;
const SUB_CONTAINERS_AND_OBJECTS_INHERIT: Dword = 0x3;
const TRUSTEE_IS_SID: i32 = 0;
const TRUSTEE_IS_UNKNOWN: i32 = 0;
const FILE_GENERIC_READ: Dword = 0x0012_0089;
const FILE_GENERIC_WRITE: Dword = 0x0012_0116;
const FILE_GENERIC_EXECUTE: Dword = 0x0012_00A0;
const DELETE: Dword = 0x0001_0000;
const PROCESS_VM_READ: Dword = 0x0010;
const PROCESS_VM_WRITE: Dword = 0x0020;
const PROCESS_VM_OPERATION: Dword = 0x0008;
const PROCESS_DUP_HANDLE: Dword = 0x0040;
const STARTF_USESTDHANDLES: Dword = 0x0000_0100;
const HANDLE_FLAG_INHERIT: Dword = 0x0000_0001;
const STD_INPUT_HANDLE: Dword = -10i32 as Dword;
const STD_OUTPUT_HANDLE: Dword = -11i32 as Dword;
const STD_ERROR_HANDLE: Dword = -12i32 as Dword;
const INFINITE: Dword = 0xFFFF_FFFF;
const CREATE_UNICODE_ENVIRONMENT: Dword = 0x0000_0400;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: Dword = 0x0000_2000;
const JobObjectExtendedLimitInformation: i32 = 9;

#[repr(C)]
struct SidAndAttributes {
    sid: *mut std::ffi::c_void,
    attributes: Dword,
}

#[repr(C)]
struct TrusteeW {
    multiple_trustee: *mut TrusteeW,
    multiple_trustee_operation: i32,
    trustee_form: i32,
    trustee_type: i32,
    name: *mut u16,
}

#[repr(C)]
struct ExplicitAccessW {
    permissions: Dword,
    mode: i32,
    inheritance: Dword,
    trustee: TrusteeW,
}

#[repr(C)]
struct SidIdentifierAuthority {
    value: [u8; 6],
}

#[repr(C)]
struct Acl {
    revision: u8,
    reserved: u8,
    size: u16,
    ace_count: u16,
    reserved2: u16,
}

#[repr(C)]
struct StartupInfoW {
    cb: Dword,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: Dword,
    y: Dword,
    x_size: Dword,
    y_size: Dword,
    x_count_chars: Dword,
    y_count_chars: Dword,
    fill_attribute: Dword,
    flags: Dword,
    show_window: u16,
    reserved2: u16,
    reserved3: *mut u8,
    std_input: Handle,
    std_output: Handle,
    std_error: Handle,
}

#[repr(C)]
struct ProcessInformation {
    process: Handle,
    thread: Handle,
    process_id: Dword,
    thread_id: Dword,
}

#[repr(C)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: Dword,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: Dword,
    affinity: usize,
    priority_class: Dword,
    scheduling_class: Dword,
}

#[repr(C)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
struct JobObjectExtendedLimitInformationStruct {
    basic: JobObjectBasicLimitInformation,
    io: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[repr(C)]
struct ByHandleFileInformation {
    file_attributes: Dword,
    creation_time: [Dword; 2],
    last_access_time: [Dword; 2],
    last_write_time: [Dword; 2],
    volume_serial_number: Dword,
    file_size_high: Dword,
    file_size_low: Dword,
    number_of_links: Dword,
    file_index_high: Dword,
    file_index_low: Dword,
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: Handle, access: Dword, token: *mut Handle) -> Bool;
    fn CreateRestrictedToken(
        existing: Handle,
        flags: Dword,
        disable_sid_count: Dword,
        sids_to_disable: *const SidAndAttributes,
        delete_privilege_count: Dword,
        privileges_to_delete: *const std::ffi::c_void,
        restricted_sid_count: Dword,
        sids_to_restrict: *const SidAndAttributes,
        new_token: *mut Handle,
    ) -> Bool;
    fn ConvertStringSidToSidW(sid: *const u16, out: *mut *mut std::ffi::c_void) -> Bool;
    fn ConvertSidToStringSidW(sid: *const std::ffi::c_void, out: *mut *mut u16) -> Bool;
    fn AllocateAndInitializeSid(
        authority: *const SidIdentifierAuthority,
        count: u8,
        a0: Dword,
        a1: Dword,
        a2: Dword,
        a3: Dword,
        a4: Dword,
        a5: Dword,
        a6: Dword,
        a7: Dword,
        sid: *mut *mut std::ffi::c_void,
    ) -> Bool;
    fn FreeSid(sid: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    fn GetNamedSecurityInfoW(
        name: *const u16,
        object_type: Dword,
        info: Dword,
        owner: *mut *mut std::ffi::c_void,
        group: *mut *mut std::ffi::c_void,
        dacl: *mut *mut Acl,
        sacl: *mut *mut Acl,
        descriptor: *mut *mut std::ffi::c_void,
    ) -> Dword;
    fn SetEntriesInAclW(
        count: Dword,
        entries: *const ExplicitAccessW,
        old: *const Acl,
        new: *mut *mut Acl,
    ) -> Dword;
    fn SetNamedSecurityInfoW(
        name: *mut u16,
        object_type: Dword,
        info: Dword,
        owner: *mut std::ffi::c_void,
        group: *mut std::ffi::c_void,
        dacl: *mut Acl,
        sacl: *mut Acl,
    ) -> Dword;
    fn SetSecurityInfo(
        handle: Handle,
        object_type: Dword,
        info: Dword,
        owner: *mut std::ffi::c_void,
        group: *mut std::ffi::c_void,
        dacl: *mut Acl,
        sacl: *mut Acl,
    ) -> Dword;
    fn GetSecurityInfo(
        handle: Handle,
        object_type: Dword,
        info: Dword,
        owner: *mut *mut std::ffi::c_void,
        group: *mut *mut std::ffi::c_void,
        dacl: *mut *mut Acl,
        sacl: *mut *mut Acl,
        descriptor: *mut *mut std::ffi::c_void,
    ) -> Dword;
    fn CreateProcessAsUserW(
        token: Handle,
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *mut std::ffi::c_void,
        thread_attributes: *mut std::ffi::c_void,
        inherit_handles: Bool,
        flags: Dword,
        environment: *mut std::ffi::c_void,
        current_directory: *const u16,
        startup: *mut StartupInfoW,
        info: *mut ProcessInformation,
    ) -> Bool;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn CloseHandle(handle: Handle) -> Bool;
    fn LocalFree(mem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    fn GetLastError() -> Dword;
    fn GetStdHandle(which: Dword) -> Handle;
    fn SetHandleInformation(handle: Handle, mask: Dword, flags: Dword) -> Bool;
    fn WaitForSingleObject(handle: Handle, millis: Dword) -> Dword;
    fn GetExitCodeProcess(process: Handle, code: *mut Dword) -> Bool;
    fn CreateJobObjectW(attrs: *mut std::ffi::c_void, name: *const u16) -> Handle;
    fn SetInformationJobObject(
        job: Handle,
        class: i32,
        info: *mut std::ffi::c_void,
        len: Dword,
    ) -> Bool;
    fn AssignProcessToJobObject(job: Handle, process: Handle) -> Bool;
    fn CreateFileW(
        name: *const u16,
        access: Dword,
        share: Dword,
        security: *mut std::ffi::c_void,
        disposition: Dword,
        flags: Dword,
        template: Handle,
    ) -> Handle;
    fn GetFileInformationByHandle(file: Handle, info: *mut ByHandleFileInformation) -> Bool;
}

static RESTRICTED_TOKEN: Mutex<Option<isize>> = Mutex::new(None);
static CUSTODY_SID: Mutex<Option<String>> = Mutex::new(None);
static DENY_PATHS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
static GRANTED_PATHS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
static SELF_GUARD: Mutex<Option<ProxyDenyGuard>> = Mutex::new(None);

pub struct ProxyDenyGuard {
    paths: Vec<PathBuf>,
    sid: String,
    sid_ptr: *mut std::ffi::c_void,
}

unsafe impl Send for ProxyDenyGuard {}

impl ProxyDenyGuard {
    pub fn install(paths: &[PathBuf]) -> Result<Self> {
        let sid_ptr = fresh_sid()?;
        let sid = sid_to_string(sid_ptr)?;
        let mut denied: Vec<PathBuf> = Vec::new();
        for path in paths {
            if !path.exists() {
                continue;
            }
            if let Err(error) = deny_tree(path, sid_ptr) {
                for done in &denied {
                    let _ = revoke_tree(done, sid_ptr);
                }
                unsafe {
                    FreeSid(sid_ptr);
                }
                return Err(error);
            }
            denied.push(path.clone());
        }
        if let Err(error) = deny_parent_memory(sid_ptr) {
            for done in &denied {
                let _ = revoke_tree(done, sid_ptr);
            }
            unsafe {
                FreeSid(sid_ptr);
            }
            return Err(error);
        }
        Ok(Self {
            paths: denied,
            sid,
            sid_ptr,
        })
    }

    pub fn sid(&self) -> &str {
        &self.sid
    }
}

impl Drop for ProxyDenyGuard {
    fn drop(&mut self) {
        for path in &self.paths {
            revoke_tree_best_effort(path, self.sid_ptr);
        }
        unsafe {
            FreeSid(self.sid_ptr);
        }
    }
}

pub fn restrict(deny: &[PathBuf]) -> Result<()> {
    *DENY_PATHS.lock().expect("custody deny lock") = deny.to_vec();
    let sid = match std::env::var("QAT_CUSTODY_SID") {
        Ok(sid) => sid,
        Err(_) => {
            let guard = ProxyDenyGuard::install(deny)?;
            let sid = guard.sid.clone();
            *SELF_GUARD.lock().expect("custody guard lock") = Some(guard);
            sid
        }
    };
    let sid_ptr = parse_sid(&sid)?;
    let token = match restricted_token(sid_ptr) {
        Ok(token) => token,
        Err(error) => {
            unsafe {
                LocalFree(sid_ptr);
            }
            return Err(error);
        }
    };
    unsafe {
        LocalFree(sid_ptr);
    }
    *CUSTODY_SID.lock().expect("custody sid lock") = Some(sid);
    *RESTRICTED_TOKEN.lock().expect("custody token lock") = Some(token as isize);
    Ok(())
}

pub fn spawn_restricted(command: &[String]) -> Result<()> {
    grant_launch_paths(command)?;
    reapply_denies()?;
    let token = RESTRICTED_TOKEN
        .lock()
        .expect("custody token lock")
        .take()
        .ok_or_else(|| anyhow!("custody token was not created"))? as Handle;
    let mut command_line = to_wide(OsStr::new(&windows_command_line(command)));
    let mut startup = unsafe { std::mem::zeroed::<StartupInfoW>() };
    startup.cb = std::mem::size_of::<StartupInfoW>() as Dword;
    startup.flags = STARTF_USESTDHANDLES;
    startup.std_input = inherit_std(STD_INPUT_HANDLE)?;
    startup.std_output = inherit_std(STD_OUTPUT_HANDLE)?;
    startup.std_error = inherit_std(STD_ERROR_HANDLE)?;
    let mut info = unsafe { std::mem::zeroed::<ProcessInformation>() };
    let job = create_kill_job()?;
    let ok = unsafe {
        CreateProcessAsUserW(
            token,
            ptr::null(),
            command_line.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            1,
            CREATE_UNICODE_ENVIRONMENT,
            ptr::null_mut(),
            ptr::null(),
            &mut startup,
            &mut info,
        )
    };
    unsafe {
        CloseHandle(token);
    }
    if ok == 0 {
        unsafe {
            CloseHandle(job);
        }
        revoke_grants();
        drop_self_guard();
        return Err(anyhow!(
            "starting the MCP server under the custody token failed: {}",
            unsafe { GetLastError() }
        ));
    }
    unsafe {
        AssignProcessToJobObject(job, info.process);
        CloseHandle(info.thread);
        WaitForSingleObject(info.process, INFINITE);
    }
    let mut code = 1;
    unsafe {
        GetExitCodeProcess(info.process, &mut code);
        CloseHandle(info.process);
        CloseHandle(job);
    }
    revoke_grants();
    drop_self_guard();
    std::process::exit(code as i32);
}

pub fn link_count(path: &Path) -> Result<u64> {
    let wide = to_wide(path.as_os_str());
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            0x0000_0001 | 0x0000_0002 | 0x0000_0004,
            ptr::null_mut(),
            3,
            0x0200_0000,
            ptr::null_mut(),
        )
    };
    if handle as isize == -1 {
        return Err(anyhow!(
            "opening {} to count links failed: {}",
            path.display(),
            unsafe { GetLastError() }
        ));
    }
    let mut info = unsafe { std::mem::zeroed::<ByHandleFileInformation>() };
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        return Err(anyhow!("reading link count for {} failed", path.display()));
    }
    Ok(u64::from(info.number_of_links))
}

fn inherit_std(which: Dword) -> Result<Handle> {
    let handle = unsafe { GetStdHandle(which) };
    if handle.is_null() || handle as isize == -1 {
        return Err(anyhow!("standard handle {which} is missing"));
    }
    let ok = unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
    if ok == 0 {
        return Err(anyhow!("making standard handle inheritable failed"));
    }
    Ok(handle)
}

fn create_kill_job() -> Result<Handle> {
    let job = unsafe { CreateJobObjectW(ptr::null_mut(), ptr::null()) };
    if job.is_null() {
        return Err(anyhow!("creating custody job object failed"));
    }
    let mut info = unsafe { std::mem::zeroed::<JobObjectExtendedLimitInformationStruct>() };
    info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let ok = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &mut info as *mut _ as *mut std::ffi::c_void,
            std::mem::size_of::<JobObjectExtendedLimitInformationStruct>() as Dword,
        )
    };
    if ok == 0 {
        unsafe {
            CloseHandle(job);
        }
        return Err(anyhow!("setting custody job limits failed"));
    }
    Ok(job)
}

fn fresh_sid() -> Result<*mut std::ffi::c_void> {
    let authority = SidIdentifierAuthority {
        value: [0, 0, 0, 0, 0, 5],
    };
    let mut sid = ptr::null_mut();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() ^ (d.as_secs() as u32))
        .unwrap_or(1);
    let pid = std::process::id();
    let ok = unsafe {
        AllocateAndInitializeSid(
            &authority,
            4,
            21,
            0x5141_5400,
            pid,
            nonce,
            0,
            0,
            0,
            0,
            &mut sid,
        )
    };
    if ok == 0 {
        return Err(anyhow!("allocating custody SID failed"));
    }
    Ok(sid)
}

fn sid_to_string(sid: *mut std::ffi::c_void) -> Result<String> {
    let mut wide = ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut wide) };
    if ok == 0 {
        return Err(anyhow!("formatting custody SID failed"));
    }
    let text = wide_to_string(wide);
    unsafe {
        LocalFree(wide as *mut _);
    }
    Ok(text)
}

fn parse_sid(text: &str) -> Result<*mut std::ffi::c_void> {
    let wide = to_wide(OsStr::new(text));
    let mut sid = ptr::null_mut();
    let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) };
    if ok == 0 {
        return Err(anyhow!("parsing custody SID failed"));
    }
    Ok(sid)
}

fn deny_mask() -> Dword {
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE
}

fn grant_mask() -> Dword {
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE
}

fn deny_tree(path: &Path, sid: *mut std::ffi::c_void) -> Result<()> {
    apply_tree(path, sid, DENY_ACCESS, deny_mask())
}

fn revoke_tree(path: &Path, sid: *mut std::ffi::c_void) -> Result<()> {
    apply_tree(path, sid, REVOKE_ACCESS, 0)
}

fn revoke_tree_best_effort(path: &Path, sid: *mut std::ffi::c_void) {
    if !path.exists() {
        return;
    }
    let _ = add_ace(path, sid, REVOKE_ACCESS, 0, 0);
    if path.is_dir() {
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                revoke_tree_best_effort(&entry.path(), sid);
            }
        }
    }
}

fn apply_tree(
    path: &Path,
    sid: *mut std::ffi::c_void,
    mode: i32,
    permissions: Dword,
) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let inheritance = if path.is_dir() {
        SUB_CONTAINERS_AND_OBJECTS_INHERIT
    } else {
        0
    };
    add_ace(path, sid, mode, permissions, inheritance)?;
    if path.is_dir() {
        let entries = std::fs::read_dir(path)
            .with_context(|| format!("listing custody path {}", path.display()))?;
        for entry in entries {
            let entry =
                entry.with_context(|| format!("listing custody path {}", path.display()))?;
            apply_tree(&entry.path(), sid, mode, permissions)?;
        }
    }
    Ok(())
}

fn grant_launch_paths(command: &[String]) -> Result<()> {
    let sid = CUSTODY_SID
        .lock()
        .expect("custody sid lock")
        .clone()
        .ok_or_else(|| anyhow!("custody SID was not recorded"))?;
    let sid_ptr = parse_sid(&sid)?;
    let mut granted: Vec<PathBuf> = Vec::new();
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Some(program) = command.first() {
        let program = PathBuf::from(program);
        paths.push(program.clone());
        if let Some(parent) = program.parent() {
            if !parent.as_os_str().is_empty() {
                paths.push(parent.to_path_buf());
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        paths.push(cwd);
    }
    paths.push(std::env::temp_dir());
    let result = (|| {
        for path in paths {
            if !path.exists() {
                continue;
            }
            let inheritance = if path.is_dir() {
                SUB_CONTAINERS_AND_OBJECTS_INHERIT
            } else {
                0
            };
            add_ace(&path, sid_ptr, GRANT_ACCESS, grant_mask(), inheritance)?;
            granted.push(path);
        }
        Ok(())
    })();
    if result.is_err() {
        for path in &granted {
            let _ = add_ace(path, sid_ptr, REVOKE_ACCESS, 0, 0);
        }
        granted.clear();
    }
    unsafe {
        LocalFree(sid_ptr);
    }
    *GRANTED_PATHS.lock().expect("custody grant lock") = granted;
    result
}

fn reapply_denies() -> Result<()> {
    let sid = CUSTODY_SID
        .lock()
        .expect("custody sid lock")
        .clone()
        .ok_or_else(|| anyhow!("custody SID was not recorded"))?;
    let sid_ptr = parse_sid(&sid)?;
    let paths = DENY_PATHS.lock().expect("custody deny lock").clone();
    let result = (|| {
        for path in paths {
            if path.exists() {
                deny_tree(&path, sid_ptr)?;
            }
        }
        Ok(())
    })();
    unsafe {
        LocalFree(sid_ptr);
    }
    result
}

fn revoke_grants() {
    let sid = CUSTODY_SID.lock().expect("custody sid lock").clone();
    let Some(sid) = sid else {
        return;
    };
    let Ok(sid_ptr) = parse_sid(&sid) else {
        return;
    };
    let granted = std::mem::take(&mut *GRANTED_PATHS.lock().expect("custody grant lock"));
    for path in granted {
        let _ = add_ace(&path, sid_ptr, REVOKE_ACCESS, 0, 0);
    }
    unsafe {
        LocalFree(sid_ptr);
    }
}

fn drop_self_guard() {
    let _ = SELF_GUARD.lock().expect("custody guard lock").take();
}

fn add_ace(
    home: &Path,
    sid: *mut std::ffi::c_void,
    mode: i32,
    permissions: Dword,
    inheritance: Dword,
) -> Result<()> {
    let mut name = to_wide(home.as_os_str());
    let mut dacl = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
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
        return Err(anyhow!("reading QAT home DACL failed: {status}"));
    }
    let entry = ExplicitAccessW {
        permissions,
        mode,
        inheritance,
        trustee: TrusteeW {
            multiple_trustee: ptr::null_mut(),
            multiple_trustee_operation: 0,
            trustee_form: TRUSTEE_IS_SID,
            trustee_type: TRUSTEE_IS_UNKNOWN,
            name: sid as *mut u16,
        },
    };
    let mut new_dacl = ptr::null_mut();
    let status = unsafe { SetEntriesInAclW(1, &entry, dacl, &mut new_dacl) };
    if status != 0 {
        unsafe {
            LocalFree(descriptor);
        }
        return Err(anyhow!("building custody ACL failed: {status}"));
    }
    let status = unsafe {
        SetNamedSecurityInfoW(
            name.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_dacl,
            ptr::null_mut(),
        )
    };
    unsafe {
        LocalFree(new_dacl as *mut _);
        LocalFree(descriptor);
    }
    if status != 0 {
        return Err(anyhow!("writing QAT home ACL failed: {status}"));
    }
    Ok(())
}

fn deny_parent_memory(sid: *mut std::ffi::c_void) -> Result<()> {
    let process = unsafe { GetCurrentProcess() };
    let mut dacl = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(anyhow!("reading proxy process DACL failed: {status}"));
    }
    let entry = ExplicitAccessW {
        permissions: PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_DUP_HANDLE,
        mode: DENY_ACCESS,
        inheritance: 0,
        trustee: TrusteeW {
            multiple_trustee: ptr::null_mut(),
            multiple_trustee_operation: 0,
            trustee_form: TRUSTEE_IS_SID,
            trustee_type: TRUSTEE_IS_UNKNOWN,
            name: sid as *mut u16,
        },
    };
    let mut new_dacl = ptr::null_mut();
    let status = unsafe { SetEntriesInAclW(1, &entry, dacl, &mut new_dacl) };
    if status != 0 {
        unsafe {
            LocalFree(descriptor);
        }
        return Err(anyhow!("building proxy memory deny ACL failed: {status}"));
    }
    let status = unsafe {
        SetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_dacl,
            ptr::null_mut(),
        )
    };
    unsafe {
        LocalFree(new_dacl as *mut _);
        LocalFree(descriptor);
    }
    if status != 0 {
        return Err(anyhow!("writing proxy memory deny ACE failed: {status}"));
    }
    Ok(())
}

fn restricted_token(sid: *mut std::ffi::c_void) -> Result<Handle> {
    let mut token = ptr::null_mut();
    let ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ASSIGN_PRIMARY
                | TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_GROUPS,
            &mut token,
        )
    };
    if ok == 0 {
        return Err(anyhow!("OpenProcessToken failed: {}", unsafe {
            GetLastError()
        }));
    }
    // A fresh SID is not in the source token. CreateRestrictedToken ignores
    // such a SID in SidsToDisable, so the deny ACE would never match. A
    // restricting SID is kept even when it was absent from the source token.
    // The well-known SIDs let the child load system images that already grant
    // them. The home deny ACE for the fresh SID still fails the restricted
    // check.
    let mut restricting_ptrs = vec![sid];
    for text in ["S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-32-544"] {
        match parse_sid(text) {
            Ok(parsed) => restricting_ptrs.push(parsed),
            Err(error) => {
                unsafe {
                    CloseHandle(token);
                }
                for extra in restricting_ptrs.iter().skip(1) {
                    unsafe {
                        LocalFree(*extra);
                    }
                }
                return Err(error);
            }
        }
    }
    let restricting: Vec<SidAndAttributes> = restricting_ptrs
        .iter()
        .map(|ptr| SidAndAttributes {
            sid: *ptr,
            attributes: 0,
        })
        .collect();
    let mut restricted = ptr::null_mut();
    let ok = unsafe {
        CreateRestrictedToken(
            token,
            DISABLE_MAX_PRIVILEGE,
            0,
            ptr::null(),
            0,
            ptr::null(),
            restricting.len() as Dword,
            restricting.as_ptr(),
            &mut restricted,
        )
    };
    unsafe {
        CloseHandle(token);
    }
    for extra in restricting_ptrs.iter().skip(1) {
        unsafe {
            LocalFree(*extra);
        }
    }
    if ok == 0 {
        return Err(anyhow!("CreateRestrictedToken failed: {}", unsafe {
            GetLastError()
        }));
    }
    Ok(restricted)
}

fn windows_command_line(command: &[String]) -> String {
    command
        .iter()
        .map(|arg| quote_windows_arg(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| b == b' ' || b == b'\t' || b == b'"') {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut slashes = 0;
    for ch in arg.chars() {
        match ch {
            '\\' => slashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(slashes));
                slashes = 0;
                out.push(ch);
            }
        }
    }
    out.push_str(&"\\".repeat(slashes * 2));
    out.push('"');
    out
}

fn to_wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

fn wide_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

// Keep the import used so a missing home path still reports context.
#[allow(dead_code)]
fn _context_marker(path: &Path) -> Result<()> {
    std::fs::metadata(path).with_context(|| format!("custody path {}", path.display()))?;
    Ok(())
}
