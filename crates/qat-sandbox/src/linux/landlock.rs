//! Landlock ruleset construction and enforcement.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

use crate::policy::{PathRule, SandboxPolicy};
use crate::SandboxError;

// Access rights by ABI (uapi/linux/landlock.h).
const FS_EXECUTE: u64 = 1 << 0;
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_CHAR: u64 = 1 << 6;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_MAKE_SOCK: u64 = 1 << 9;
const FS_MAKE_FIFO: u64 = 1 << 10;
const FS_MAKE_BLOCK: u64 = 1 << 11;
const FS_MAKE_SYM: u64 = 1 << 12;
const FS_REFER: u64 = 1 << 13;
const FS_TRUNCATE: u64 = 1 << 14;
const FS_IOCTL_DEV: u64 = 1 << 15;
const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;

const RULE_PATH_BENEATH: libc::c_int = 1;
const RULE_NET_PORT: libc::c_int = 2;
const CREATE_RULESET_VERSION: u32 = 1;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct NetPortAttr {
    allowed_access: u64,
    port: u64,
}

/// Landlock ABI of the running kernel, or `None` when Landlock is absent or
/// disabled.
pub fn abi() -> Option<i32> {
    // SAFETY: the VERSION query takes a null attr and zero size.
    let result = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            CREATE_RULESET_VERSION,
        )
    };
    if result < 0 {
        None
    } else {
        Some(result as i32)
    }
}

fn fs_handled(abi: i32) -> u64 {
    let mut bits = FS_EXECUTE
        | FS_WRITE_FILE
        | FS_READ_FILE
        | FS_READ_DIR
        | FS_REMOVE_DIR
        | FS_REMOVE_FILE
        | FS_MAKE_CHAR
        | FS_MAKE_DIR
        | FS_MAKE_REG
        | FS_MAKE_SOCK
        | FS_MAKE_FIFO
        | FS_MAKE_BLOCK
        | FS_MAKE_SYM;
    if abi >= 2 {
        bits |= FS_REFER;
    }
    if abi >= 3 {
        bits |= FS_TRUNCATE;
    }
    if abi >= 5 {
        bits |= FS_IOCTL_DEV;
    }
    bits
}

fn rights_for(rule: &PathRule, handled: u64, is_dir: bool) -> u64 {
    let mut bits = 0;
    if rule.read {
        bits |= FS_READ_FILE;
        if is_dir {
            bits |= FS_READ_DIR;
        }
    }
    if rule.execute && is_dir {
        bits |= FS_EXECUTE;
    }
    if rule.execute && !is_dir {
        bits |= FS_READ_FILE;
    }
    if rule.write {
        bits |= FS_WRITE_FILE | FS_TRUNCATE;
        if is_dir {
            bits |= FS_REMOVE_DIR
                | FS_REMOVE_FILE
                | FS_MAKE_DIR
                | FS_MAKE_REG
                | FS_MAKE_SYM
                | FS_MAKE_SOCK
                | FS_MAKE_FIFO
                | FS_REFER;
        }
    }
    bits & handled
}

/// A built ruleset. The fd is owned by the parent; the child inherits a copy
/// across fork and calls `landlock_restrict_self`.
#[derive(Debug)]
pub struct Ruleset {
    fd: std::sync::Arc<OwnedFd>,
}

impl Clone for Ruleset {
    fn clone(&self) -> Self {
        Self {
            fd: std::sync::Arc::clone(&self.fd),
        }
    }
}

impl Ruleset {
    /// Build the ruleset for `policy` against Landlock ABI `abi`.
    pub fn build(policy: &SandboxPolicy, abi: i32) -> Result<Self, SandboxError> {
        let handled_fs = fs_handled(abi);
        let handled_net = if abi >= 4 {
            NET_BIND_TCP | NET_CONNECT_TCP
        } else {
            0
        };
        let attr = RulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
            scoped: 0,
        };
        let size = if abi >= 4 {
            std::mem::size_of::<RulesetAttr>()
        } else {
            std::mem::size_of::<u64>()
        };
        // SAFETY: attr is a valid ruleset attribute of `size` bytes.
        let raw = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const RulesetAttr,
                size,
                0u32,
            )
        };
        if raw < 0 {
            return Err(SandboxError::Unavailable(format!(
                "landlock_create_ruleset: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: the syscall returned a fresh fd.
        let fd = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };

        for rule in landlock_rules(policy) {
            add_path_rule(fd.as_raw_fd(), &rule, handled_fs)?;
        }
        for path in list_only_dirs(policy) {
            add_list_rule(fd.as_raw_fd(), &path, handled_fs)?;
        }

        if handled_net != 0 {
            // Loopback grants allow every TCP port; the privileged backend
            // narrows destinations by address. Without any TCP grant, no port
            // rule is added and every bind/connect is denied.
            if policy.loopback_tcp {
                for port in 1..=u16::MAX {
                    add_port_rule(fd.as_raw_fd(), port, handled_net)?;
                }
            } else {
                for port in policy.allowed_connect_ports() {
                    add_port_rule(fd.as_raw_fd(), port, handled_net)?;
                }
            }
        }

        Ok(Self {
            fd: std::sync::Arc::new(fd),
        })
    }

    /// Allow this process to read its own `/proc/<pid>` tree. Must run in the
    /// child before [`restrict_self_raw`](Self::restrict_self_raw): `/proc/self`
    /// in the parent resolves to the parent pid.
    /// Async-signal-safe.
    pub fn allow_own_proc_raw(&self) -> io::Result<()> {
        let pid = unsafe { libc::getpid() };
        let mut path = [0u8; 32];
        let prefix = b"/proc/";
        path[..prefix.len()].copy_from_slice(prefix);
        let mut n = pid as u32;
        let mut digits = [0u8; 10];
        let mut len = 0usize;
        if n == 0 {
            digits[0] = b'0';
            len = 1;
        } else {
            while n > 0 {
                digits[len] = b'0' + (n % 10) as u8;
                n /= 10;
                len += 1;
            }
        }
        for i in 0..len {
            path[prefix.len() + i] = digits[len - 1 - i];
        }
        let end = prefix.len() + len;
        path[end] = 0;
        // SAFETY: path is a NUL-terminated stack buffer.
        let parent = unsafe {
            libc::open(
                path.as_ptr() as *const libc::c_char,
                libc::O_PATH | libc::O_CLOEXEC,
            )
        };
        if parent < 0 {
            return Err(io::Error::last_os_error());
        }
        let allowed = FS_READ_FILE | FS_READ_DIR;
        let attr = PathBeneathAttr {
            allowed_access: allowed,
            parent_fd: parent,
        };
        // SAFETY: attr is valid; ruleset fd is still open and not yet restricted.
        let result = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.fd.as_raw_fd(),
                RULE_PATH_BENEATH,
                &attr as *const PathBeneathAttr,
                0u32,
            )
        };
        unsafe { libc::close(parent) };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Apply the ruleset to the calling thread. Async-signal-safe.
    pub fn restrict_self_raw(&self) -> io::Result<()> {
        // SAFETY: valid ruleset fd; flags 0.
        let result =
            unsafe { libc::syscall(libc::SYS_landlock_restrict_self, self.fd.as_raw_fd(), 0u32) };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Drop grants that cover a hidden path, and replace a granted ancestor with
/// its children except the hidden subtree.
fn landlock_rules(policy: &SandboxPolicy) -> Vec<PathRule> {
    let mut out = Vec::new();
    for rule in &policy.paths {
        if crate::policy::path_is_hidden(&rule.path, &policy.hidden_paths) {
            continue;
        }
        if policy
            .hidden_paths
            .iter()
            .any(|hidden| hidden.starts_with(&rule.path) && hidden != &rule.path)
        {
            expand_around_hidden(rule, &policy.hidden_paths, &mut out);
        } else {
            out.push(rule.clone());
        }
    }
    out
}

fn list_only_dirs(policy: &SandboxPolicy) -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    for rule in &policy.paths {
        if policy
            .hidden_paths
            .iter()
            .any(|hidden| hidden.starts_with(&rule.path) && hidden != &rule.path)
        {
            dirs.push(rule.path.clone());
        }
    }
    dirs
}

fn expand_around_hidden(rule: &PathRule, hidden: &[std::path::PathBuf], out: &mut Vec<PathRule>) {
    let entries = match std::fs::read_dir(&rule.path) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let canonical = std::fs::canonicalize(&path).unwrap_or(path);
        if crate::policy::path_is_hidden(&canonical, hidden) {
            continue;
        }
        if hidden
            .iter()
            .any(|root| root.starts_with(&canonical) && root != &canonical)
        {
            let nested = PathRule {
                path: canonical,
                read: rule.read,
                write: rule.write,
                execute: rule.execute,
            };
            expand_around_hidden(&nested, hidden, out);
        } else {
            out.push(PathRule {
                path: canonical,
                read: rule.read,
                write: rule.write,
                execute: rule.execute,
            });
        }
    }
}

fn add_list_rule(ruleset: RawFd, path: &Path, handled: u64) -> Result<(), SandboxError> {
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() => {}
        _ => return Ok(()),
    }
    let allowed = FS_READ_DIR & handled;
    if allowed == 0 {
        return Ok(());
    }
    add_raw_path_rule(ruleset, path, allowed)
}

fn add_raw_path_rule(ruleset: RawFd, path: &Path, allowed: u64) -> Result<(), SandboxError> {
    let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| SandboxError::Policy(format!("path {} contains NUL", path.display())))?;
    // SAFETY: valid C string; O_PATH fd used only as a Landlock parent.
    let parent = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if parent < 0 {
        return Err(SandboxError::Io(io::Error::last_os_error()));
    }
    let attr = PathBeneathAttr {
        allowed_access: allowed,
        parent_fd: parent,
    };
    // SAFETY: attr is a valid path_beneath attribute.
    let result = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset,
            RULE_PATH_BENEATH,
            &attr as *const PathBeneathAttr,
            0u32,
        )
    };
    unsafe { libc::close(parent) };
    if result != 0 {
        return Err(SandboxError::Unavailable(format!(
            "landlock_add_rule {}: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn add_path_rule(ruleset: RawFd, rule: &PathRule, handled: u64) -> Result<(), SandboxError> {
    let path: &Path = &rule.path;
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        // A runtime path that does not exist on this host grants nothing.
        Err(_) => return Ok(()),
    };
    let allowed = rights_for(rule, handled, metadata.is_dir());
    if allowed == 0 {
        return Ok(());
    }
    let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| SandboxError::Policy(format!("path {} contains NUL", path.display())))?;
    // SAFETY: valid C string; O_PATH fd used only as a Landlock parent.
    let parent = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if parent < 0 {
        return Err(SandboxError::Io(io::Error::last_os_error()));
    }
    let attr = PathBeneathAttr {
        allowed_access: allowed,
        parent_fd: parent,
    };
    // SAFETY: attr is a valid path_beneath attribute.
    let result = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset,
            RULE_PATH_BENEATH,
            &attr as *const PathBeneathAttr,
            0u32,
        )
    };
    // SAFETY: parent was opened above.
    unsafe { libc::close(parent) };
    if result != 0 {
        return Err(SandboxError::Unavailable(format!(
            "landlock_add_rule {}: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn add_port_rule(ruleset: RawFd, port: u16, access: u64) -> Result<(), SandboxError> {
    let attr = NetPortAttr {
        allowed_access: access,
        port: u64::from(port),
    };
    // SAFETY: attr is a valid net_port attribute.
    let result = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset,
            RULE_NET_PORT,
            &attr as *const NetPortAttr,
            0u32,
        )
    };
    if result != 0 {
        return Err(SandboxError::Unavailable(format!(
            "landlock_add_rule port {port}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}
