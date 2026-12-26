//! Same-account key custody for the MCP server spawned by `qat proxy`.
//!
//! File mode `0600` does not stop a process running as the same OS account.
//! The proxy therefore starts the server through `qat custody-exec`, which
//! hides the QAT home and the proxy's memory from that server before the
//! server image runs. If that restriction cannot be applied, the server is
//! not started.
//!
//! This binds the spawned server. It does not bind a different process the
//! agent starts itself, and it is not a general sandbox: the server keeps
//! every filesystem right outside the denied paths.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, Context, Result};
use clap::Args;

/// Arguments for the hidden `qat custody-exec` launcher.
#[derive(Debug, Args)]
pub struct CustodyExecArgs {
    /// Directory the launched command must not open.
    #[arg(long = "deny", value_name = "DIR", required = true)]
    pub deny: Vec<PathBuf>,
    /// MCP server command and arguments.
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

/// Entry point for `qat custody-exec`.
pub fn run_custody_exec(args: &CustodyExecArgs) -> Result<()> {
    exec_restricted(&args.deny, &args.command)
}

/// Apply the child restriction, then replace this process with `command`.
///
/// On success this function does not return. The restriction is inherited
/// across `exec` on Unix and by the process created on Windows.
pub fn exec_restricted(deny: &[PathBuf], command: &[String]) -> Result<()> {
    if command.is_empty() {
        return Err(anyhow!("custody-exec requires a command"));
    }
    let deny = canonical_deny_list(deny)?;
    if deny.is_empty() {
        return Err(anyhow!("custody-exec requires at least one --deny path"));
    }
    restrict_current_process(&deny)?;
    #[cfg(windows)]
    {
        return windows::spawn_restricted(command);
    }
    #[cfg(not(windows))]
    exec_command(command)
}

/// Paths the spawned server must not open. Missing paths are kept so a key
/// directory created later is still covered when the OS check uses the name.
pub fn canonical_deny_list(deny: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for path in deny {
        let resolved = if path.exists() {
            std::fs::canonicalize(path)
                .with_context(|| format!("resolving custody deny path {}", path.display()))?
        } else if let Some(parent) = path.parent() {
            let parent = if parent.as_os_str().is_empty() {
                std::env::current_dir().context("resolving custody deny parent")?
            } else if parent.exists() {
                std::fs::canonicalize(parent).with_context(|| {
                    format!("resolving custody deny parent {}", parent.display())
                })?
            } else {
                parent.to_path_buf()
            };
            parent.join(path.file_name().unwrap_or_default())
        } else {
            path.clone()
        };
        if !out.iter().any(|seen| seen == &resolved) {
            out.push(resolved);
        }
    }
    Ok(out)
}

/// Directories and compatibility key files the spawned server must not open.
///
/// The ledger key normally lives in `<home>/keys`. An existing key at the
/// sibling compatibility location `<home>/../keys` is also adopted, and that
/// directory sits outside `--home`.
pub fn custody_deny_paths(home: &Path) -> Vec<PathBuf> {
    let mut paths = vec![home.to_path_buf()];
    if let Some(parent) = home.parent() {
        let sibling_keys = parent.join("keys");
        if sibling_keys.exists() && sibling_keys != home.join("keys") {
            paths.push(sibling_keys);
        }
    }
    paths
}

/// Refuse to record a session when a signing key has another directory entry.
/// A hard link outside the denied home would otherwise stay readable.
pub fn refuse_extra_key_links(home: &Path) -> Result<()> {
    let mut dirs = vec![home.join("keys")];
    if let Some(parent) = home.parent() {
        dirs.push(parent.join("keys"));
    }
    for dir in dirs {
        for name in ["ledger.ed25519", "scope.ed25519", "rsi-skills.ed25519"] {
            let path = dir.join(name);
            if !path.is_file() {
                continue;
            }
            let links = key_link_count(&path)?;
            if links > 1 {
                return Err(anyhow!(
                    "refusing to start: {} has {links} directory entries; a signing key must have exactly one",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

fn exec_command(command: &[String]) -> Result<()> {
    let mut child = Command::new(&command[0]);
    child.args(&command[1..]);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let error = child.exec();
        Err(anyhow!(
            "executing MCP server `{}`: {error}",
            command.join(" ")
        ))
    }
    #[cfg(windows)]
    {
        let _ = child;
        Err(anyhow!(
            "Windows custody starts the MCP server with a restricted token"
        ))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = child;
        Err(anyhow!(
            "same-account key custody is not implemented on this OS"
        ))
    }
}

#[cfg(unix)]
fn key_link_count(path: &Path) -> Result<u64> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path)
        .with_context(|| format!("reading key metadata {}", path.display()))?;
    Ok(meta.nlink())
}

#[cfg(windows)]
fn key_link_count(path: &Path) -> Result<u64> {
    windows::link_count(path)
}

#[cfg(not(any(unix, windows)))]
fn key_link_count(path: &Path) -> Result<u64> {
    let _ = path;
    Err(anyhow!(
        "same-account key custody is not implemented on this OS"
    ))
}

#[cfg(unix)]
fn restrict_current_process(deny: &[PathBuf]) -> Result<()> {
    unix::restrict(deny)
}

#[cfg(windows)]
fn restrict_current_process(deny: &[PathBuf]) -> Result<()> {
    windows::restrict(deny)
}

#[cfg(not(any(unix, windows)))]
fn restrict_current_process(deny: &[PathBuf]) -> Result<()> {
    let _ = deny;
    Err(anyhow!(
        "same-account key custody is not implemented on this OS"
    ))
}

/// Prepare OS state the proxy must install before the child starts.
///
/// On Windows this adds a deny ACE for a fresh SID on the home and on the
/// sibling compatibility key directory, and returns that SID so the child
/// can place it on its restricted token. On Unix the child hides those paths
/// itself, and this returns `None`.
pub fn prepare_proxy_deny(home: &Path) -> Result<Option<ProxyDenyGuard>> {
    refuse_extra_key_links(home)?;
    #[cfg(windows)]
    {
        let guard = windows::ProxyDenyGuard::install(&custody_deny_paths(home))?;
        Ok(Some(ProxyDenyGuard { inner: guard }))
    }
    #[cfg(not(windows))]
    {
        let _ = home;
        Ok(None)
    }
}

/// Windows deny-ACE cleanup. Dropping the guard removes the ACE.
pub struct ProxyDenyGuard {
    #[cfg(windows)]
    inner: windows::ProxyDenyGuard,
}

impl ProxyDenyGuard {
    /// SID string passed to `custody-exec --deny-sid`.
    pub fn sid(&self) -> Option<&str> {
        #[cfg(windows)]
        {
            Some(self.inner.sid())
        }
        #[cfg(not(windows))]
        {
            None
        }
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    pub fn restrict(deny: &[PathBuf]) -> Result<()> {
        // Landlock can allow a tree or withhold it. It cannot grant a parent
        // directory while hiding one child: allowing the parent also allows
        // the child, and withholding the parent blocks new files beside the
        // home. A private mount namespace hides the home and leaves the rest
        // of the filesystem usable.
        hide_denied_paths(deny)?;
        deny_memory_reads()?;
        Ok(())
    }

    fn hide_denied_paths(deny: &[PathBuf]) -> Result<()> {
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let parent = unsafe { libc::getppid() };
        let rc = unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) };
        if rc != 0 {
            return Err(anyhow!(
                "creating a user namespace for key custody failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        write_proc("/proc/self/setgroups", "deny\n")?;
        write_proc("/proc/self/uid_map", &format!("0 {uid} 1\n"))?;
        write_proc("/proc/self/gid_map", &format!("0 {gid} 1\n"))?;
        mount_private_root()?;
        let cover = empty_cover_dir()?;
        for path in deny {
            if path.exists() {
                bind_read_only(&cover, path)?;
            }
        }
        let parent_proc = PathBuf::from(format!("/proc/{parent}"));
        if parent_proc.exists() {
            bind_read_only(&cover, &parent_proc)?;
        }
        drop_capabilities()?;
        no_new_privs()?;
        Ok(())
    }

    fn write_proc(path: &str, value: &str) -> Result<()> {
        fs::write(path, value).with_context(|| format!("writing {path}"))
    }

    fn mount_private_root() -> Result<()> {
        let rc = unsafe {
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            return Err(anyhow!(
                "making mounts private failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn empty_cover_dir() -> Result<PathBuf> {
        let dir = std::env::temp_dir().join(format!("qat-custody-cover-{}", std::process::id()));
        fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        Ok(dir)
    }

    fn bind_read_only(cover: &Path, target: &Path) -> Result<()> {
        let cover_c = cstring(cover)?;
        let target_c = cstring(target)?;
        let rc = unsafe {
            libc::mount(
                cover_c.as_ptr(),
                target_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REC,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            return Err(anyhow!(
                "hiding {} failed: {}",
                target.display(),
                std::io::Error::last_os_error()
            ));
        }
        let rc = unsafe {
            libc::mount(
                cover_c.as_ptr(),
                target_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND
                    | libc::MS_REMOUNT
                    | libc::MS_RDONLY
                    | libc::MS_NOSUID
                    | libc::MS_NODEV,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            return Err(anyhow!(
                "remounting {} read-only failed: {}",
                target.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn cstring(path: &Path) -> Result<CString> {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| anyhow!("custody path contains NUL: {}", path.display()))
    }

    fn drop_capabilities() -> Result<()> {
        #[repr(C)]
        struct CapHeader {
            version: u32,
            pid: i32,
        }
        #[repr(C)]
        struct CapData {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        let mut header = CapHeader {
            version: 0x2008_0522,
            pid: 0,
        };
        let data = [
            CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
            CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        let rc = unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) };
        if rc != 0 {
            return Err(anyhow!(
                "dropping capabilities after hiding the QAT home failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn no_new_privs() -> Result<()> {
        let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(anyhow!(
                "PR_SET_NO_NEW_PRIVS failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn deny_memory_reads() -> Result<()> {
        // The mount namespace hides /proc/<proxy>. A classic seccomp filter
        // also rejects process_vm_readv and ptrace before the server runs.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            install_seccomp()?;
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            return Err(anyhow!(
                "same-account memory custody is not implemented on this CPU architecture"
            ));
        }
        Ok(())
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn install_seccomp() -> Result<()> {
        const BPF_LD: u16 = 0x00;
        const BPF_W: u16 = 0x00;
        const BPF_ABS: u16 = 0x20;
        const BPF_JMP: u16 = 0x05;
        const BPF_JEQ: u16 = 0x10;
        const BPF_K: u16 = 0x00;
        const BPF_RET: u16 = 0x06;
        const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
        const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
        const EPERM: u32 = 1;

        #[repr(C)]
        struct SockFilter {
            code: u16,
            jt: u8,
            jf: u8,
            k: u32,
        }
        #[repr(C)]
        struct SockFprog {
            len: u16,
            filter: *const SockFilter,
        }

        let denied = [
            libc::SYS_ptrace as u32,
            libc::SYS_process_vm_readv as u32,
            libc::SYS_process_vm_writev as u32,
            libc::SYS_pidfd_getfd as u32,
        ];
        let mut filter = Vec::new();
        // Load syscall number.
        filter.push(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        });
        for (index, sys) in denied.iter().enumerate() {
            let remaining = denied.len() - index;
            // If equal, jump to the deny return; otherwise fall through.
            // Deny return sits after the allow return: allow is next, deny is next+1
            // when this is the last comparison. For earlier comparisons, skip the
            // remaining checks plus the allow return.
            let jt = remaining as u8; // skip remaining compares and the allow insn
            filter.push(SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt,
                jf: 0,
                k: *sys,
            });
        }
        filter.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
        filter.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | EPERM,
        });
        let prog = SockFprog {
            len: filter.len() as u16,
            filter: filter.as_ptr(),
        };
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &prog as *const SockFprog,
            )
        };
        if rc != 0 {
            return Err(anyhow!(
                "seccomp filter failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

#[cfg(windows)]
mod windows;
