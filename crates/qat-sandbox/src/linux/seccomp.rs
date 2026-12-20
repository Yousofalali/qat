//! seccomp-bpf filter: deny process creation unless the scope grants
//! `execute`, and always deny syscalls a tool server never needs and that
//! are common sandbox-escape primitives.

use std::io;

use crate::policy::SandboxPolicy;
use crate::SandboxError;

const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_DATA: u32 = 0x0000_ffff;
/// Hand the syscall to the supervisor, which allows exactly the `execve` that
/// starts the server and denies every later one.
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: u32 = 1 << 3;
// _IOWR('!', 0, struct seccomp_notif) and _IOWR('!', 1, struct seccomp_notif_resp)
const SECCOMP_IOCTL_NOTIF_RECV: libc::c_ulong = 0xc050_2100;
const SECCOMP_IOCTL_NOTIF_SEND: libc::c_ulong = 0xc018_2101;

#[repr(C)]
#[derive(Default)]
struct SeccompData {
    nr: i32,
    arch: u32,
    instruction_pointer: u64,
    args: [u64; 6],
}

#[repr(C)]
#[derive(Default)]
struct SeccompNotif {
    id: u64,
    pid: u32,
    flags: u32,
    data: SeccompData,
}

#[repr(C)]
#[derive(Default)]
struct SeccompNotifResp {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

// Offsets in `struct seccomp_data`.
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const OFF_ARG0: u32 = 16;
const OFF_ARG1: u32 = 24;
const BPF_ALU: u16 = 0x04;
const BPF_AND: u16 = 0x50;
const SOCK_TYPE_MASK: u32 = 0xf;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;
#[cfg(target_arch = "riscv64")]
const AUDIT_ARCH: u32 = 0xC000_00F3;
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
)))]
const AUDIT_ARCH: u32 = 0;

#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// Syscalls denied with `EPERM` regardless of policy.
fn always_denied() -> Vec<libc::c_long> {
    let mut list = vec![
        libc::SYS_ptrace,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_kexec_load,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_acct,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_keyctl,
        libc::SYS_open_by_handle_at,
        libc::SYS_process_vm_writev,
        libc::SYS_kcmp,
    ];
    #[cfg(target_arch = "x86_64")]
    {
        list.push(libc::SYS_kexec_file_load);
        list.push(libc::SYS_iopl);
        list.push(libc::SYS_ioperm);
    }
    list
}

/// Syscalls that start a new process image.
fn process_syscalls() -> Vec<libc::c_long> {
    let mut list = vec![libc::SYS_execve, libc::SYS_execveat, libc::SYS_clone3];
    #[cfg(target_arch = "x86_64")]
    {
        list.push(libc::SYS_fork);
        list.push(libc::SYS_vfork);
    }
    list
}

/// True when the kernel accepts seccomp filter mode (checked without
/// installing a filter, through `PR_GET_SECCOMP` support).
pub fn available() -> bool {
    // SAFETY: prctl with PR_GET_SECCOMP has no pointer arguments.
    let result = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
    result >= 0
}

/// Build the filter for `policy`.
pub fn program(policy: &SandboxPolicy) -> Result<Vec<libc::sock_filter>, SandboxError> {
    if AUDIT_ARCH == 0 {
        return Err(SandboxError::Unavailable(
            "seccomp filter not defined for this architecture".into(),
        ));
    }
    let mut filter = Vec::new();
    // Kill the process on a foreign architecture (syscall numbers differ).
    filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFF_ARCH));
    filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH, 1, 0));
    filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFF_NR));
    #[cfg(target_arch = "x86_64")]
    {
        // Reject the x32 ABI.
        filter.push(jump(BPF_JMP | BPF_JSET | BPF_K, X32_SYSCALL_BIT, 0, 1));
        filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    }
    let deny = SECCOMP_RET_ERRNO | (libc::EPERM as u32 & SECCOMP_RET_DATA);
    for nr in always_denied() {
        filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr as u32, 0, 1));
        filter.push(stmt(BPF_RET | BPF_K, deny));
    }
    if !policy.allow_process_create {
        // The server itself is started by one execve after this filter is
        // installed, so execve goes to the supervisor (see `Supervisor`),
        // which allows the first call from the direct child and denies the
        // rest. Everything else that starts a process is denied outright.
        for nr in [libc::SYS_execve, libc::SYS_execveat] {
            filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr as u32, 0, 1));
            filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF));
        }
        for nr in process_syscalls().into_iter().filter(|nr| {
            *nr != libc::SYS_execve && *nr != libc::SYS_execveat && *nr != libc::SYS_clone3
        }) {
            filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr as u32, 0, 1));
            filter.push(stmt(BPF_RET | BPF_K, deny));
        }
        // clone/clone3 go to the supervisor, which allows only thread
        // creation (CLONE_THREAD). clone3 keeps its flags behind a pointer
        // that classic BPF cannot dereference.
        for nr in [libc::SYS_clone, libc::SYS_clone3] {
            filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr as u32, 0, 1));
            filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF));
        }
    }
    // Landlock does not filter UDP. Deny AF_INET/AF_INET6 datagram sockets.
    // socket(domain, type, protocol): type may carry SOCK_NONBLOCK/CLOEXEC.
    filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFF_NR));
    filter.push(jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::SYS_socket as u32,
        0,
        8,
    ));
    filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFF_ARG0));
    filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_INET as u32, 1, 0));
    filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_INET6 as u32, 0, 4));
    filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFF_ARG1));
    filter.push(stmt(BPF_ALU | BPF_AND | BPF_K, SOCK_TYPE_MASK));
    filter.push(jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::SOCK_DGRAM as u32,
        0,
        1,
    ));
    filter.push(stmt(BPF_RET | BPF_K, deny));
    filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFF_NR));
    filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    if filter.len() > u16::MAX as usize {
        return Err(SandboxError::Policy("seccomp filter too long".into()));
    }
    Ok(filter)
}

/// Install the filter on the calling thread and return the listener fd when
/// the filter uses user notification. Requires `NO_NEW_PRIVS`.
/// Async-signal-safe: `filter` was built before the fork.
pub fn install_raw(filter: &[libc::sock_filter], notify: bool) -> io::Result<Option<RawFd>> {
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr() as *mut libc::sock_filter,
    };
    let flags = if notify {
        SECCOMP_FILTER_FLAG_NEW_LISTENER
    } else {
        0
    };
    // SAFETY: prog points at a valid filter for the duration of the call.
    let result = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            flags,
            &prog as *const libc::sock_fprog,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if notify {
        Ok(Some(result as RawFd))
    } else {
        Ok(None)
    }
}

use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::DenialEvent;

/// Supervises `execve` notifications for one confined child.
pub struct Supervisor {
    stop: Arc<AtomicBool>,
    events: Arc<Mutex<Vec<DenialEvent>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Supervisor {
    /// Start supervising `listener` for child `pid`.
    pub fn start(listener: RawFd, pid: u32) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let events = Arc::new(Mutex::new(Vec::new()));
        let thread_stop = Arc::clone(&stop);
        let thread_events = Arc::clone(&events);
        let handle = std::thread::spawn(move || {
            let mut startup_exec_allowed = false;
            while !thread_stop.load(Ordering::Relaxed) {
                let mut pollfd = libc::pollfd {
                    fd: listener,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: one valid pollfd.
                let ready = unsafe { libc::poll(&mut pollfd, 1, 100) };
                if ready <= 0 {
                    if pollfd.revents & libc::POLLHUP != 0 {
                        break;
                    }
                    continue;
                }
                let mut notif = SeccompNotif::default();
                // SAFETY: notif matches the kernel's seccomp_notif layout.
                let received = unsafe {
                    libc::ioctl(
                        listener,
                        SECCOMP_IOCTL_NOTIF_RECV,
                        &mut notif as *mut SeccompNotif,
                    )
                };
                if received != 0 {
                    continue;
                }
                let mut resp = SeccompNotifResp {
                    id: notif.id,
                    ..Default::default()
                };
                let nr = notif.data.nr as libc::c_long;
                if nr == libc::SYS_clone || nr == libc::SYS_clone3 {
                    let flags = if nr == libc::SYS_clone {
                        // x86_64/aarch64 clone(flags, ...): flags in arg0.
                        // On some ABIs the order differs; read both and
                        // require CLONE_THREAD in the first argument, which
                        // is where glibc and musl pass it on x86_64.
                        notif.data.args[0]
                    } else {
                        read_child_u64(notif.pid, notif.data.args[0]).unwrap_or(0)
                    };
                    if flags & (libc::CLONE_THREAD as u64) != 0 {
                        resp.flags = 1; // SECCOMP_USER_NOTIF_FLAG_CONTINUE
                    } else {
                        resp.error = -libc::EPERM;
                        thread_events
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .push(DenialEvent {
                                operation: crate::Operation::ProcessCreate,
                                denied: true,
                                target: format!("clone flags {flags:#x}"),
                                pid: notif.pid,
                                backend: "linux-seccomp-supervisor".to_string(),
                                mechanism: "seccomp-user-notif".to_string(),
                            });
                    }
                } else if !startup_exec_allowed && (pid == 0 || notif.pid == pid) {
                    // The exec that starts the server.
                    startup_exec_allowed = true;
                    resp.flags = 1; // SECCOMP_USER_NOTIF_FLAG_CONTINUE
                } else {
                    resp.error = -libc::EPERM;
                    let target = read_child_string(notif.pid, notif.data.args[0])
                        .unwrap_or_else(|| "<unreadable>".to_string());
                    thread_events
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push(DenialEvent {
                            operation: crate::Operation::Exec,
                            denied: true,
                            target,
                            pid: notif.pid,
                            backend: "linux-seccomp-supervisor".to_string(),
                            mechanism: "seccomp-user-notif".to_string(),
                        });
                }
                // SAFETY: resp matches seccomp_notif_resp.
                unsafe {
                    libc::ioctl(
                        listener,
                        SECCOMP_IOCTL_NOTIF_SEND,
                        &resp as *const SeccompNotifResp,
                    );
                }
            }
            // SAFETY: the supervisor owns the listener.
            unsafe { libc::close(listener) };
        });
        Self {
            stop,
            events,
            handle: Some(handle),
        }
    }

    /// Exec denials observed so far (drained).
    pub fn drain(&self) -> Vec<DenialEvent> {
        std::mem::take(&mut *self.events.lock().unwrap_or_else(|p| p.into_inner()))
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn read_child_u64(pid: u32, address: u64) -> Option<u64> {
    let mut value = 0u64;
    let local = libc::iovec {
        iov_base: &mut value as *mut u64 as *mut libc::c_void,
        iov_len: 8,
    };
    let remote = libc::iovec {
        iov_base: address as *mut libc::c_void,
        iov_len: 8,
    };
    // SAFETY: reads 8 bytes from the child's address space.
    let read = unsafe { libc::process_vm_readv(pid as libc::pid_t, &local, 1, &remote, 1, 0) };
    (read == 8).then_some(value)
}

fn read_child_string(pid: u32, address: u64) -> Option<String> {
    let mut buffer = [0u8; 256];
    let local = libc::iovec {
        iov_base: buffer.as_mut_ptr() as *mut libc::c_void,
        iov_len: buffer.len(),
    };
    let remote = libc::iovec {
        iov_base: address as *mut libc::c_void,
        iov_len: buffer.len(),
    };
    // SAFETY: reads at most 256 bytes from the child's address space.
    let read = unsafe { libc::process_vm_readv(pid as libc::pid_t, &local, 1, &remote, 1, 0) };
    if read <= 0 {
        return None;
    }
    let bytes = &buffer[..read as usize];
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn policy(allow_exec: bool) -> SandboxPolicy {
        let dir = tempfile::tempdir().unwrap();
        let scope = crate::GrantScope {
            allowed_operations: if allow_exec {
                vec!["execute".into()]
            } else {
                vec!["read".into()]
            },
            ..Default::default()
        };
        SandboxPolicy::derive(dir.path(), Some(&scope), &OsString::from("sh"), &[]).unwrap()
    }

    #[test]
    fn filter_is_arch_checked_and_ends_in_allow() {
        let filter = program(&policy(false)).unwrap();
        assert_eq!(filter[0].k, OFF_ARCH);
        assert_eq!(filter[2].k, SECCOMP_RET_KILL_PROCESS);
        assert_eq!(filter.last().unwrap().k, SECCOMP_RET_ALLOW);
    }

    #[test]
    fn execute_grant_removes_only_the_process_denials() {
        let denied = program(&policy(false)).unwrap();
        let allowed = program(&policy(true)).unwrap();
        let mentions = |filter: &[libc::sock_filter], nr: libc::c_long| {
            filter
                .iter()
                .any(|ins| ins.code == (BPF_JMP | BPF_JEQ | BPF_K) && ins.k == nr as u32)
        };
        assert!(mentions(&denied, libc::SYS_execve));
        assert!(denied
            .iter()
            .any(|ins| ins.code == (BPF_RET | BPF_K) && ins.k == SECCOMP_RET_USER_NOTIF));
        assert!(!allowed
            .iter()
            .any(|ins| ins.code == (BPF_RET | BPF_K) && ins.k == SECCOMP_RET_USER_NOTIF));
        assert!(mentions(&denied, libc::SYS_clone));
        assert!(!mentions(&allowed, libc::SYS_execve));
        assert!(!mentions(&allowed, libc::SYS_clone));
        // Dangerous syscalls stay denied either way.
        assert!(mentions(&allowed, libc::SYS_ptrace));
        assert!(mentions(&allowed, libc::SYS_bpf));
        assert!(mentions(&allowed, libc::SYS_socket));
        assert!(mentions(&denied, libc::SYS_socket));
    }
}
