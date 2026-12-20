//! Linux backend: Landlock + seccomp for every user, cgroup-scoped BPF when
//! the kernel and the caller's privilege allow it.

mod bpf;
mod landlock;
mod seccomp;

use std::io;
use std::os::unix::process::CommandExt;
use std::process::{ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};

use crate::probe::HostCapabilities;
use crate::{
    Backend, ConfinementReport, DenialEvent, Requirement, SandboxError, SpawnSpec, REPORT_SCHEMA,
};

pub(crate) use bpf::BpfGuard;

/// Probe Linux capabilities.
pub fn probe() -> HostCapabilities {
    let abi = landlock::abi();
    let seccomp = seccomp::available();
    let lsm = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let bpf_lsm = lsm.split(',').any(|entry| entry.trim() == "bpf")
        && std::path::Path::new("/sys/kernel/btf/vmlinux").is_file();
    let bpf_privileged = bpf_lsm && bpf::privileged();
    let cgroup_delegation = bpf_privileged && bpf::cgroup_root_writable();
    let best = if abi.is_some() && seccomp {
        if bpf_privileged && cgroup_delegation {
            Backend::LinuxLandlockSeccompBpfLsm
        } else {
            Backend::LinuxLandlockSeccomp
        }
    } else {
        Backend::Unconfined
    };
    HostCapabilities {
        platform: "linux".to_string(),
        landlock_abi: abi,
        landlock_network: abi.unwrap_or(0) >= 4,
        seccomp,
        bpf_lsm,
        bpf_privileged,
        cgroup_delegation,
        appcontainer: false,
        best_backend: best.as_str().to_string(),
        detail: format!(
            "landlock_abi={} seccomp={} bpf_lsm={} bpf_privileged={} cgroup_delegation={} lsm=[{}]",
            abi.map(|v| v.to_string()).unwrap_or_else(|| "none".into()),
            seccomp,
            bpf_lsm,
            bpf_privileged,
            cgroup_delegation,
            lsm.trim()
        ),
    }
}

/// A confined Linux child.
pub(crate) struct Child {
    child: std::process::Child,
    bpf: Option<BpfGuard>,
    supervisor: Option<seccomp::Supervisor>,
    scratch: Option<std::path::PathBuf>,
}

impl Drop for Child {
    fn drop(&mut self) {
        if let Some(scratch) = &self.scratch {
            let _ = std::fs::remove_dir_all(scratch);
        }
    }
}

impl Child {
    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }
    pub(crate) fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.stdin.take()
    }
    pub(crate) fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }
    pub(crate) fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.stderr.take()
    }
    pub(crate) fn drain_events(&mut self) -> Vec<DenialEvent> {
        let mut events = match self.bpf.as_mut() {
            Some(guard) => guard.drain_events(),
            None => Vec::new(),
        };
        if let Some(supervisor) = &self.supervisor {
            events.extend(supervisor.drain());
        }
        events
    }
    pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
        let status = self.child.wait()?;
        if let Some(guard) = self.bpf.as_mut() {
            guard.kill_remaining();
        }
        Ok(status)
    }
    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }
    pub(crate) fn kill(&mut self) -> io::Result<()> {
        if let Some(guard) = self.bpf.as_mut() {
            guard.kill_remaining();
        }
        self.child.kill()
    }
}

/// Read `NoNewPrivs` and `Seccomp` from `/proc/<pid>/status`.
fn verify_child_status(pid: u32) -> Result<(bool, bool), String> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|error| format!("reading /proc/{pid}/status: {error}"))?;
    let field = |name: &str| -> Option<String> {
        status.lines().find_map(|line| {
            line.strip_prefix(name)
                .map(|rest| rest.trim_start_matches(':').trim().to_string())
        })
    };
    let nnp = field("NoNewPrivs").as_deref() == Some("1");
    let seccomp = field("Seccomp").as_deref() == Some("2");
    Ok((nnp, seccomp))
}

pub(crate) fn spawn(spec: &SpawnSpec) -> Result<(Child, ConfinementReport), SandboxError> {
    let caps = probe();
    let policy_id = spec.policy.policy_id();
    let unprivileged_possible = caps.landlock_abi.is_some() && caps.seccomp;

    if !unprivileged_possible {
        if spec.requirement == Requirement::Required {
            return Err(SandboxError::Unavailable(format!(
                "Linux confinement needs Landlock and seccomp ({})",
                caps.detail
            )));
        }
        let child = plain_spawn(spec)?;
        return Ok((
            Child {
                child,
                bpf: None,
                supervisor: None,
                scratch: None,
            },
            ConfinementReport::unconfined(
                &policy_id,
                format!("Landlock or seccomp unavailable: {}", caps.detail),
            ),
        ));
    }

    let abi = caps.landlock_abi.unwrap_or(0);
    // The server program itself must stay executable and readable even when
    // it lives outside the runtime paths (Landlock checks the execve too).
    let mut policy = spec.policy.clone();
    // Private scratch directory, exposed to the child as TMPDIR.
    let scratch = std::env::temp_dir().join(format!(
        "qat-sandbox-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&scratch)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o700))?;
    }
    policy.paths.push(crate::PathRule {
        path: scratch.clone(),
        read: true,
        write: true,
        execute: false,
    });
    let resolved_program = crate::policy::resolve_program(&spec.program);
    if let Some(program) = &resolved_program {
        policy.paths.push(crate::PathRule {
            path: program.clone(),
            read: true,
            write: false,
            execute: true,
        });
    }

    // Privileged path: create the session cgroup and attach the BPF programs
    // before the child exists, so the first instruction of the server is
    // already covered. The child joins the cgroup in `pre_exec`.
    let mut notes = Vec::new();
    let mut bpf_guard = None;
    if spec.prefer_bpf && caps.bpf_privileged && caps.cgroup_delegation {
        match BpfGuard::prepare(&policy, resolved_program.clone()) {
            Ok(mut guard) => match guard.attach() {
                Ok(()) => bpf_guard = Some(guard),
                Err(error) => notes.push(format!("BPF backend not attached: {error}")),
            },
            Err(error) => notes.push(format!("BPF backend not attached: {error}")),
        }
    } else if spec.prefer_bpf {
        notes.push(format!(
            "BPF backend not attempted: bpf_lsm={} privileged={} cgroup={}",
            caps.bpf_lsm, caps.bpf_privileged, caps.cgroup_delegation
        ));
    }

    let ruleset = landlock::Ruleset::build(&policy, abi)?;
    let filter = seccomp::program(&policy)?;
    let notify = !policy.allow_process_create;

    // Socket pair used by the child to hand the seccomp listener to the parent.
    let mut pair = [-1i32; 2];
    if notify {
        // SAFETY: valid array of two ints.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                0,
                pair.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(SandboxError::Spawn(format!(
                "socketpair: {}",
                io::Error::last_os_error()
            )));
        }
    }
    let (parent_sock, child_sock) = (pair[0], pair[1]);

    // BPF bprm_check compares the kernel filename with the resolved server
    // path. Launch the canonical path so a relative argv0 still matches.
    let launch = resolved_program
        .as_ref()
        .map(|path| path.as_os_str().to_os_string())
        .unwrap_or_else(|| spec.program.clone());
    let mut command = Command::new(&launch);
    command
        .args(&spec.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(cwd) = &spec.cwd {
        command.current_dir(cwd);
    }
    command.env("TMPDIR", &scratch);
    command.env_remove("QAT_HOME");
    let cgroup_procs = bpf_guard.as_ref().map(|guard| guard.procs_path());
    let ruleset_for_child = ruleset.clone();
    let filter_for_child = filter.clone();
    // SAFETY: the closure runs between fork and exec in the child. It calls
    // only async-signal-safe operations: open/write/close on the cgroup file,
    // prctl, and the landlock and seccomp syscalls on structures built before
    // the fork. No allocation happens inside it.
    unsafe {
        command.pre_exec(move || {
            if let Some(path) = &cgroup_procs {
                join_cgroup(path)?;
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            ruleset_for_child.allow_own_proc_raw()?;
            ruleset_for_child.restrict_self_raw()?;
            let listener = seccomp::install_raw(&filter_for_child, notify)?;
            if let Some(fd) = listener {
                send_fd(child_sock, fd)?;
                libc::close(fd);
            }
            if child_sock >= 0 {
                libc::close(child_sock);
            }
            Ok(())
        });
    }

    // Receive the listener while the child blocks in its startup execve.
    let supervisor_slot: std::sync::Arc<std::sync::Mutex<Option<seccomp::Supervisor>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let receiver = if notify {
        let slot = std::sync::Arc::clone(&supervisor_slot);
        Some(std::thread::spawn(move || {
            if let Ok(listener) = recv_fd(parent_sock) {
                // The supervisor allows the first execve from the direct
                // child; the pid is checked against the notification itself.
                let supervisor = seccomp::Supervisor::start(listener, 0);
                *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(supervisor);
            }
            // SAFETY: parent end of the pair.
            unsafe { libc::close(parent_sock) };
        }))
    } else {
        None
    };

    let spawned = command.spawn();
    if notify {
        // SAFETY: the child inherited its own copy.
        unsafe { libc::close(child_sock) };
    }
    let child = match spawned {
        Ok(child) => child,
        Err(error) => {
            if let Some(receiver) = receiver {
                let _ = receiver.join();
            }
            let mut detail = format!("spawning {:?}: {error}", spec.program);
            if let Some(guard) = bpf_guard.as_mut() {
                let events = guard.drain_events();
                if !events.is_empty() {
                    detail.push_str(&format!("; bpf events: {events:?}"));
                }
            }
            return Err(SandboxError::Spawn(detail));
        }
    };
    if let Some(receiver) = receiver {
        let _ = receiver.join();
    }
    let supervisor = supervisor_slot
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take();
    if notify && supervisor.is_none() {
        notes.push("seccomp supervisor did not receive the listener".to_string());
    }
    let pid = child.id();

    // The parent closes its copy of the ruleset fd.
    drop(ruleset);

    let (nnp, seccomp_on) = match verify_child_status(pid) {
        Ok(status) => status,
        Err(reason) => {
            // The child may already have exited (for example a missing
            // program fails before exec); treat as not verified.
            notes.push(reason);
            (false, false)
        }
    };

    let mut backend = Backend::LinuxLandlockSeccomp;
    let mut bpf_attached = false;
    let mut cgroup = None;
    if let Some(guard) = bpf_guard.as_ref() {
        backend = Backend::LinuxLandlockSeccompBpfLsm;
        bpf_attached = true;
        cgroup = Some(guard.cgroup_path().display().to_string());
    }

    let enforced = nnp && seccomp_on;
    if enforced {
        notes.push(format!(
            "verified after exec: /proc/{pid}/status NoNewPrivs=1 Seccomp=2; Landlock ABI {abi}{}",
            if abi < 4 {
                " (no TCP rules below ABI 4)"
            } else {
                " with TCP bind/connect rules"
            }
        ));
    } else {
        notes.push("could not verify NoNewPrivs and seccomp on the child".to_string());
    }
    if !bpf_attached {
        notes.push(
            "unprivileged backend: Landlock filters TCP by port, not by address; only denied exec attempts are reported back".to_string(),
        );
    }
    notes.extend(spec.policy.limitations.iter().cloned());

    let report = ConfinementReport {
        schema: REPORT_SCHEMA.to_string(),
        backend: if enforced {
            backend
        } else {
            Backend::Unconfined
        },
        enforced,
        policy_id,
        landlock_abi: Some(abi),
        seccomp: seccomp_on,
        bpf_lsm: bpf_attached,
        cgroup,
        appcontainer_sid: None,
        denial_reporting: enforced && (bpf_attached || supervisor.is_some()),
        notes,
    };
    Ok((
        Child {
            child,
            bpf: bpf_guard,
            supervisor,
            scratch: Some(scratch),
        },
        report,
    ))
}

/// Send `fd` over a Unix socket. Async-signal-safe.
fn send_fd(sock: libc::c_int, fd: libc::c_int) -> io::Result<()> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    // SAFETY: zeroed control buffer large enough for one fd.
    unsafe {
        let mut control = [0u8; 64];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            &fd as *const libc::c_int as *const u8,
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<libc::c_int>(),
        );
        if libc::sendmsg(sock, &msg, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Receive one fd from a Unix socket.
fn recv_fd(sock: libc::c_int) -> io::Result<libc::c_int> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    // SAFETY: zeroed control buffer large enough for one fd.
    unsafe {
        let mut control = [0u8; 64];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = control.len() as _;
        if libc::recvmsg(sock, &mut msg, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() || (*cmsg).cmsg_type != libc::SCM_RIGHTS {
            return Err(io::Error::other("no fd received"));
        }
        let mut fd = -1i32;
        std::ptr::copy_nonoverlapping(
            libc::CMSG_DATA(cmsg),
            &mut fd as *mut libc::c_int as *mut u8,
            std::mem::size_of::<libc::c_int>(),
        );
        Ok(fd)
    }
}

fn plain_spawn(spec: &SpawnSpec) -> Result<std::process::Child, SandboxError> {
    let mut command = Command::new(&spec.program);
    command
        .args(&spec.args)
        .env_remove("QAT_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(cwd) = &spec.cwd {
        command.current_dir(cwd);
    }
    command
        .spawn()
        .map_err(|error| SandboxError::Spawn(format!("spawning {:?}: {error}", spec.program)))
}

/// Write the calling thread's pid into `cgroup.procs`.
fn join_cgroup(procs: &std::ffi::CString) -> io::Result<()> {
    // SAFETY: raw syscalls with a valid NUL-terminated path; the pid buffer
    // is formatted on the stack without allocation.
    unsafe {
        let fd = libc::open(procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = [0u8; 24];
        let mut pid = libc::getpid() as u32;
        let mut index = buffer.len();
        loop {
            index -= 1;
            buffer[index] = b'0' + (pid % 10) as u8;
            pid /= 10;
            if pid == 0 {
                break;
            }
        }
        let slice = &buffer[index..];
        let written = libc::write(fd, slice.as_ptr() as *const libc::c_void, slice.len());
        libc::close(fd);
        if written < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
