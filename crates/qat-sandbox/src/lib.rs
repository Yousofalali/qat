//! # qat-sandbox — operating-system confinement for the wrapped MCP server
//!
//! `qat proxy` judges every `tools/call` that crosses its stdio pipe. The
//! server on the other end of that pipe could still open any file, connect
//! anywhere and start any process on its own. This crate closes that gap: it
//! derives a [`SandboxPolicy`] from the **same scope grant the gate uses**
//! ([`SandboxPolicy::derive`]) and spawns the server so that the operating
//! system enforces the policy on the server and every process it starts.
//!
//! ## What each platform enforces
//!
//! * **Linux, unprivileged** ([`Backend::LinuxLandlockSeccomp`]):
//!   [Landlock](https://docs.kernel.org/userspace-api/landlock.html) restricts
//!   the filesystem (read, write, execute, and — from ABI 2/3 — rename,
//!   link and truncate across the boundary) and, from ABI 4 (Linux 6.7),
//!   TCP `bind` and `connect` by port. A seccomp-bpf filter denies creating
//!   new processes (`clone` without `CLONE_THREAD`, `clone3`, `fork`,
//!   `vfork`, `execve`, `execveat`) unless the scope grants `execute`, and
//!   always denies `ptrace`, `bpf`, `perf_event_open`, `userfaultfd`, kernel
//!   module, mount, namespace and kexec syscalls, and `AF_INET`/`AF_INET6`
//!   datagram sockets. Landlock cannot filter by IP address, so on this
//!   backend an IP/CIDR grant opens the TCP ports the policy lists for every
//!   address; [`SandboxPolicy::limitations`] says so. The QAT home is hidden
//!   and `QAT_HOME` is removed from the child environment.
//! * **Linux, privileged** ([`Backend::LinuxLandlockSeccompBpfLsm`], root or
//!   `CAP_BPF`+`CAP_MAC_ADMIN`+`CAP_PERFMON`, kernel with the `bpf` LSM and
//!   BTF): in addition, the child is placed in its own cgroup and BPF-LSM
//!   programs (`file_open`, `socket_connect`, `bprm_check_security`) plus a
//!   cgroup `connect4`/`connect6` filter are attached. These programs act
//!   **only** on processes in that cgroup, enforce the IP/CIDR grants by
//!   address, deny `AF_PACKET` and UDP sockets, hide the QAT home, and report every denied operation
//!   (and every allowed TCP connect) through a ring buffer so the caller can
//!   record it. The GPL-2.0-only BPF object is embedded in this crate.
//! * **Windows** ([`Backend::WindowsAppContainerJob`]): the server runs in an
//!   AppContainer with no capabilities (no network), inside a Job Object with
//!   `KILL_ON_JOB_CLOSE`, `DIE_ON_UNHANDLED_EXCEPTION` and, unless the scope
//!   grants `execute`, `ACTIVE_PROCESS = 1`. Setting the environment variable
//!   `QAT_SANDBOX_MAX_MEMORY_MB` to a positive integer number of MiB also
//!   applies kernel-enforced `PROCESS_MEMORY` and `JOB_MEMORY` limits to the
//!   Job Object; a malformed value refuses the spawn instead of running
//!   without the requested ceiling. The workspace is granted to the
//!   AppContainer SID by an inheritable ACL entry that is removed when the
//!   session ends. Denials are enforced but not recorded per operation;
//!   Windows audit-log collection is not implemented.
//! * **macOS and other systems**: no confinement backend; [`spawn`] refuses
//!   when [`Requirement::Required`] is set and reports
//!   [`Backend::Unconfined`] otherwise.
//!
//! ## Truthful status
//!
//! [`ConfinementReport::enforced`] is true only when a backend was applied to
//! this child and the parent verified it after `exec` (on Linux by reading
//! the child's `/proc/<pid>/status` for `NoNewPrivs` and the seccomp mode).
//! Host capability alone never sets it.
//!
//! ## License
//!
//! The Rust code is Apache-2.0. The BPF programs in `bpf/qat_sandbox.bpf.c`
//! and the compiled object embedded from `bpf/qat_sandbox.bpf.o` are
//! GPL-2.0-only, like the other BPF programs in this repository.

pub mod fguard;
pub mod net;
pub mod policy;
pub mod probe;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::PathBuf;
use std::process::{ChildStderr, ChildStdin, ChildStdout, ExitStatus};

use serde::{Deserialize, Serialize};

pub use policy::{GrantScope, PathRule, PortRule, SandboxPolicy, POLICY_SCHEMA};
pub use probe::{probe, HostCapabilities};

/// Schema identifier written into ledger records produced from this crate.
pub const REPORT_SCHEMA: &str = "qat.sandbox.report/1";

/// Whether the caller demands confinement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Requirement {
    /// Confine when the host supports a backend; otherwise run unconfined and
    /// say so in the report.
    BestEffort,
    /// Refuse to start the child unless a backend confines it.
    Required,
}

/// The mechanism that confines a child.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    /// Linux Landlock (filesystem, TCP ports) + seccomp-bpf (processes, dangerous syscalls).
    LinuxLandlockSeccomp,
    /// The unprivileged backend plus cgroup-scoped BPF-LSM and cgroup connect filters.
    LinuxLandlockSeccompBpfLsm,
    /// Windows AppContainer (no capabilities) + Job Object.
    WindowsAppContainerJob,
    /// No operating-system confinement was applied.
    Unconfined,
}

impl Backend {
    /// Stable wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Backend::LinuxLandlockSeccomp => "linux-landlock-seccomp",
            Backend::LinuxLandlockSeccompBpfLsm => "linux-landlock-seccomp-bpf-lsm",
            Backend::WindowsAppContainerJob => "windows-appcontainer-job",
            Backend::Unconfined => "unconfined",
        }
    }

    /// True when this backend reports each denied operation back to the parent.
    ///
    /// Windows AppContainer Job enforces denials but does not record them per
    /// operation, so it must not claim per-denial reporting. The Linux
    /// Landlock+seccomp backend may report denials when a supervisor is
    /// attached; callers must check the emitted `denial_reporting` flag.
    pub const fn reports_denials(self) -> bool {
        matches!(self, Backend::LinuxLandlockSeccompBpfLsm)
    }
}

/// What was applied to one child. Written to the ledger at session start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfinementReport {
    /// [`REPORT_SCHEMA`].
    pub schema: String,
    /// Backend applied to this child.
    pub backend: Backend,
    /// True only when the backend was applied to this child and verified.
    pub enforced: bool,
    /// SHA-256 of the canonical policy JSON.
    pub policy_id: String,
    /// Landlock ABI negotiated with the kernel (Linux only).
    pub landlock_abi: Option<i32>,
    /// Whether the seccomp filter was installed (Linux only).
    pub seccomp: bool,
    /// Whether the cgroup-scoped BPF programs were attached (Linux only).
    pub bpf_lsm: bool,
    /// cgroup path that scopes the BPF programs (Linux privileged backend).
    pub cgroup: Option<String>,
    /// AppContainer SID (Windows only).
    pub appcontainer_sid: Option<String>,
    /// True when denied operations are reported back for recording.
    pub denial_reporting: bool,
    /// Human-readable notes: what was verified and what this backend cannot do.
    pub notes: Vec<String>,
}

impl ConfinementReport {
    /// Report for a child started without confinement.
    pub fn unconfined(policy_id: &str, reason: impl Into<String>) -> Self {
        Self {
            schema: REPORT_SCHEMA.to_string(),
            backend: Backend::Unconfined,
            enforced: false,
            policy_id: policy_id.to_string(),
            landlock_abi: None,
            seccomp: false,
            bpf_lsm: false,
            cgroup: None,
            appcontainer_sid: None,
            denial_reporting: false,
            notes: vec![reason.into()],
        }
    }
}

/// Kind of operation the kernel denied (or, for `tcp_connect`, allowed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Opening or accessing a file.
    FileOpen,
    /// Connecting a socket.
    SocketConnect,
    /// Binding a socket.
    SocketBind,
    /// Executing a program.
    Exec,
    /// Creating a process.
    ProcessCreate,
    /// Creating a socket of a denied family.
    SocketCreate,
}

/// One operation observed by a reporting backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DenialEvent {
    /// Operation.
    pub operation: Operation,
    /// True when the kernel refused it; false for an allowed TCP connect
    /// (recorded so the ledger shows where the confined server connected).
    pub denied: bool,
    /// Path, `ip:port` or program, as resolved by the kernel.
    pub target: String,
    /// Process id inside the confined tree.
    pub pid: u32,
    /// Backend that observed it.
    pub backend: String,
    /// Kernel mechanism (`bpf-lsm`, `cgroup-connect`, `windows-audit`).
    pub mechanism: String,
}

/// Errors from policy derivation, probing and spawning.
#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    /// The policy is inconsistent or cannot be applied.
    #[error("sandbox policy: {0}")]
    Policy(String),
    /// Confinement was required but could not be applied.
    #[error("sandbox required but unavailable: {0}")]
    Unavailable(String),
    /// Spawning or confining the child failed.
    #[error("sandbox spawn: {0}")]
    Spawn(String),
    /// An I/O error.
    #[error("sandbox i/o: {0}")]
    Io(#[from] io::Error),
}

/// How to start the confined server.
#[derive(Debug, Clone)]
pub struct SpawnSpec {
    /// Program (resolved through `PATH` like `std::process::Command`).
    pub program: OsString,
    /// Arguments.
    pub args: Vec<OsString>,
    /// Working directory (defaults to the current directory).
    pub cwd: Option<PathBuf>,
    /// Policy to enforce.
    pub policy: SandboxPolicy,
    /// Whether confinement is mandatory.
    pub requirement: Requirement,
    /// Try the privileged BPF backend when the host allows it.
    pub prefer_bpf: bool,
}

impl SpawnSpec {
    /// Spec for `program` with `args` under `policy`, confinement required.
    pub fn new(program: impl AsRef<OsStr>, args: &[OsString], policy: SandboxPolicy) -> Self {
        Self {
            program: program.as_ref().to_os_string(),
            args: args.to_vec(),
            cwd: None,
            policy,
            requirement: Requirement::Required,
            prefer_bpf: true,
        }
    }
}

/// A spawned server plus the confinement applied to it.
pub struct SandboxedChild {
    pub(crate) inner: imp::Child,
    report: ConfinementReport,
}

impl SandboxedChild {
    /// Process id of the direct child.
    pub fn pid(&self) -> u32 {
        self.inner.pid()
    }

    /// What was enforced on this child.
    pub fn report(&self) -> &ConfinementReport {
        &self.report
    }

    /// Take the child's stdin pipe.
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.inner.take_stdin()
    }

    /// Take the child's stdout pipe.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.inner.take_stdout()
    }

    /// Take the child's stderr pipe.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.inner.take_stderr()
    }

    /// Collect operations the reporting backend observed since the last call.
    /// Empty on backends that cannot report.
    pub fn drain_events(&mut self) -> Vec<DenialEvent> {
        self.inner.drain_events()
    }

    /// Wait for the direct child to exit.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.inner.wait()
    }

    /// Non-blocking exit check.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.inner.try_wait()
    }

    /// Kill the child and every process in its confined tree.
    pub fn kill(&mut self) -> io::Result<()> {
        self.inner.kill()
    }
}

/// Spawn `spec.program` with confinement applied before it executes.
///
/// With [`Requirement::Required`] the child is never started unconfined: if
/// no backend can be applied, the call fails and nothing runs.
pub fn spawn(spec: &SpawnSpec) -> Result<SandboxedChild, SandboxError> {
    spec.policy.validate()?;
    let (inner, report) = imp::spawn(spec)?;
    if spec.requirement == Requirement::Required && !report.enforced {
        let mut child = inner;
        let _ = child.kill();
        let _ = child.wait();
        return Err(SandboxError::Unavailable(
            report
                .notes
                .last()
                .cloned()
                .unwrap_or_else(|| "no confinement backend applied".to_string()),
        ));
    }
    Ok(SandboxedChild { inner, report })
}

#[cfg(target_os = "linux")]
mod imp {
    pub(crate) use super::linux::{spawn, Child};
}

#[cfg(windows)]
mod imp {
    pub(crate) use super::windows::{spawn, Child};
}

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    use super::*;
    use std::process::{Command, Stdio};

    pub(crate) struct Child(std::process::Child);

    impl Child {
        pub(crate) fn pid(&self) -> u32 {
            self.0.id()
        }
        pub(crate) fn take_stdin(&mut self) -> Option<ChildStdin> {
            self.0.stdin.take()
        }
        pub(crate) fn take_stdout(&mut self) -> Option<ChildStdout> {
            self.0.stdout.take()
        }
        pub(crate) fn take_stderr(&mut self) -> Option<ChildStderr> {
            self.0.stderr.take()
        }
        pub(crate) fn drain_events(&mut self) -> Vec<DenialEvent> {
            Vec::new()
        }
        pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
            self.0.wait()
        }
        pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            self.0.try_wait()
        }
        pub(crate) fn kill(&mut self) -> io::Result<()> {
            self.0.kill()
        }
    }

    pub(crate) fn spawn(spec: &SpawnSpec) -> Result<(Child, ConfinementReport), SandboxError> {
        if spec.requirement == Requirement::Required {
            return Err(SandboxError::Unavailable(format!(
                "no confinement backend on {}",
                std::env::consts::OS
            )));
        }
        let mut command = Command::new(&spec.program);
        command
            .args(&spec.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(cwd) = &spec.cwd {
            command.current_dir(cwd);
        }
        let child = command.spawn()?;
        Ok((
            Child(child),
            ConfinementReport::unconfined(
                &spec.policy.policy_id(),
                format!("no confinement backend on {}", std::env::consts::OS),
            ),
        ))
    }
}
