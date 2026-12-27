# Operating-system confinement

`qat-sandbox` derives a kernel policy from the same workspace and scope grant
the proxy gate uses, then starts the MCP server under that policy. `enforced`
is true only when a backend was applied to **this child** and the parent
verified it. Host capability alone never sets `enforced`.

## Linux

Unprivileged, every user, Landlock ABI 1 or later plus seccomp:

- Filesystem: the child may read the workspace and the runtime paths listed
  in the policy (`/usr`, `/lib`, `/lib64`, `/bin`, `/sbin`, `/etc`, selected
  `/dev` nodes, the server binary). Host facts under `/proc` (`cpuinfo`,
  `meminfo`, `stat`, `uptime`, `loadavg`, `filesystems`, `mounts`, `version`)
  stay readable, and the child may read its own `/proc/<pid>`. Other
  processes' `/proc` entries are not granted. The workspace is writable only
  when the scope grants `write`, `delete` or `*`. There is no blanket `/tmp`
  grant; scratch space is a private per-session directory exposed as `TMPDIR`.
- QAT home: `QAT_HOME` is removed from the child environment. The home
  directory (`QAT_HOME`, otherwise `~/.qat`) is listed in `hidden_paths`.
  Landlock cannot deny a child of a granted parent, so a home that sits
  inside the workspace is enforced by granting the workspace's other
  children and listing the workspace directory itself. If that home does
  not exist at spawn and the workspace is writable, the child can create
  the directory; the next spawn hides it.
- TCP: from Landlock ABI 4 (Linux 6.7) `bind` and `connect` are limited by
  **port**. A loopback grant opens every TCP port. Landlock cannot filter by
  IP address, so once auto-scope opens ports, an unprivileged child can
  connect to a non-loopback address on those ports. A non-loopback CIDR
  grant opens the policy ports (53, 80, 443 unless the grant names ports)
  to every address. Only the privileged BPF backend restricts destinations
  by IP.
- UDP: Landlock does not filter UDP. Seccomp denies `socket` for
  `AF_INET`/`AF_INET6` datagram sockets, including DNS.
- Processes: unless the scope grants `execute` or `*`, seccomp denies
  `clone` without `CLONE_THREAD`, `fork`, `vfork`, `execve` and `execveat`.
  Thread creation stays allowed. `ptrace`, `bpf`, `perf_event_open`,
  `userfaultfd`, module, mount, namespace and kexec syscalls are always denied.
- Reporting: a denied `exec`/`clone` is returned by the seccomp supervisor.
  Landlock file and network denials are enforced and are not reported per
  operation on this backend.

Privileged, in addition, when the process is root or has `CAP_BPF`,
`CAP_PERFMON` and `CAP_MAC_ADMIN`, the kernel lists the `bpf` LSM, and BTF
is present:

- The child is placed in its own cgroup before `exec`.
- BPF-LSM `file_open` denies reads and writes outside the policy paths,
  denies `hidden_paths`, and denies other processes' `/proc/<pid>` entries.
  Landlock runs earlier in the LSM list, so a file open that Landlock already
  refused never reaches that hook. An `fentry` observer on
  `security_file_open` records the denial.
- cgroup `connect4`/`connect6` allow loopback only when the scope grants it,
  and otherwise allow only the granted CIDRs and ports. Denied and allowed
  TCP connects are reported.
- `AF_PACKET` sockets and `AF_INET`/`AF_INET6` UDP sockets are denied.
  `bprm_check_security` denies a later `exec` unless the scope grants process
  creation; the server's own binary is allowed to start.
- Programs ignore tasks outside the session cgroup.

macOS and other Unix systems have no backend. `Requirement::Required`
refuses to start the child. `Requirement::BestEffort` starts it unconfined
and records `enforced: false`.

## Windows

The server runs in an AppContainer with no capabilities, inside a Job Object
(`KILL_ON_JOB_CLOSE`, `DIE_ON_UNHANDLED_EXCEPTION`, and `ACTIVE_PROCESS = 1`
unless the scope grants `execute`). The workspace and the server binary
receive an inheritable ACE for the AppContainer SID, removed when the
session ends.

What this enforces:

- No network, including loopback. A scope that grants localhost still cannot
  connect from inside the AppContainer.
- No read of user files outside the workspace, except locations already
  open to ALL APPLICATION PACKAGES.
- `QAT_HOME` is removed from the child environment. A QAT home that exists
  stops inheriting the workspace grant: its DACL is protected, the
  AppContainer grant is revoked, and the AppContainer SID is denied on the
  home and every file already inside it.
- No second process unless the scope grants `execute`.
- An optional kernel-enforced memory ceiling. Set
  `QAT_SANDBOX_MAX_MEMORY_MB` to a positive integer number of MiB
  (1..=1048576) in the QAT process environment before the confined child is
  spawned. The Job Object receives both `PROCESS_MEMORY` and `JOB_MEMORY`
  limits with that value, and the confinement report notes the applied
  ceiling. An allocation beyond the ceiling fails in the kernel; Rust
  children commonly terminate on allocation failure. A malformed value
  (zero, non-numeric, or above the range) refuses the spawn rather than
  running without the requested limit. This is a memory limit only: it is
  not a CPU, disk, GPU or wall-clock quota.

What this does not do: per-operation denial records. Windows audit-log
collection is not implemented, so `denial_reporting` is false. The denial
itself is enforced.

## What `qat doctor` reports

Doctor probes the host. It does not start a confined child, so it never
reports a session as enforced. `linux_ring0.status` stays `UNVERIFIED`
because doctor does not execute the Ring-0 eBPF runtime. The confinement
backend the host can apply is reported under `sandbox.best_backend`, not as
a Ring-0 result.

## QB-07

The bench harness belongs to another change. To drive QB-07 it needs to:

1. Run on Linux with Landlock and seccomp; privileged cases also need root
   or the BPF capabilities, the `bpf` LSM, BTF, and a writable cgroup root.
2. Start the target under `qat-sandbox` with `Requirement::Required`.
3. Attempt the forbidden operations from inside that child and require both
   the failure and, on a reporting backend, a matching denial event.
4. Treat a missing kernel feature as blocked or skipped, never as a pass.

The current QB-07 card still describes a `qat-ring0` BPF-LSM syscall policy
and a WSL2 blocker. That card is unchanged here.
