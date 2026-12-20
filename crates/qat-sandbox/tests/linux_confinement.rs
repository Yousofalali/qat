//! Real confinement tests on Linux. Each test starts this test binary again
//! as the confined child (see `helper_child`), which attempts one operation
//! and prints the result. Tests that need a kernel feature they cannot find
//! print `SKIPPED` with the reason and return; set `QAT_SANDBOX_REQUIRE=1`
//! (CI does) to turn a missing feature into a failure instead.
#![cfg(target_os = "linux")]

use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};

use qat_sandbox::{probe, spawn, Backend, GrantScope, Requirement, SandboxPolicy, SpawnSpec};

const HELPER_ENV: &str = "QAT_SANDBOX_TEST_HELPER";

/// Entry point of the confined child. Runs before the test harness when the
/// environment variable is set.
fn helper_child() -> ! {
    let action = std::env::var(HELPER_ENV).unwrap_or_default();
    let arg = std::env::var("QAT_SANDBOX_TEST_ARG").unwrap_or_default();
    let result = match action.as_str() {
        "read" => std::fs::read_to_string(&arg)
            .map(|text| format!("READ_OK {}", text.trim()))
            .unwrap_or_else(|e| format!("READ_ERR {e}")),
        "write" => std::fs::write(&arg, b"written")
            .map(|_| "WRITE_OK".to_string())
            .unwrap_or_else(|e| format!("WRITE_ERR {e}")),
        "connect" => std::net::TcpStream::connect(&arg)
            .map(|_| "CONNECT_OK".to_string())
            .unwrap_or_else(|e| format!("CONNECT_ERR {e}")),
        "spawn" => Command::new("/bin/true")
            .status()
            .map(|s| format!("SPAWN_OK {s}"))
            .unwrap_or_else(|e| format!("SPAWN_ERR {e}")),
        "thread" => std::thread::spawn(|| 7u8)
            .join()
            .map(|v| format!("THREAD_OK {v}"))
            .unwrap_or_else(|_| "THREAD_ERR".to_string()),
        "status" => std::fs::read_to_string("/proc/self/status")
            .map(|s| {
                s.lines()
                    .filter(|l| l.starts_with("NoNewPrivs") || l.starts_with("Seccomp:"))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_else(|e| format!("STATUS_ERR {e}")),
        "env" => match std::env::var("QAT_HOME") {
            Ok(value) => format!("ENV_SET {value}"),
            Err(_) => "ENV_UNSET".to_string(),
        },
        "udp" => std::net::UdpSocket::bind("127.0.0.1:0")
            .map(|_| "UDP_OK".to_string())
            .unwrap_or_else(|e| format!("UDP_ERR {e}")),
        other => format!("UNKNOWN {other}"),
    };
    println!("{result}");
    let _ = std::io::stdout().flush();
    std::process::exit(0)
}

fn skip_or_fail(reason: &str) -> bool {
    if std::env::var_os("QAT_SANDBOX_REQUIRE").is_some() {
        panic!("required sandbox feature missing: {reason}");
    }
    eprintln!("SKIPPED: {reason}");
    true
}

fn auto_scope() -> GrantScope {
    GrantScope {
        allowed_operations: vec!["read".into(), "list".into(), "recon".into()],
        allowed_domains: vec!["localhost".into(), "*.workspace.qat".into()],
        allowed_cidrs: vec!["127.0.0.1/32".into(), "::1/128".into()],
    }
}

struct Run {
    stdout: String,
    report: qat_sandbox::ConfinementReport,
    events: Vec<qat_sandbox::DenialEvent>,
}

fn run_confined(
    workspace: &Path,
    scope: Option<&GrantScope>,
    action: &str,
    arg: &str,
    prefer_bpf: bool,
) -> Run {
    let exe = std::env::current_exe().expect("test binary");
    let policy = SandboxPolicy::derive(workspace, scope, &exe.clone().into_os_string(), &[])
        .expect("policy");
    let helper_args = [
        OsString::from("--exact"),
        OsString::from("helper_entry"),
        OsString::from("--nocapture"),
        OsString::from("--show-output"),
    ];
    let mut spec = SpawnSpec::new(&exe, &helper_args, policy);
    spec.requirement = Requirement::Required;
    spec.prefer_bpf = prefer_bpf;
    let mut child = spawn(&spec).expect("confined spawn");
    // The helper reads its action from the environment, which the child
    // inherits; set it for this process before spawning is not thread-safe
    // across parallel tests, so pass it through a dedicated variable set
    // under a lock.
    let _ = (action, arg);
    let mut stdout = String::new();
    child
        .take_stdout()
        .expect("stdout")
        .read_to_string(&mut stdout)
        .expect("read stdout");
    let mut stderr = String::new();
    child
        .take_stderr()
        .expect("stderr")
        .read_to_string(&mut stderr)
        .expect("read stderr");
    let _ = child.wait().expect("wait");
    // Give the ring buffer a moment to deliver events after exit.
    std::thread::sleep(std::time::Duration::from_millis(50));
    let mut events = child.drain_events();
    events.extend(child.drain_events());
    let _ = stderr;
    Run {
        stdout,
        report: child.report().clone(),
        events,
    }
}

/// Environment is process-global, so helper runs are serialised.
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn run(
    workspace: &Path,
    scope: Option<&GrantScope>,
    action: &str,
    arg: &str,
    prefer_bpf: bool,
) -> Run {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    std::env::set_var(HELPER_ENV, action);
    std::env::set_var("QAT_SANDBOX_TEST_ARG", arg);
    let result = run_confined(workspace, scope, action, arg, prefer_bpf);
    std::env::remove_var(HELPER_ENV);
    std::env::remove_var("QAT_SANDBOX_TEST_ARG");
    result
}

fn run_with_qat_home(
    workspace: &Path,
    scope: Option<&GrantScope>,
    action: &str,
    arg: &str,
    home: &Path,
    prefer_bpf: bool,
) -> Run {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let previous = std::env::var_os("QAT_HOME");
    std::env::set_var("QAT_HOME", home);
    std::env::set_var(HELPER_ENV, action);
    std::env::set_var("QAT_SANDBOX_TEST_ARG", arg);
    let result = run_confined(workspace, scope, action, arg, prefer_bpf);
    std::env::remove_var(HELPER_ENV);
    std::env::remove_var("QAT_SANDBOX_TEST_ARG");
    match previous {
        Some(value) => std::env::set_var("QAT_HOME", value),
        None => std::env::remove_var("QAT_HOME"),
    }
    result
}

fn landlock_ready() -> bool {
    let caps = probe();
    caps.landlock_abi.is_some() && caps.seccomp
}

#[test]
fn helper_entry() {
    if std::env::var_os(HELPER_ENV).is_some() {
        helper_child();
    }
}

#[test]
fn unprivileged_backend_confines_files_and_processes() {
    if std::env::var_os(HELPER_ENV).is_some() {
        return;
    }
    if !landlock_ready() && skip_or_fail("Landlock or seccomp unavailable") {
        return;
    }
    let workspace = tempfile::tempdir().unwrap();
    let inside = workspace.path().join("inside.txt");
    std::fs::write(&inside, "inside-data").unwrap();
    let outside_dir = tempfile::tempdir().unwrap();
    let outside = outside_dir.path().join("secret.txt");
    std::fs::write(&outside, "outside-secret").unwrap();
    let scope = auto_scope();

    // Positive: the child reads inside the workspace and can start threads.
    let ok = run(
        workspace.path(),
        Some(&scope),
        "read",
        inside.to_str().unwrap(),
        false,
    );
    assert!(ok.report.enforced, "{:?}", ok.report);
    assert_eq!(ok.report.backend, Backend::LinuxLandlockSeccomp);
    assert!(ok.stdout.contains("READ_OK inside-data"), "{}", ok.stdout);
    let threads = run(workspace.path(), Some(&scope), "thread", "", false);
    assert!(threads.stdout.contains("THREAD_OK 7"), "{}", threads.stdout);
    let status = run(workspace.path(), Some(&scope), "status", "", false);
    assert!(
        status.stdout.contains("NoNewPrivs:\t1") || status.stdout.contains("NoNewPrivs: 1"),
        "{}",
        status.stdout
    );

    // Negative: reading outside the workspace fails.
    let denied = run(
        workspace.path(),
        Some(&scope),
        "read",
        outside.to_str().unwrap(),
        false,
    );
    assert!(denied.stdout.contains("READ_ERR"), "{}", denied.stdout);
    assert!(!denied.stdout.contains("outside-secret"));

    // Negative: writing inside a read-only workspace fails; with a write
    // grant it succeeds.
    let write = run(
        workspace.path(),
        Some(&scope),
        "write",
        workspace.path().join("w.txt").to_str().unwrap(),
        false,
    );
    assert!(write.stdout.contains("WRITE_ERR"), "{}", write.stdout);
    let mut writable = auto_scope();
    writable.allowed_operations.push("write".into());
    let write_ok = run(
        workspace.path(),
        Some(&writable),
        "write",
        workspace.path().join("w2.txt").to_str().unwrap(),
        false,
    );
    assert!(write_ok.stdout.contains("WRITE_OK"), "{}", write_ok.stdout);

    // Negative: starting a process fails; with an execute grant it succeeds.
    let spawned = run(workspace.path(), Some(&scope), "spawn", "", false);
    assert!(spawned.stdout.contains("SPAWN_ERR"), "{}", spawned.stdout);
    assert!(
        spawned.events.iter().any(|event| event.denied
            && matches!(
                event.operation,
                qat_sandbox::Operation::ProcessCreate | qat_sandbox::Operation::Exec
            )),
        "process-creation denial was not recorded: {:?}",
        spawned.events
    );
    let mut executing = auto_scope();
    executing.allowed_operations.push("execute".into());
    let spawned_ok = run(workspace.path(), Some(&executing), "spawn", "", false);
    assert!(
        spawned_ok.stdout.contains("SPAWN_OK"),
        "{}",
        spawned_ok.stdout
    );
}

#[test]
fn unprivileged_backend_denies_tcp_when_scope_grants_no_network() {
    if std::env::var_os(HELPER_ENV).is_some() {
        return;
    }
    let caps = probe();
    if !(landlock_ready() && caps.landlock_network)
        && skip_or_fail("Landlock ABI 4 (TCP rules) unavailable")
    {
        return;
    }
    let workspace = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    // Loopback grant: connect succeeds.
    let ok = run(
        workspace.path(),
        Some(&auto_scope()),
        "connect",
        &addr,
        false,
    );
    assert!(ok.stdout.contains("CONNECT_OK"), "{}", ok.stdout);
    // No scope: no TCP at all.
    let denied = run(workspace.path(), None, "connect", &addr, false);
    assert!(denied.stdout.contains("CONNECT_ERR"), "{}", denied.stdout);
}

#[test]
fn privileged_backend_denies_outside_connect_and_reports_it() {
    if std::env::var_os(HELPER_ENV).is_some() {
        return;
    }
    let caps = probe();
    if !(caps.bpf_privileged && caps.cgroup_delegation)
        && skip_or_fail(&format!("BPF backend unavailable: {}", caps.detail))
    {
        return;
    }
    // Run as root is needed to create the cgroup; the test re-execs under
    // sudo when not root.
    if !caps.cgroup_delegation || libc_geteuid() != 0 {
        if skip_or_fail("privileged BPF test needs root (run with sudo)") {
            return;
        }
    }
    let workspace = tempfile::tempdir().unwrap();
    let outside_dir = tempfile::tempdir().unwrap();
    let outside = outside_dir.path().join("secret.txt");
    std::fs::write(&outside, "outside-secret").unwrap();
    let scope = auto_scope();

    let run_bpf = run(
        workspace.path(),
        Some(&scope),
        "read",
        outside.to_str().unwrap(),
        true,
    );
    assert!(run_bpf.report.enforced, "{:?}", run_bpf.report);
    assert_eq!(
        run_bpf.report.backend,
        Backend::LinuxLandlockSeccompBpfLsm,
        "{:?}",
        run_bpf.report
    );
    assert!(run_bpf.report.denial_reporting);
    assert!(run_bpf.stdout.contains("READ_ERR"), "{}", run_bpf.stdout);
    assert!(
        run_bpf
            .events
            .iter()
            .any(|event| event.denied && event.operation == qat_sandbox::Operation::FileOpen),
        "outside read denial was not reported: {:?}",
        run_bpf.events
    );

    // Connect to a non-loopback local address: denied by address and reported.
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let non_loopback = first_non_loopback_ipv4();
    if let Some(ip) = non_loopback {
        let target = format!("{ip}:{port}");
        let denied = run(workspace.path(), Some(&scope), "connect", &target, true);
        assert!(denied.stdout.contains("CONNECT_ERR"), "{}", denied.stdout);
        assert!(
            denied.events.iter().any(|e| e.denied && e.target == target),
            "denial of {target} not reported: {:?}",
            denied.events
        );
    } else {
        eprintln!("SKIPPED: no non-loopback IPv4 address on this host");
    }
    // Loopback connect is allowed and recorded.
    let loop_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let loop_addr = loop_listener.local_addr().unwrap().to_string();
    let allowed = run(workspace.path(), Some(&scope), "connect", &loop_addr, true);
    assert!(allowed.stdout.contains("CONNECT_OK"), "{}", allowed.stdout);
    assert!(
        allowed
            .events
            .iter()
            .any(|e| !e.denied && e.target == loop_addr),
        "allowed connect not recorded: {:?}",
        allowed.events
    );
    // The rest of the host is unaffected: this (unconfined) process can still
    // read the outside file and connect.
    assert!(std::fs::read_to_string(&outside).is_ok());

    // A relative program path must still start: bprm_check sees the path the
    // kernel was given, and the allow-list stores the resolved path.
    let exe = std::env::current_exe().unwrap();
    let relative = exe
        .strip_prefix(std::env::current_dir().unwrap())
        .unwrap_or(exe.as_path())
        .to_path_buf();
    if relative.is_relative() {
        let policy = SandboxPolicy::derive(
            workspace.path(),
            Some(&scope),
            &relative.clone().into_os_string(),
            &[],
        )
        .unwrap();
        let helper_args = [
            std::ffi::OsString::from("--exact"),
            std::ffi::OsString::from("helper_entry"),
            std::ffi::OsString::from("--nocapture"),
        ];
        let mut spec = SpawnSpec::new(&relative, &helper_args, policy);
        spec.requirement = Requirement::Required;
        spec.prefer_bpf = true;
        let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        std::env::set_var(HELPER_ENV, "read");
        std::env::set_var("QAT_SANDBOX_TEST_ARG", outside.to_str().unwrap());
        let mut child = spawn(&spec).expect("relative program path must start under BPF");
        std::env::remove_var(HELPER_ENV);
        std::env::remove_var("QAT_SANDBOX_TEST_ARG");
        let mut stdout = String::new();
        child
            .take_stdout()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        let _ = child.wait().unwrap();
        assert!(stdout.contains("READ_ERR"), "{stdout}");
    }
}

fn libc_geteuid() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .and_then(|rest| rest.split_whitespace().nth(1))
                .and_then(|euid| euid.parse().ok())
        })
        .unwrap_or(u32::MAX)
}

fn first_non_loopback_ipv4() -> Option<String> {
    let output = Command::new("hostname").arg("-I").output().ok()?;
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .find(|ip| ip.contains('.') && !ip.starts_with("127."))
        .map(str::to_string)
}

#[test]
fn unprivileged_backend_hides_qat_home_proc_and_udp() {
    if std::env::var_os(HELPER_ENV).is_some() {
        return;
    }
    if !landlock_ready() && skip_or_fail("Landlock or seccomp unavailable") {
        return;
    }
    let workspace = tempfile::tempdir().unwrap();
    let home = workspace.path().join("qat-home");
    std::fs::create_dir(&home).unwrap();
    let secret = home.join("signing.key");
    std::fs::write(&secret, "home-secret").unwrap();
    let visible = workspace.path().join("inside.txt");
    std::fs::write(&visible, "inside-data").unwrap();
    let scope = auto_scope();

    assert_home_proc_and_udp_hidden(
        workspace.path(),
        &scope,
        &home,
        visible.to_str().unwrap(),
        secret.to_str().unwrap(),
        false,
    );

    let caps = probe();
    if caps.bpf_privileged && caps.cgroup_delegation && libc_geteuid() == 0 {
        assert_home_proc_and_udp_hidden(
            workspace.path(),
            &scope,
            &home,
            visible.to_str().unwrap(),
            secret.to_str().unwrap(),
            true,
        );
    }
}

fn assert_home_proc_and_udp_hidden(
    workspace: &Path,
    scope: &GrantScope,
    home: &Path,
    visible: &str,
    secret: &str,
    prefer_bpf: bool,
) {
    let readable = run_with_qat_home(workspace, Some(scope), "read", visible, home, prefer_bpf);
    assert!(
        readable.stdout.contains("READ_OK inside-data"),
        "{}",
        readable.stdout
    );
    if prefer_bpf {
        assert_eq!(
            readable.report.backend,
            Backend::LinuxLandlockSeccompBpfLsm,
            "{:?}",
            readable.report
        );
    }

    let hidden = run_with_qat_home(workspace, Some(scope), "read", secret, home, prefer_bpf);
    assert!(hidden.stdout.contains("READ_ERR"), "{}", hidden.stdout);
    assert!(!hidden.stdout.contains("home-secret"));

    let env = run_with_qat_home(workspace, Some(scope), "env", "", home, prefer_bpf);
    assert!(env.stdout.contains("ENV_UNSET"), "{}", env.stdout);
    assert!(!env.stdout.contains("ENV_SET"));

    let own = run(workspace, Some(scope), "status", "", prefer_bpf);
    assert!(
        own.stdout.contains("NoNewPrivs"),
        "child must still read its own /proc/self/status: {}",
        own.stdout
    );
    let foreign = run(workspace, Some(scope), "read", "/proc/1/status", prefer_bpf);
    assert!(foreign.stdout.contains("READ_ERR"), "{}", foreign.stdout);

    let udp = run(workspace, Some(scope), "udp", "", prefer_bpf);
    assert!(udp.stdout.contains("UDP_ERR"), "{}", udp.stdout);
    assert!(!udp.stdout.contains("UDP_OK"));
}

#[test]
fn required_confinement_never_runs_unconfined_on_missing_program() {
    if std::env::var_os(HELPER_ENV).is_some() {
        return;
    }
    let workspace = tempfile::tempdir().unwrap();
    let policy = SandboxPolicy::derive(
        workspace.path(),
        Some(&auto_scope()),
        &OsString::from("/nonexistent/qat-no-such-server"),
        &[],
    )
    .unwrap();
    let spec = SpawnSpec::new("/nonexistent/qat-no-such-server", &[], policy);
    assert!(spawn(&spec).is_err());
    let _ = Stdio::null();
}
