//! Real confinement tests on Windows. Each test starts this test binary again
//! as the confined child. Missing AppContainer support prints `SKIPPED` and
//! returns; set `QAT_SANDBOX_REQUIRE=1` to turn that into a failure.
#![cfg(windows)]

use std::ffi::OsString;
use std::io::Read;
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;

use qat_sandbox::{probe, spawn, Backend, GrantScope, Requirement, SandboxPolicy, SpawnSpec};

const HELPER_ENV: &str = "QAT_SANDBOX_TEST_HELPER";

fn helper_child() -> ! {
    let action = std::env::var(HELPER_ENV).unwrap_or_default();
    let arg = std::env::var("QAT_SANDBOX_TEST_ARG").unwrap_or_default();
    let result = match action.as_str() {
        "read" => std::fs::read_to_string(&arg)
            .map(|text| format!("READ_OK {}", text.trim()))
            .unwrap_or_else(|e| format!("READ_ERR {e}")),
        "connect" => std::net::TcpStream::connect(&arg)
            .map(|_| "CONNECT_OK".to_string())
            .unwrap_or_else(|e| format!("CONNECT_ERR {e}")),
        "spawn" => Command::new("cmd.exe")
            .args(["/C", "exit", "0"])
            .status()
            .map(|s| format!("SPAWN_OK {s}"))
            .unwrap_or_else(|e| format!("SPAWN_ERR {e}")),
        "env" => match std::env::var("QAT_HOME") {
            Ok(value) => format!("ENV_SET {value}"),
            Err(_) => "ENV_UNSET".to_string(),
        },
        "alloc" => {
            let mib: usize = arg.parse().expect("alloc MiB");
            let bytes = mib.checked_mul(1024 * 1024).expect("alloc size");
            // Touch one byte per page so the pages are committed, not merely
            // reserved: the Job Object limit applies to committed memory.
            let mut buffer = vec![0u8; bytes];
            for index in (0..buffer.len()).step_by(4096) {
                buffer[index] = 1;
            }
            std::hint::black_box(&buffer);
            format!("ALLOC_OK {mib}")
        }
        other => format!("UNKNOWN {other}"),
    };
    println!("{result}");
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
        allowed_domains: vec!["localhost".into()],
        allowed_cidrs: vec!["127.0.0.1/32".into()],
    }
}

struct Run {
    stdout: String,
    report: qat_sandbox::ConfinementReport,
    events: Vec<qat_sandbox::DenialEvent>,
    success: bool,
}

fn run(workspace: &Path, scope: Option<&GrantScope>, action: &str, arg: &str) -> Run {
    let exe = std::env::current_exe().expect("test binary");
    let policy = SandboxPolicy::derive(workspace, scope, &exe.clone().into_os_string(), &[])
        .expect("policy");
    let helper_args = [
        OsString::from("--exact"),
        OsString::from("helper_entry"),
        OsString::from("--nocapture"),
    ];
    let mut spec = SpawnSpec::new(&exe, &helper_args, policy);
    spec.requirement = Requirement::Required;
    // The helper reads its action from the environment inherited at spawn.
    // Tests that call this are serialised by the process-wide lock below.
    std::env::set_var(HELPER_ENV, action);
    std::env::set_var("QAT_SANDBOX_TEST_ARG", arg);
    let mut child = spawn(&spec).expect("confined spawn");
    std::env::remove_var(HELPER_ENV);
    std::env::remove_var("QAT_SANDBOX_TEST_ARG");
    let mut stdout = String::new();
    child
        .take_stdout()
        .expect("stdout")
        .read_to_string(&mut stdout)
        .expect("read stdout");
    let status = child.wait().expect("wait");
    let events = child.drain_events();
    Run {
        stdout,
        report: child.report().clone(),
        events,
        success: status.success(),
    }
}

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn run_locked(workspace: &Path, scope: Option<&GrantScope>, action: &str, arg: &str) -> Run {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    run(workspace, scope, action, arg)
}

fn run_with_memory_limit(
    workspace: &Path,
    scope: Option<&GrantScope>,
    action: &str,
    arg: &str,
    limit_mib: u64,
) -> Run {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let previous = std::env::var_os("QAT_SANDBOX_MAX_MEMORY_MB");
    std::env::set_var("QAT_SANDBOX_MAX_MEMORY_MB", limit_mib.to_string());
    let result = run(workspace, scope, action, arg);
    match previous {
        Some(value) => std::env::set_var("QAT_SANDBOX_MAX_MEMORY_MB", value),
        None => std::env::remove_var("QAT_SANDBOX_MAX_MEMORY_MB"),
    }
    result
}

#[test]
fn helper_entry() {
    if std::env::var_os(HELPER_ENV).is_some() {
        helper_child();
    }
}

#[test]
fn appcontainer_denies_outside_read_connect_and_process_create() {
    if std::env::var_os(HELPER_ENV).is_some() {
        return;
    }
    let caps = probe();
    if !caps.appcontainer && skip_or_fail(&format!("AppContainer unavailable: {}", caps.detail)) {
        return;
    }
    let workspace = tempfile::tempdir().unwrap();
    let inside = workspace.path().join("inside.txt");
    std::fs::write(&inside, "inside-data").unwrap();
    let outside_dir = tempfile::tempdir().unwrap();
    let outside = outside_dir.path().join("secret.txt");
    std::fs::write(&outside, "outside-secret").unwrap();
    let scope = auto_scope();

    let ok = run_locked(
        workspace.path(),
        Some(&scope),
        "read",
        inside.to_str().unwrap(),
    );
    assert!(ok.report.enforced, "{:?}", ok.report);
    assert_eq!(ok.report.backend, Backend::WindowsAppContainerJob);
    assert!(ok.stdout.contains("READ_OK inside-data"), "{}", ok.stdout);

    let denied = run_locked(
        workspace.path(),
        Some(&scope),
        "read",
        outside.to_str().unwrap(),
    );
    assert!(denied.stdout.contains("READ_ERR"), "{}", denied.stdout);
    assert!(!denied.stdout.contains("outside-secret"));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let connect = run_locked(workspace.path(), Some(&scope), "connect", &addr);
    assert!(
        connect.stdout.contains("CONNECT_ERR"),
        "AppContainer with no capabilities must deny TCP, including loopback: {}",
        connect.stdout
    );

    let spawned = run_locked(workspace.path(), Some(&scope), "spawn", "");
    assert!(spawned.stdout.contains("SPAWN_ERR"), "{}", spawned.stdout);

    // Denial recording from the Windows security audit log is not implemented.
    // The operations above must fail; they are not claimed to appear in the
    // event list until audit collection exists.
    assert!(
        spawned.events.is_empty() && denied.events.is_empty(),
        "unexpected events before audit collection exists: {:?} {:?}",
        denied.events,
        spawned.events
    );
    assert!(!denied.report.denial_reporting);
}

#[test]
fn appcontainer_hides_qat_home_inside_the_workspace() {
    if std::env::var_os(HELPER_ENV).is_some() {
        return;
    }
    let caps = probe();
    if !caps.appcontainer && skip_or_fail(&format!("AppContainer unavailable: {}", caps.detail)) {
        return;
    }
    let workspace = tempfile::tempdir().unwrap();
    let home = workspace.path().join("qat-home");
    std::fs::create_dir(&home).unwrap();
    let secret = home.join("signing.key");
    std::fs::write(&secret, "home-secret").unwrap();
    let visible = workspace.path().join("inside.txt");
    std::fs::write(&visible, "inside-data").unwrap();

    let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let previous = std::env::var_os("QAT_HOME");
    std::env::set_var("QAT_HOME", &home);
    let readable = run(
        workspace.path(),
        Some(&auto_scope()),
        "read",
        visible.to_str().unwrap(),
    );
    let hidden = run(
        workspace.path(),
        Some(&auto_scope()),
        "read",
        secret.to_str().unwrap(),
    );
    let env = run(workspace.path(), Some(&auto_scope()), "env", "");
    match previous {
        Some(value) => std::env::set_var("QAT_HOME", value),
        None => std::env::remove_var("QAT_HOME"),
    }

    assert!(
        readable.stdout.contains("READ_OK inside-data"),
        "{}",
        readable.stdout
    );
    assert!(hidden.stdout.contains("READ_ERR"), "{}", hidden.stdout);
    assert!(!hidden.stdout.contains("home-secret"));
    assert!(env.stdout.contains("ENV_UNSET"), "{}", env.stdout);
}

#[test]
fn job_object_memory_ceiling_is_kernel_enforced() {
    if std::env::var_os(HELPER_ENV).is_some() {
        return;
    }
    let caps = probe();
    if !caps.appcontainer && skip_or_fail(&format!("AppContainer unavailable: {}", caps.detail)) {
        return;
    }
    let workspace = tempfile::tempdir().unwrap();
    let scope = auto_scope();

    // 8 MiB fits comfortably under the 128 MiB ceiling.
    let within = run_with_memory_limit(workspace.path(), Some(&scope), "alloc", "8", 128);
    assert!(within.success, "8 MiB must succeed: {}", within.stdout);
    assert!(within.stdout.contains("ALLOC_OK 8"), "{}", within.stdout);
    assert!(
        within
            .report
            .notes
            .iter()
            .any(|note| note.contains("PROCESS_MEMORY and JOB_MEMORY limit = 128 MiB")),
        "report must disclose the kernel ceiling: {:?}",
        within.report.notes
    );

    // 512 MiB cannot be committed inside a 128 MiB Job Object. The kernel
    // refuses the allocation; the child must not report ALLOC_OK. This is the
    // contrast that shows the limit is enforced, not merely recorded.
    let over = run_with_memory_limit(workspace.path(), Some(&scope), "alloc", "512", 128);
    assert!(
        !over.success,
        "512 MiB must not succeed under a 128 MiB ceiling: {}",
        over.stdout
    );
    assert!(
        !over.stdout.contains("ALLOC_OK 512"),
        "child reported success beyond the ceiling: {}",
        over.stdout
    );
}

#[test]
fn invalid_memory_limit_fails_closed() {
    if std::env::var_os(HELPER_ENV).is_some() {
        return;
    }
    let caps = probe();
    if !caps.appcontainer && skip_or_fail(&format!("AppContainer unavailable: {}", caps.detail)) {
        return;
    }
    let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let workspace = tempfile::tempdir().unwrap();
    let exe = std::env::current_exe().unwrap();
    let policy = SandboxPolicy::derive(
        workspace.path(),
        Some(&auto_scope()),
        &exe.clone().into_os_string(),
        &[],
    )
    .unwrap();
    let spec = SpawnSpec::new(&exe, &[], policy);
    let previous = std::env::var_os("QAT_SANDBOX_MAX_MEMORY_MB");
    std::env::set_var("QAT_SANDBOX_MAX_MEMORY_MB", "not-a-number");
    let error = match spawn(&spec) {
        Ok(_) => panic!("spawn must fail closed on an invalid memory limit"),
        Err(error) => error,
    };
    match previous {
        Some(value) => std::env::set_var("QAT_SANDBOX_MAX_MEMORY_MB", value),
        None => std::env::remove_var("QAT_SANDBOX_MAX_MEMORY_MB"),
    }
    let text = error.to_string();
    assert!(
        text.contains("QAT_SANDBOX_MAX_MEMORY_MB"),
        "error must name the invalid setting: {text}"
    );
}

#[test]
fn concurrent_probes_report_appcontainer_consistently() {
    if std::env::var_os(HELPER_ENV).is_some() {
        return;
    }
    let threads: Vec<_> = (0..16)
        .map(|_| std::thread::spawn(|| probe().appcontainer))
        .collect();
    let results: Vec<bool> = threads
        .into_iter()
        .map(|thread| thread.join().expect("probe thread"))
        .collect();
    assert!(
        results.iter().all(|available| *available == results[0]),
        "probe disagreed across threads: {results:?}"
    );
}

#[test]
fn required_confinement_refuses_when_appcontainer_is_missing() {
    if std::env::var_os(HELPER_ENV).is_some() {
        return;
    }
    if probe().appcontainer {
        return;
    }
    let workspace = tempfile::tempdir().unwrap();
    let exe = std::env::current_exe().unwrap();
    let policy = SandboxPolicy::derive(
        workspace.path(),
        Some(&auto_scope()),
        &exe.clone().into_os_string(),
        &[],
    )
    .unwrap();
    let spec = SpawnSpec::new(&exe, &[], policy);
    let error = match spawn(&spec) {
        Ok(_) => panic!("required confinement must not start unconfined"),
        Err(error) => error,
    };
    let text = error.to_string();
    assert!(
        text.contains("unavailable") || text.contains("AppContainer") || text.contains("sandbox"),
        "{text}"
    );
}
