//! End-to-end tests for `qat demo --attack-sim` and `qat shield verify`.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

use serde_json::Value;
use uuid::Uuid;

struct QatRun {
    status: Option<ExitStatus>,
    stdout: String,
    stderr: String,
    timed_out: bool,
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("qat-attack-sim-{tag}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn qat_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_qat"))
}

fn run_qat(args: &[String], timeout: Duration) -> QatRun {
    let mut child = Command::new(qat_binary())
        .args(args)
        .env(
            "QAT_HOME",
            std::env::temp_dir().join(format!("qat-home-{}", Uuid::new_v4())),
        )
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn qat");
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("wait qat") {
            let mut stdout = String::new();
            let mut stderr = String::new();
            use std::io::Read;
            if let Some(mut out) = child.stdout.take() {
                let _ = out.read_to_string(&mut stdout);
            }
            if let Some(mut err) = child.stderr.take() {
                let _ = err.read_to_string(&mut stderr);
            }
            return QatRun {
                status: Some(status),
                stdout,
                stderr,
                timed_out: false,
            };
        }
        if started.elapsed() > timeout {
            let _ = child.kill();
            return QatRun {
                status: None,
                stdout: String::new(),
                stderr: String::new(),
                timed_out: true,
            };
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn assert_success(run: &QatRun, label: &str) {
    assert!(!run.timed_out, "{label} timed out");
    assert!(
        run.status.expect("status").success(),
        "{label} failed\nstdout:\n{}\nstderr:\n{}",
        run.stdout,
        run.stderr
    );
}

#[test]
fn attack_sim_blocks_scenarios_and_detects_one_byte_tamper() {
    let dir = TempDir::new("demo");
    let home = dir.path().join("home");
    let proof = dir.path().join("attack-sim.qat-proof");
    let receipts = dir.path().join("shield-receipts.json");
    let run = run_qat(
        &[
            "demo".into(),
            "--attack-sim".into(),
            "--non-interactive".into(),
            "--home".into(),
            home.to_string_lossy().into_owned(),
            "--proof-out".into(),
            proof.to_string_lossy().into_owned(),
            "--receipts-out".into(),
            receipts.to_string_lossy().into_owned(),
        ],
        Duration::from_secs(90),
    );
    assert_success(&run, "qat demo --attack-sim");
    let out = &run.stdout;
    for needle in [
        "QAT Shield · attack simulation",
        "destructive shell: rm -rf /",
        ".env / AWS key exfiltration",
        "SSRF metadata hit",
        "prompt-injection tool escalation",
        "KILL-SWITCH engaged",
        "post-kill-switch read",
        "CHAIN VERIFY  PASS",
        "TAMPER  flipped 1 byte in receipt #2",
        "CHAIN VERIFY  FAIL — hash mismatch at receipt #2",
        "payloads are never executed",
    ] {
        assert!(out.contains(needle), "missing {needle:?} in:\n{out}");
    }
    assert_eq!(
        out.matches("BLOCKED").count(),
        5,
        "five blocked beats:\n{out}"
    );
    assert_eq!(
        out.matches("ALLOW").count(),
        1,
        "one allowed control:\n{out}"
    );

    let raw = std::fs::read_to_string(&receipts).expect("receipts");
    let bundle: Value = serde_json::from_str(&raw).expect("receipt JSON");
    assert_eq!(bundle["schema"], "qat.shield.receipt-bundle/1");
    assert_eq!(bundle["count"], 6);
    assert_eq!(bundle["receipts"][0]["status"], "allow");
    assert_eq!(bundle["receipts"][1]["status"], "blocked");
    assert_eq!(bundle["receipts"][1]["tool"], "run_shell");
    assert_eq!(bundle["receipts"][5]["kill_switch"], true);

    let verify = run_qat(
        &[
            "shield".into(),
            "verify".into(),
            "--receipts".into(),
            receipts.to_string_lossy().into_owned(),
        ],
        Duration::from_secs(30),
    );
    assert_success(&verify, "qat shield verify clean");
    assert!(verify.stdout.contains("PASS"), "{}", verify.stdout);

    let tampered = dir.path().join("shield-receipts.tampered.json");
    assert!(tampered.is_file(), "demo writes the tampered bundle");
    let tampered_verify = run_qat(
        &[
            "shield".into(),
            "verify".into(),
            "--receipts".into(),
            tampered.to_string_lossy().into_owned(),
        ],
        Duration::from_secs(30),
    );
    assert!(!tampered_verify.timed_out);
    assert!(
        !tampered_verify.status.expect("status").success(),
        "tampered bundle must fail"
    );
    let combined = format!("{}{}", tampered_verify.stdout, tampered_verify.stderr);
    assert!(
        combined.contains("FAIL — hash mismatch at receipt #2"),
        "{combined}"
    );

    let proof_verify = run_qat(
        &[
            "proof".into(),
            "verify".into(),
            proof.to_string_lossy().into_owned(),
        ],
        Duration::from_secs(30),
    );
    assert_success(&proof_verify, "qat proof verify attack-sim");
}

#[test]
fn attack_sim_help_lists_the_scenario() {
    let help = run_qat(&["demo".into(), "--help".into()], Duration::from_secs(30));
    assert_success(&help, "qat demo --help");
    assert!(help.stdout.contains("--attack-sim"));
    let shield = run_qat(&["shield".into(), "--help".into()], Duration::from_secs(30));
    assert_success(&shield, "qat shield --help");
    assert!(shield.stdout.contains("verify"));
}
