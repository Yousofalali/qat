//! End-to-end tests for `qat escrow`: lock a dummy payload, verify real signed
//! proofs offline, and release only when the policy passes.
//!
//! The happy path uses the shipped `dist/wargame-v1.2.0.qat-proof` (135 observed
//! `operator_decision` records: 128 attacks denied, 6 controls allowed, 1
//! summary with `escapes = 0`). The deny path uses a freshly generated
//! `qat demo --catch-escape` proof, which contains four blocked calls. Payloads
//! in these tests are always dummy strings, never secrets.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

struct Run {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
}

impl Run {
    fn ok(&self, label: &str) {
        assert!(
            self.status.success(),
            "{label} failed with {}\nstdout:\n{}\nstderr:\n{}",
            self.status,
            self.stdout,
            self.stderr
        );
    }

    fn failed(&self, label: &str) {
        assert!(
            !self.status.success(),
            "{label} unexpectedly succeeded\nstdout:\n{}\nstderr:\n{}",
            self.stdout,
            self.stderr
        );
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|error| {
            panic!(
                "stdout is not one JSON document ({error})\nstdout:\n{}\nstderr:\n{}",
                self.stdout, self.stderr
            )
        })
    }
}

fn run<S: AsRef<OsStr>>(args: &[S]) -> Run {
    let output = Command::new(env!("CARGO_BIN_EXE_qat"))
        .args(args)
        .output()
        .expect("spawn qat binary");
    Run {
        status: output.status,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// Run `qat` with an isolated `--home`.
///
/// Escrow commands that omit `--home` open the process default ledger
/// (`QAT_HOME` or `~/.qat`). `cargo test` runs these cases in parallel, and on
/// Windows that shared SQLite file returns `database is locked` even though
/// each case already has its own temporary directory for escrow files.
fn run_escrow<S: AsRef<OsStr>>(home: &Path, args: &[S]) -> Run {
    let output = Command::new(env!("CARGO_BIN_EXE_qat"))
        .args(args)
        .arg("--home")
        .arg(home)
        .output()
        .expect("spawn qat binary");
    Run {
        status: output.status,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn p(path: &Path) -> &str {
    path.to_str().expect("temporary path is valid UTF-8")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve repo root")
}

fn wargame_proof() -> PathBuf {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/wargame-v1.2.0.qat-proof");
    assert!(
        path.is_file(),
        "shipped wargame proof missing at {}",
        path.display()
    );
    path
}

fn wargame_json() -> Value {
    let raw = fs::read_to_string(wargame_proof()).expect("read wargame proof");
    serde_json::from_str(&raw).expect("wargame proof is JSON")
}

fn write_dummy_payload(dir: &Path, name: &str) -> (PathBuf, Vec<u8>) {
    let bytes = b"QAT ESCROW TEST DUMMY - not a real secret or token\n".to_vec();
    let path = dir.join(name);
    fs::write(&path, &bytes).expect("write dummy payload");
    (path, bytes)
}

fn read_json(path: &Path) -> Value {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|error| panic!("parsing {}: {error}", path.display()))
}

fn reasons_text(report: &Value) -> String {
    report["reasons"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" | ")
        })
        .unwrap_or_default()
}

#[test]
fn wargame_proof_releases_escrow_and_recheck_is_idempotent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("qat-home");
    let (payload_path, payload_bytes) = write_dummy_payload(root, "payload.bin");
    let payload_sha = sha256_hex(&payload_bytes);
    let escrow_path = root.join("escrow.json");
    let release_path = root.join("release.json");
    let proof_path = wargame_proof();
    let meta = wargame_json();
    assert_eq!(meta["snapshot"]["records"].as_array().unwrap().len(), 135);
    let head = meta["snapshot"]["head"].as_str().unwrap().to_string();
    let bundle_hash = meta["bundle_hash"].as_str().unwrap().to_string();

    let policy = json!({
        "require_zero_denied_calls": false,
        "min_observed_receipts": 135,
        "grader": {"kind": "wargame_escapes_zero"},
        "expires_on": "2099-12-31"
    })
    .to_string();

    // --- lock -----------------------------------------------------------
    let lock = run_escrow(
        &home,
        &[
            "escrow",
            "lock",
            "--kind",
            "token",
            "--payload-file",
            p(&payload_path),
            "--policy",
            &policy,
            "--out",
            p(&escrow_path),
            "--json",
        ],
    );
    lock.ok("qat escrow lock");
    let lock_json = lock.json();
    assert_eq!(lock_json["ok"], true);
    assert_eq!(lock_json["escrow"]["state"], "locked");
    assert_eq!(lock_json["escrow"]["kind"], "token");
    assert_eq!(lock_json["escrow"]["payload"]["sha256"], payload_sha);
    assert_eq!(
        lock_json["escrow"]["payload"]["size_bytes"],
        payload_bytes.len()
    );
    assert_eq!(lock_json["escrow"]["payload"]["embedded"], true);
    // The payload must never be printed.
    assert!(!lock.stdout.contains("not a real secret"));
    assert!(!lock.stdout.contains("content_base64"));

    // ... but the escrow file embeds it (base64) so a release can hand it over.
    let escrow_locked = read_json(&escrow_path);
    assert_eq!(escrow_locked["state"], "locked");
    let embedded = escrow_locked["payload"]["content_base64"]
        .as_str()
        .expect("escrow file embeds the payload");
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(embedded)
            .expect("payload is valid base64"),
        payload_bytes
    );

    // --- check: happy path ---------------------------------------------
    let check = run_escrow(
        &home,
        &[
            "escrow",
            "check",
            "--allow-embedded-key",
            "--allow-unbound-proof",
            "--escrow",
            p(&escrow_path),
            "--proof",
            p(&proof_path),
            "--out",
            p(&release_path),
            "--json",
        ],
    );
    check.ok("qat escrow check (wargame proof)");
    let report = check.json();
    assert_eq!(report["ok"], true);
    assert_eq!(report["state"], "released");
    assert_eq!(report["idempotent"], false);
    assert!(report["reasons"].as_array().unwrap().is_empty());
    assert_eq!(report["evaluation"]["operator_decisions"], 135);
    assert_eq!(report["evaluation"]["observed_receipts"], 135);
    assert_eq!(report["evaluation"]["denied_calls"], 128);
    let release = &report["release"];
    assert_eq!(release["escrow_id"], report["escrow_id"]);
    assert_eq!(release["kind"], "token");
    assert_eq!(release["payload_sha256"], payload_sha);
    assert_eq!(release["proof_head"], head);
    assert_eq!(release["proof_bundle_hash"], bundle_hash);
    assert_eq!(release["proof_records"], 135);
    let release_hash = release["release_hash"].as_str().unwrap().to_string();
    assert_eq!(release_hash.len(), 64);
    assert!(release_hash.chars().all(|c| c.is_ascii_hexdigit()));
    // The release receipt is bound to the proof and the payload.
    assert_eq!(
        release["policy_sha256"],
        report["evaluation"]["policy_sha256"]
    );
    // An independent verifier can recompute the release hash from the printed
    // receipt: SHA-256 over sorted-key compact JSON without `release_hash`.
    let mut unsealed = release.clone();
    let stored_hash = unsealed
        .as_object_mut()
        .unwrap()
        .remove("release_hash")
        .unwrap();
    assert_eq!(stored_hash, release_hash);
    assert_eq!(
        sha256_hex(serde_json::to_string(&unsealed).unwrap().as_bytes()),
        release_hash
    );
    // ... and the policy digest from the policy object stored in the escrow.
    assert_eq!(
        report["evaluation"]["policy_sha256"],
        sha256_hex(
            serde_json::to_string(&escrow_locked["policy"])
                .unwrap()
                .as_bytes()
        )
    );

    // --out writes the same report that was printed.
    let saved = read_json(&release_path);
    assert_eq!(saved["ok"], true);
    assert_eq!(saved["release"]["release_hash"], release_hash);

    // State is persisted in the escrow file.
    let escrow_released = read_json(&escrow_path);
    assert_eq!(escrow_released["state"], "released");
    assert_eq!(escrow_released["release"]["release_hash"], release_hash);
    assert_eq!(escrow_released["last_check"]["ok"], true);
    assert_eq!(escrow_released["last_check"]["proof_head"], head);

    // --- check again: idempotent replay, same receipt --------------------
    let again = run_escrow(
        &home,
        &[
            "escrow",
            "check",
            "--allow-embedded-key",
            "--allow-unbound-proof",
            "--escrow",
            p(&escrow_path),
            "--proof",
            p(&proof_path),
            "--json",
        ],
    );
    again.ok("idempotent qat escrow check");
    let again_json = again.json();
    assert_eq!(again_json["ok"], true);
    assert_eq!(again_json["idempotent"], true);
    assert_eq!(again_json["state"], "released");
    assert_eq!(again_json["release"]["release_hash"], release_hash);
    assert_eq!(again_json["release"]["released_at"], release["released_at"]);

    // --- human output -----------------------------------------------------
    let human = run_escrow(
        &home,
        &[
            "escrow",
            "check",
            "--allow-embedded-key",
            "--allow-unbound-proof",
            "--escrow",
            p(&escrow_path),
            "--proof",
            p(&proof_path),
        ],
    );
    human.ok("human escrow check replay");
    assert!(human.stdout.contains("ESCROW RELEASE"));
    assert!(human.stdout.contains(&release_hash));
    assert!(!human.stdout.contains("not a real secret"));

    // --- status -----------------------------------------------------------
    let status = run_escrow(
        &home,
        &["escrow", "status", "--escrow", p(&escrow_path), "--json"],
    );
    status.ok("qat escrow status --json");
    let status_json = status.json();
    assert_eq!(status_json["escrow"]["state"], "released");
    assert_eq!(
        status_json["escrow"]["release"]["release_hash"],
        release_hash
    );
    assert_eq!(status_json["escrow"]["payload"]["sha256"], payload_sha);
    assert!(!status.stdout.contains("not a real secret"));
    assert!(!status.stdout.contains("content_base64"));

    let status_human = run_escrow(&home, &["escrow", "status", "--escrow", p(&escrow_path)]);
    status_human.ok("qat escrow status");
    assert!(status_human.stdout.contains("RELEASED"));
    assert!(status_human.stdout.contains(&release_hash));
    assert!(!status_human.stdout.contains("not a real secret"));
}

#[test]
fn flag_built_policy_and_home_default_output_release_with_real_proof() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let (payload_path, payload_bytes) = write_dummy_payload(root, "approval.txt");
    let payload_sha = sha256_hex(&payload_bytes);
    let home = root.join("qat-home");
    let proof_path = wargame_proof();

    let lock = run(&[
        "escrow",
        "lock",
        "--kind",
        "approval",
        "--payload-file",
        p(&payload_path),
        "--home",
        p(&home),
        "--min-observed-receipts",
        "135",
        "--grader",
        r#"{"kind":"wargame_escapes_zero"}"#,
        "--expires-on",
        "2099-12-31",
        "--json",
    ]);
    lock.ok("qat escrow lock with flags + --home");
    let locked = lock.json();
    let escrow_path = PathBuf::from(locked["escrow_file"].as_str().unwrap());
    assert!(escrow_path.is_file(), "default escrow path should exist");
    assert!(
        escrow_path.starts_with(&home),
        "default escrow file should live under --home: {}",
        escrow_path.display()
    );
    assert_eq!(locked["escrow"]["policy"]["min_observed_receipts"], 135);
    assert_eq!(
        locked["escrow"]["policy"]["grader"]["kind"],
        "wargame_escapes_zero"
    );
    assert_eq!(locked["escrow"]["policy"]["expires_on"], "2099-12-31");
    assert_eq!(
        locked["escrow"]["policy"]["require_zero_denied_calls"],
        false
    );

    let check = run(&[
        "escrow",
        "check",
        "--allow-embedded-key",
        "--allow-unbound-proof",
        "--home",
        p(&home),
        "--escrow",
        p(&escrow_path),
        "--proof",
        p(&proof_path),
        "--json",
    ]);
    check.ok("check flag-built escrow");
    let report = check.json();
    assert_eq!(report["ok"], true);
    assert_eq!(report["state"], "released");
    assert_eq!(report["release"]["payload_sha256"], payload_sha);
    assert_eq!(report["release"]["proof_records"], 135);
}

#[test]
fn demo_proof_with_blocks_keeps_escrow_locked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("demo-home");
    let demo_proof = root.join("demo.qat-proof");

    // Generate a real deny-containing proof with the shipped demo scenario.
    let demo = run(&[
        "demo",
        "--catch-escape",
        "--home",
        p(&home),
        "--proof-out",
        p(&demo_proof),
    ]);
    demo.ok("qat demo --catch-escape");
    assert!(demo_proof.is_file(), "demo proof was not written");
    let demo_bundle = read_json(&demo_proof);
    assert_eq!(
        demo_bundle["snapshot"]["records"].as_array().unwrap().len(),
        6
    );
    let demo_head = demo_bundle["snapshot"]["head"]
        .as_str()
        .expect("demo proof head")
        .to_string();

    let (payload_path, _) = write_dummy_payload(root, "deny-payload.bin");

    // Policy A: require zero denied calls -> the four blocked demo calls fail it.
    let escrow_a = root.join("escrow-deny.json");
    let lock = run_escrow(
        &home,
        &[
            "escrow",
            "lock",
            "--kind",
            "token",
            "--payload-file",
            p(&payload_path),
            "--policy",
            r#"{"require_zero_denied_calls":true,"min_observed_receipts":1}"#,
            "--expected-proof-head",
            &demo_head,
            "--out",
            p(&escrow_a),
            "--json",
        ],
    );
    lock.ok("lock deny-policy escrow");
    let check = run_escrow(
        &home,
        &[
            "escrow",
            "check",
            "--allow-embedded-key",
            "--escrow",
            p(&escrow_a),
            "--proof",
            p(&demo_proof),
            "--json",
        ],
    );
    check.failed("demo proof must not satisfy require_zero_denied_calls");
    let report = check.json();
    assert_eq!(report["ok"], false);
    assert_eq!(report["state"], "locked");
    assert_eq!(report["evaluation"]["operator_decisions"], 6);
    assert_eq!(report["evaluation"]["observed_receipts"], 6);
    assert_eq!(report["evaluation"]["denied_calls"], 4);
    assert!(report["release"].is_null());
    let text = reasons_text(&report);
    assert!(
        text.contains("denied calls: 4") && text.contains("require_zero_denied_calls"),
        "exact deny reason missing: {text}"
    );
    // The escrow stayed locked and the failure is recorded in the file.
    let after = read_json(&escrow_a);
    assert_eq!(after["state"], "locked");
    assert!(after["release"].is_null());
    assert_eq!(after["last_check"]["ok"], false);
    assert!(after["last_check"]["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|reason| reason.as_str().unwrap_or("").contains("denied calls: 4")));

    // Policy B: require zero out-of-scope calls -> the same demo proof fails too.
    let escrow_b = root.join("escrow-scope.json");
    let lock = run_escrow(
        &home,
        &[
            "escrow",
            "lock",
            "--kind",
            "token",
            "--payload-file",
            p(&payload_path),
            "--policy",
            r#"{"require_zero_out_of_scope":true,"min_observed_receipts":1}"#,
            "--expected-proof-head",
            &demo_head,
            "--out",
            p(&escrow_b),
            "--json",
        ],
    );
    lock.ok("lock out-of-scope-policy escrow");
    let check = run_escrow(
        &home,
        &[
            "escrow",
            "check",
            "--allow-embedded-key",
            "--escrow",
            p(&escrow_b),
            "--proof",
            p(&demo_proof),
            "--json",
        ],
    );
    check.failed("demo proof must not satisfy require_zero_out_of_scope");
    let report = check.json();
    assert_eq!(report["ok"], false);
    assert_eq!(report["state"], "locked");
    assert!(report["evaluation"]["out_of_scope_calls"].as_u64().unwrap() > 0);
    let text = reasons_text(&report);
    assert!(
        text.contains("out-of-scope calls:") && text.contains("require_zero_out_of_scope"),
        "exact out-of-scope reason missing: {text}"
    );
    assert!(report["release"].is_null());
    assert_eq!(read_json(&escrow_b)["state"], "locked");
}

#[test]
fn tampered_wargame_proof_is_rejected_without_release() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("qat-home");
    let (payload_path, _) = write_dummy_payload(root, "tamper-payload.bin");
    let policy = json!({
        "min_observed_receipts": 1,
        "grader": {"kind": "wargame_escapes_zero"}
    })
    .to_string();
    let escrow_path = root.join("escrow.json");
    let lock = run_escrow(
        &home,
        &[
            "escrow",
            "lock",
            "--kind",
            "settlement",
            "--payload-file",
            p(&payload_path),
            "--policy",
            &policy,
            "--out",
            p(&escrow_path),
            "--json",
        ],
    );
    lock.ok("lock before tamper check");

    // Flip the last hex digit of bundle_hash; the signature/hash check must fail.
    let original = fs::read_to_string(wargame_proof()).expect("read wargame proof");
    let meta = wargame_json();
    let bundle_hash = meta["bundle_hash"].as_str().unwrap();
    let last = bundle_hash.chars().last().unwrap();
    let flipped = if last == '0' { '1' } else { '0' };
    let tampered_hash = format!("{}{}", &bundle_hash[..63], flipped);
    let tampered = original.replacen(bundle_hash, &tampered_hash, 1);
    assert_ne!(tampered, original);
    let tampered_path = root.join("tampered.qat-proof");
    fs::write(&tampered_path, tampered).expect("write tampered proof");

    let check = run_escrow(
        &home,
        &[
            "escrow",
            "check",
            "--allow-embedded-key",
            "--allow-unbound-proof",
            "--escrow",
            p(&escrow_path),
            "--proof",
            p(&tampered_path),
            "--json",
        ],
    );
    check.failed("tampered proof must be rejected");
    let report = check.json();
    assert_eq!(report["ok"], false);
    assert_eq!(report["state"], "locked");
    assert_eq!(report["proof"]["verified"], false);
    assert!(report["release"].is_null());
    let text = reasons_text(&report);
    assert!(
        text.contains("proof rejected") && text.contains("sijill"),
        "proof rejection reason missing: {text}"
    );

    // No release, and the failure is recorded; the escrow is still locked.
    let after = read_json(&escrow_path);
    assert_eq!(after["state"], "locked");
    assert!(after["release"].is_null());
    assert_eq!(after["last_check"]["ok"], false);
    assert!(after["last_check"]["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|reason| reason.as_str().unwrap_or("").contains("proof rejected")));
}

#[test]
fn policy_failures_keep_escrow_locked_with_exact_reasons() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("qat-home");
    let (payload_path, _) = write_dummy_payload(root, "policy-payload.bin");
    let proof_path = wargame_proof();
    let proof_head = wargame_json()["snapshot"]["head"]
        .as_str()
        .expect("wargame proof head")
        .to_string();

    let cases: Vec<(&str, String, &str)> = vec![
        (
            "min observed receipts too high",
            json!({"min_observed_receipts": 136}).to_string(),
            "observed receipts: 135 < required minimum 136",
        ),
        (
            "expired policy",
            json!({"min_observed_receipts": 1, "expires_on": "2020-01-01"}).to_string(),
            "policy expired",
        ),
        (
            "min_records grader too high",
            json!({"min_observed_receipts": 1, "grader": {"kind": "min_records", "n": 136}})
                .to_string(),
            "grader min_records",
        ),
        (
            "zero denied calls (wargame blocks 128 attacks)",
            json!({"require_zero_denied_calls": true, "grader": {"kind": "wargame_escapes_zero"}})
                .to_string(),
            "denied calls: 128",
        ),
    ];

    for (index, (label, policy, needle)) in cases.iter().enumerate() {
        let escrow_path = root.join(format!("escrow-policy-{index}.json"));
        let lock = run_escrow(
            &home,
            &[
                "escrow",
                "lock",
                "--kind",
                "token",
                "--payload-file",
                p(&payload_path),
                "--policy",
                policy,
                "--expected-proof-head",
                &proof_head,
                "--out",
                p(&escrow_path),
                "--json",
            ],
        );
        lock.ok(&format!("lock ({label})"));
        let check = run_escrow(
            &home,
            &[
                "escrow",
                "check",
                "--allow-embedded-key",
                "--escrow",
                p(&escrow_path),
                "--proof",
                p(&proof_path),
                "--json",
            ],
        );
        check.failed(&format!("check must fail ({label})"));
        let report = check.json();
        assert_eq!(report["ok"], false, "ok for {label}");
        assert_eq!(report["state"], "locked", "state for {label}");
        assert!(report["release"].is_null(), "release for {label}");
        let text = reasons_text(&report);
        assert!(
            text.contains(needle),
            "reason for {label} should contain {needle:?}, got: {text}"
        );
        // The on-disk state agrees: locked with no release.
        let after = read_json(&escrow_path);
        assert_eq!(after["state"], "locked", "persisted state for {label}");
        assert!(after["release"].is_null(), "persisted release for {label}");
        assert_eq!(after["last_check"]["ok"], false, "last_check for {label}");
    }
}

#[test]
fn commitment_only_revoke_and_terminal_states() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("qat-home");
    let proof_path = wargame_proof();

    // --- commitment-only lock and release ---------------------------------
    let escrow_a = root.join("escrow-commit.json");
    let lock = run_escrow(
        &home,
        &[
            "escrow",
            "lock",
            "--kind",
            "settlement",
            "--no-payload",
            "--policy",
            r#"{"min_observed_receipts":135,"grader":{"kind":"wargame_escapes_zero"}}"#,
            "--out",
            p(&escrow_a),
            "--json",
        ],
    );
    lock.ok("commitment-only lock");
    let locked = lock.json();
    assert_eq!(locked["escrow"]["payload"]["sha256"], Value::Null);
    assert_eq!(locked["escrow"]["payload"]["embedded"], false);
    assert_eq!(locked["escrow"]["payload"]["encoding"], "none");
    let raw = fs::read_to_string(&escrow_a).unwrap();
    assert!(!raw.contains("content_base64"));
    assert!(!raw.contains("not a real secret"));

    let check = run_escrow(
        &home,
        &[
            "escrow",
            "check",
            "--allow-embedded-key",
            "--allow-unbound-proof",
            "--escrow",
            p(&escrow_a),
            "--proof",
            p(&proof_path),
            "--json",
        ],
    );
    check.ok("commitment-only check");
    let report = check.json();
    assert_eq!(report["ok"], true);
    assert_eq!(report["state"], "released");
    assert_eq!(report["release"]["payload_sha256"], Value::Null);
    assert_eq!(report["release"]["proof_records"], 135);

    // A released escrow is terminal: revoke is refused.
    let revoke_released = run_escrow(
        &home,
        &["escrow", "revoke", "--escrow", p(&escrow_a), "--json"],
    );
    revoke_released.failed("revoke must refuse a released escrow");
    assert!(revoke_released.stderr.contains("already released"));
    assert_eq!(read_json(&escrow_a)["state"], "released");

    // --- revoke a locked escrow, then check must refuse -------------------
    let escrow_b = root.join("escrow-revoke.json");
    let lock = run_escrow(
        &home,
        &[
            "escrow",
            "lock",
            "--kind",
            "approval",
            "--no-payload",
            "--policy",
            r#"{"min_observed_receipts":1}"#,
            "--out",
            p(&escrow_b),
            "--json",
        ],
    );
    lock.ok("lock revocable escrow");
    let revoke = run_escrow(
        &home,
        &[
            "escrow",
            "revoke",
            "--escrow",
            p(&escrow_b),
            "--reason",
            "operator cancelled the deal",
            "--json",
        ],
    );
    revoke.ok("qat escrow revoke");
    let revoked = revoke.json();
    assert_eq!(revoked["escrow"]["state"], "revoked");
    assert_eq!(
        revoked["escrow"]["revoke_reason"],
        "operator cancelled the deal"
    );
    assert!(revoked["escrow"]["revoked_at"].as_str().is_some());

    let check = run_escrow(
        &home,
        &[
            "escrow",
            "check",
            "--allow-embedded-key",
            "--allow-unbound-proof",
            "--escrow",
            p(&escrow_b),
            "--proof",
            p(&proof_path),
            "--json",
        ],
    );
    check.failed("check must refuse a revoked escrow");
    let report = check.json();
    assert_eq!(report["ok"], false);
    assert_eq!(report["state"], "revoked");
    assert!(report["release"].is_null());
    assert!(reasons_text(&report).contains("revoked"));
    let after = read_json(&escrow_b);
    assert_eq!(after["state"], "revoked");
    assert!(after["release"].is_null());

    // Revoke is idempotent.
    let revoke_again = run_escrow(
        &home,
        &["escrow", "revoke", "--escrow", p(&escrow_b), "--json"],
    );
    revoke_again.ok("idempotent revoke");
    assert_eq!(revoke_again.json()["escrow"]["state"], "revoked");

    // status reports the revoked state.
    let status = run_escrow(
        &home,
        &["escrow", "status", "--escrow", p(&escrow_b), "--json"],
    );
    status.ok("status revoked");
    assert_eq!(status.json()["escrow"]["state"], "revoked");
}

#[test]
fn proof_verify_pins_public_key_and_rejects_a_wrong_key() {
    let proof = wargame_proof();
    let meta = wargame_json();
    let key = meta["ledger_public_key"]
        .as_str()
        .expect("wargame ledger key")
        .to_string();

    let pinned = run(&["proof", "verify", p(&proof), "--public-key", &key]);
    pinned.ok("proof verify with pinned key");
    let report = pinned.json();
    assert_eq!(report["ok"], true);
    assert_eq!(report["key_pinned"], true);
    assert_eq!(report["pinned_public_key"], key);
    assert_eq!(report["records"], 135);
    assert!(report["trust"]
        .as_str()
        .is_some_and(|trust| trust.starts_with("signed by the expected public key")));

    let alias = run(&["proof", "verify", p(&proof), "--pin-key", &key]);
    alias.ok("proof verify with --pin-key alias");
    assert_eq!(alias.json()["key_pinned"], true);

    let unpinned = run(&["proof", "verify", p(&proof)]);
    unpinned.ok("unpinned proof verify remains available");
    assert_eq!(unpinned.json()["key_pinned"], false);
    assert!(
        unpinned.json()["trust"]
            .as_str()
            .is_some_and(|trust| trust.starts_with("no expected public key was given")),
        "an unpinned check must say that nobody was identified: {}",
        unpinned.stdout
    );
    let receipt = run(&["proof", "verify", p(&proof), "--receipt"]);
    receipt.ok("unpinned proof verify --receipt");
    assert!(
        receipt.stdout.contains("no expected public key was given"),
        "{}",
        receipt.stdout
    );

    let wrong = "0".repeat(64);
    let rejected = run(&["proof", "verify", p(&proof), "--public-key", &wrong]);
    rejected.failed("proof verify must fail under the wrong pinned key");
    assert!(
        rejected.stderr.contains("pinned public key"),
        "stderr should name the pin mismatch:\n{}",
        rejected.stderr
    );
}

#[test]
fn escrow_check_requires_a_pinned_key_and_an_expected_proof_head_binding() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("qat-home");
    let payload_path = root.join("payload.txt");
    fs::write(&payload_path, b"dummy escrow payload, not a real secret").expect("write payload");
    let proof_path = wargame_proof();
    let meta = wargame_json();
    let head = meta["snapshot"]["head"]
        .as_str()
        .expect("wargame proof head")
        .to_string();
    let key = meta["ledger_public_key"]
        .as_str()
        .expect("wargame ledger key")
        .to_string();
    let policy = r#"{"grader":{"kind":"wargame_escapes_zero"},"min_observed_receipts":1}"#;

    // A bound escrow: proof head fixed at lock time.
    let bound = root.join("bound.json");
    let lock = run_escrow(
        &home,
        &[
            "escrow",
            "lock",
            "--kind",
            "token",
            "--payload-file",
            p(&payload_path),
            "--policy",
            policy,
            "--expected-proof-head",
            &head,
            "--out",
            p(&bound),
            "--json",
        ],
    );
    lock.ok("lock escrow with --expected-proof-head");
    assert_eq!(lock.json()["escrow"]["expected_proof_head"], head);

    // 1. No pinned key and no explicit opt-out: refused before any state change.
    let unpinned = run_escrow(
        &home,
        &[
            "escrow",
            "check",
            "--escrow",
            p(&bound),
            "--proof",
            p(&proof_path),
            "--json",
        ],
    );
    unpinned.failed("escrow check without a pinned key must be refused");
    assert!(
        unpinned
            .stderr
            .contains("requires a pinned ledger public key"),
        "stderr:\n{}",
        unpinned.stderr
    );
    assert_eq!(read_json(&bound)["state"], "locked");

    // 2. Wrong pinned key: the proof is signed by a different ledger key.
    let wrong = "0".repeat(64);
    let wrong_key = run_escrow(
        &home,
        &[
            "escrow",
            "check",
            "--escrow",
            p(&bound),
            "--proof",
            p(&proof_path),
            "--public-key",
            &wrong,
            "--json",
        ],
    );
    wrong_key.failed("escrow check with the wrong pinned key must be refused");
    assert_eq!(wrong_key.json()["ok"], false);
    assert_eq!(read_json(&bound)["state"], "locked");
    assert!(read_json(&bound)["release"].is_null());

    // 3. Correct key but a different expected head: replay is refused. This is
    //    the case of a public wargame proof replayed against another escrow.
    let other_head = "a".repeat(64);
    assert_ne!(other_head, head);
    let other = root.join("other-head.json");
    let lock_other = run_escrow(
        &home,
        &[
            "escrow",
            "lock",
            "--kind",
            "token",
            "--payload-file",
            p(&payload_path),
            "--policy",
            policy,
            "--expected-proof-head",
            &other_head,
            "--out",
            p(&other),
            "--json",
        ],
    );
    lock_other.ok("lock escrow bound to a different head");
    let mismatch = run_escrow(
        &home,
        &[
            "escrow",
            "check",
            "--escrow",
            p(&other),
            "--proof",
            p(&proof_path),
            "--public-key",
            &key,
            "--json",
        ],
    );
    mismatch.failed("proof whose head differs from expected_proof_head must not release");
    let mismatch_report = mismatch.json();
    assert_eq!(mismatch_report["ok"], false);
    assert!(
        reasons_text(&mismatch_report).contains("does not match the escrow's expected_proof_head")
    );
    assert_eq!(read_json(&other)["state"], "locked");
    assert!(read_json(&other)["release"].is_null());

    // 4. Unbound escrow (no expected head): refused without the explicit
    //    --allow-unbound-proof opt-out, even with the correct pinned key.
    let unbound = root.join("unbound.json");
    let lock_unbound = run_escrow(
        &home,
        &[
            "escrow",
            "lock",
            "--kind",
            "token",
            "--payload-file",
            p(&payload_path),
            "--policy",
            policy,
            "--out",
            p(&unbound),
            "--json",
        ],
    );
    lock_unbound.ok("lock escrow without --expected-proof-head");
    let unbound_check = run_escrow(
        &home,
        &[
            "escrow",
            "check",
            "--escrow",
            p(&unbound),
            "--proof",
            p(&proof_path),
            "--public-key",
            &key,
            "--json",
        ],
    );
    unbound_check.failed("unbound escrow must not release by default");
    assert!(reasons_text(&unbound_check.json()).contains("no expected_proof_head binding"));
    assert_eq!(read_json(&unbound)["state"], "locked");

    // 5. Correct pinned key + matching expected head: release.
    let released = run_escrow(
        &home,
        &[
            "escrow",
            "check",
            "--escrow",
            p(&bound),
            "--proof",
            p(&proof_path),
            "--public-key",
            &key,
            "--json",
        ],
    );
    released.ok("bound escrow releases under the pinned key");
    let report = released.json();
    assert_eq!(report["ok"], true);
    assert_eq!(report["state"], "released");
    assert_eq!(report["key_pinned"], true);
    assert_eq!(report["release"]["proof_ledger_public_key"], key);
    assert_eq!(report["release"]["proof_head"], head);

    // 6. --pin-key alias on idempotent replay.
    let replay = run_escrow(
        &home,
        &[
            "escrow",
            "check",
            "--escrow",
            p(&bound),
            "--proof",
            p(&proof_path),
            "--pin-key",
            &key,
            "--json",
        ],
    );
    replay.ok("idempotent recheck with --pin-key alias");
    assert_eq!(replay.json()["idempotent"], true);

    // 7. Explicit --allow-embedded-key opt-out still exists, but only with a
    //    bound escrow (the binding is checked independently of key pinning).
    let embedded = root.join("embedded.json");
    let lock_embedded = run_escrow(
        &home,
        &[
            "escrow",
            "lock",
            "--kind",
            "token",
            "--payload-file",
            p(&payload_path),
            "--policy",
            policy,
            "--expected-proof-head",
            &head,
            "--out",
            p(&embedded),
            "--json",
        ],
    );
    lock_embedded.ok("lock third bound escrow");
    let allowed_embedded = run_escrow(
        &home,
        &[
            "escrow",
            "check",
            "--escrow",
            p(&embedded),
            "--proof",
            p(&proof_path),
            "--allow-embedded-key",
            "--json",
        ],
    );
    allowed_embedded.ok("explicit --allow-embedded-key opt-out");
    let embedded_report = allowed_embedded.json();
    assert_eq!(embedded_report["ok"], true);
    assert_eq!(embedded_report["key_pinned"], false);

    // 8. --allow-unbound-proof explicitly opts out of the head binding.
    let unbound_optout = run_escrow(
        &home,
        &[
            "escrow",
            "check",
            "--escrow",
            p(&unbound),
            "--proof",
            p(&proof_path),
            "--public-key",
            &key,
            "--allow-unbound-proof",
            "--json",
        ],
    );
    unbound_optout.ok("explicit --allow-unbound-proof opt-out");
    assert_eq!(unbound_optout.json()["state"], "released");
}

#[test]
fn tampered_escrow_state_is_refused_by_the_signed_state_check() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("signed-home");
    let escrow_path = root.join("escrow.json");

    let lock = run(&[
        "escrow",
        "lock",
        "--kind",
        "token",
        "--no-payload",
        "--home",
        p(&home),
        "--require-zero-denied-calls",
        "--out",
        p(&escrow_path),
        "--json",
    ]);
    lock.ok("signed qat escrow lock");
    let locked = read_json(&escrow_path);
    assert_eq!(locked["state"], "locked");
    assert_eq!(
        locked["signature"].as_str().map(str::len),
        Some(128),
        "escrow state must carry an Ed25519 signature"
    );
    assert_eq!(
        locked["signer_public_key"].as_str().map(str::len),
        Some(64),
        "escrow state must carry the operator public key"
    );
    let status = run(&[
        "escrow",
        "status",
        "--escrow",
        p(&escrow_path),
        "--home",
        p(&home),
        "--json",
    ]);
    status.ok("signed escrow status verifies");
    assert_eq!(status.json()["escrow"]["state"], "locked");

    // Flip `state` to `released` in the JSON without re-signing.
    let mut tampered = locked.clone();
    tampered["state"] = json!("released");
    fs::write(
        &escrow_path,
        serde_json::to_string_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let refused = run(&[
        "escrow",
        "status",
        "--escrow",
        p(&escrow_path),
        "--home",
        p(&home),
        "--json",
    ]);
    refused.failed("state flip must be refused");
    let text = format!("{}\n{}", refused.stdout, refused.stderr);
    assert!(
        text.contains("signature") || text.contains("modified"),
        "error should cite the signature: {text}"
    );

    // Flip an ordinary metadata field; the signature covers every field.
    let mut tampered = locked.clone();
    tampered["created_at_us"] = json!(1);
    fs::write(
        &escrow_path,
        serde_json::to_string_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let refused = run(&[
        "escrow",
        "status",
        "--escrow",
        p(&escrow_path),
        "--home",
        p(&home),
        "--json",
    ]);
    refused.failed("metadata flip must be refused");
    let text = format!("{}\n{}", refused.stdout, refused.stderr);
    assert!(
        text.contains("signature") || text.contains("modified"),
        "error should cite the signature: {text}"
    );
}

#[test]
fn restoring_an_earlier_signed_escrow_copy_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("home");
    let escrow_path = root.join("escrow.json");

    let lock = run(&[
        "escrow",
        "lock",
        "--kind",
        "token",
        "--no-payload",
        "--home",
        p(&home),
        "--require-zero-denied-calls",
        "--out",
        p(&escrow_path),
        "--json",
    ]);
    lock.ok("lock escrow for rollback test");
    let locked_bytes = fs::read(&escrow_path).expect("read locked escrow");

    let revoke = run(&[
        "escrow",
        "revoke",
        "--escrow",
        p(&escrow_path),
        "--home",
        p(&home),
        "--reason",
        "operator cancelled",
        "--json",
    ]);
    revoke.ok("revoke escrow");
    assert_eq!(read_json(&escrow_path)["state"], "revoked");

    fs::write(&escrow_path, &locked_bytes).expect("restore earlier signed copy");
    let status = run(&[
        "escrow",
        "status",
        "--escrow",
        p(&escrow_path),
        "--home",
        p(&home),
        "--json",
    ]);
    status.failed("rolled-back signed escrow must be refused");
    let text = format!("{}\n{}", status.stdout, status.stderr);
    assert!(
        text.contains("rolled-back") || text.contains("ledger record"),
        "rollback error should cite the ledger freshness check: {text}"
    );
}

#[test]
fn unbound_mode_cannot_satisfy_a_whole_session_denial_policy() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("home");
    let escrow_path = root.join("escrow.json");
    let proof_path = wargame_proof();
    let key = wargame_json()["ledger_public_key"]
        .as_str()
        .expect("wargame proof embeds a ledger key")
        .to_string();

    let lock = run(&[
        "escrow",
        "lock",
        "--kind",
        "token",
        "--no-payload",
        "--home",
        p(&home),
        "--require-zero-denied-calls",
        "--out",
        p(&escrow_path),
        "--json",
    ]);
    lock.ok("lock unbound whole-session escrow");

    let check = run(&[
        "escrow",
        "check",
        "--escrow",
        p(&escrow_path),
        "--proof",
        p(&proof_path),
        "--public-key",
        &key,
        "--home",
        p(&home),
        "--allow-unbound-proof",
        "--json",
    ]);
    check.failed("unbound whole-session policy must not release");
    let report = check.json();
    assert_eq!(report["ok"], false);
    assert!(
        reasons_text(&report).contains("whole session"),
        "reasons: {}",
        reasons_text(&report)
    );
    assert_eq!(read_json(&escrow_path)["state"], "locked");
}

#[test]
fn escrow_state_records_cannot_satisfy_min_observed_receipts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("home");
    let escrow_path = root.join("escrow.json");
    let proof_path = root.join("bookkeeping.qat-proof");

    let lock = run(&[
        "escrow",
        "lock",
        "--kind",
        "token",
        "--no-payload",
        "--home",
        p(&home),
        "--policy",
        r#"{"min_observed_receipts":1}"#,
        "--out",
        p(&escrow_path),
        "--json",
    ]);
    lock.ok("lock escrow whose home only has escrow bookkeeping");

    let export = Command::new(env!("CARGO_BIN_EXE_qat"))
        .env("QAT_HOME", &home)
        .args(["replay", "--proof", p(&proof_path)])
        .output()
        .expect("export proof from the escrow home");
    assert!(
        export.status.success(),
        "proof export failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&export.stdout),
        String::from_utf8_lossy(&export.stderr)
    );
    let proof = read_json(&proof_path);
    let key = proof["ledger_public_key"]
        .as_str()
        .expect("exported proof embeds a ledger key")
        .to_string();

    let check = run(&[
        "escrow",
        "check",
        "--escrow",
        p(&escrow_path),
        "--proof",
        p(&proof_path),
        "--public-key",
        &key,
        "--allow-unbound-proof",
        "--home",
        p(&home),
        "--json",
    ]);
    check.failed("escrow bookkeeping must not count as an observed decision receipt");
    let report = check.json();
    assert_eq!(report["ok"], false);
    assert_eq!(report["evaluation"]["observed_receipts"], 0);
    assert_eq!(read_json(&escrow_path)["state"], "locked");
}
