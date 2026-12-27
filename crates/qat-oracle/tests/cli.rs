//! End-to-end tests for the `qat-oracle` binary: init, request, respond,
//! status, verify (including offline file mode and archive/at), tamper
//! rejection, and expiry.

use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::thread::sleep;
use std::time::{Duration, Instant};

use qat_oracle::{
    generate_signing_key, now_unix, public_key_hex, Decision, OracleHome, Request, Response, Risk,
    VerificationReport,
};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use tempfile::TempDir;

const QUESTION: &str = "Deploy build cli-1 to bench-os?";
const REASON: &str = "Reviewed build cli-1 and the deploy window.";

fn run<I, S>(home: &Path, args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    Command::new(env!("CARGO_BIN_EXE_qat-oracle"))
        .arg("--home")
        .arg(home)
        .args(args)
        .output()
        .expect("run qat-oracle")
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "expected success, got {:?}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_failure(output: &Output) {
    assert!(
        !output.status.success(),
        "expected failure, got success\n--- stdout ---\n{}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn parse_json<T: DeserializeOwned>(output: &Output) -> T {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout is not the expected JSON ({error})\n--- stdout ---\n{}\n--- stderr ---\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn code_list(report: &Value) -> Vec<String> {
    report["issues"]
        .as_array()
        .map(|issues| {
            issues
                .iter()
                .filter_map(|issue| issue["code"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

struct Flow {
    _dir: TempDir,
    home: OracleHome,
    request: Request,
    response: Response,
    service_key: String,
    operator_key: String,
}

fn init_home(base: &Path) -> (String, String) {
    let output = run(base, ["init", "--json"]);
    assert_success(&output);
    let report: Value = parse_json(&output);
    assert_eq!(report["created_service_key"], true);
    assert_eq!(report["created_operator_key"], true);
    assert_eq!(report["oracle_root"], json!(base.join("oracle")));
    let service_key = report["service_public_key"].as_str().unwrap().to_string();
    let operator_key = report["operator_public_key"].as_str().unwrap().to_string();
    assert_eq!(service_key.len(), 64);
    assert_eq!(operator_key.len(), 64);
    assert_ne!(service_key, operator_key);
    // The init output must never include the private seeds.
    let stdout = String::from_utf8_lossy(&output.stdout);
    for seed_path in [
        base.join("oracle/keys/request-service.ed25519"),
        base.join("oracle/keys/operator.ed25519"),
    ] {
        let seed = fs::read_to_string(seed_path).unwrap();
        assert!(!stdout.contains(seed.trim()), "init output leaked a seed");
    }
    (service_key, operator_key)
}

fn full_flow() -> Flow {
    let dir = tempfile::tempdir().unwrap();
    let home = OracleHome::new(dir.path());
    let (service_key, operator_key) = init_home(dir.path());
    let action_path = dir.path().join("action.json");
    fs::write(
        &action_path,
        serde_json::to_string(&json!({"kind": "deploy", "build": "cli-1", "target": "bench-os"}))
            .unwrap(),
    )
    .unwrap();
    let action_arg = format!("@{}", action_path.display());
    let output = run(
        dir.path(),
        [
            "request",
            "--question",
            QUESTION,
            "--action",
            action_arg.as_str(),
            "--context",
            r#"{"env":"test","ticket":"QAT-CLI"}"#,
            "--risk",
            "R2",
            "--ttl",
            "300",
            "--requester",
            "agent:cli-test",
            "--json",
        ],
    );
    assert_success(&output);
    let request: Request = parse_json(&output);
    assert_eq!(request.schema, "qat-oracle.request/1");
    assert_eq!(request.queue, "bench-os");
    assert_eq!(request.risk, Risk::R2);
    assert_eq!(request.requester, "agent:cli-test");
    assert!(request.verify_signature().is_ok());
    assert_eq!(
        request.action_digest,
        qat_oracle::action_digest(&request.action)
    );
    assert!(home.request_path(&request.request_id).unwrap().is_file());

    let output = run(
        dir.path(),
        [
            "status",
            "--request-id",
            request.request_id.as_str(),
            "--json",
        ],
    );
    assert_success(&output);
    let pending: Value = parse_json(&output);
    assert_eq!(pending["status"], "pending");
    assert_eq!(pending["final"], false);
    assert_eq!(pending["approved"], false);
    assert!(pending["decision"].is_null());

    let output = run(
        dir.path(),
        [
            "respond",
            "--request-id",
            request.request_id.as_str(),
            "--decision",
            "approved",
            "--operator-name",
            "Dana",
            "--operator-role",
            "bench owner",
            "--reason",
            REASON,
            "--json",
        ],
    );
    assert_success(&output);
    let response: Response = parse_json(&output);
    assert_eq!(response.schema, "qat-oracle.response/1");
    assert_eq!(response.decision, Decision::Approved);
    assert_eq!(response.operator_name, "Dana");
    assert_eq!(response.operator_role, "bench owner");
    assert_eq!(response.reason, REASON);
    assert_eq!(response.operator_key, operator_key);
    assert_eq!(response.request_id, request.request_id);
    assert_eq!(response.request_digest, request.digest());
    assert_eq!(response.action_digest, request.action_digest);
    assert!(response.verify_signature().is_ok());
    assert!(home.response_path(&request.request_id).unwrap().is_file());

    let output = run(
        dir.path(),
        [
            "status",
            "--request-id",
            request.request_id.as_str(),
            "--json",
        ],
    );
    assert_success(&output);
    let decided: Value = parse_json(&output);
    assert_eq!(decided["status"], "decided");
    assert_eq!(decided["final"], true);
    assert_eq!(decided["approved"], true);
    assert_eq!(decided["decision"], "approved");
    assert_eq!(decided["operator_name"], "Dana");
    assert_eq!(decided["operator_role"], "bench owner");
    assert_eq!(decided["reason"], REASON);
    assert_eq!(decided["verification"]["valid"], true);
    assert_eq!(decided["verification"]["verification_mode"], "pinned");

    Flow {
        _dir: dir,
        home,
        request,
        response,
        service_key,
        operator_key,
    }
}

#[test]
fn cli_help_lists_commands() {
    let dir = tempfile::tempdir().unwrap();
    let output = run(dir.path(), ["--help"]);
    assert_success(&output);
    let text = String::from_utf8_lossy(&output.stdout);
    for command in ["init", "request", "respond", "status", "verify", "mcp"] {
        assert!(text.contains(command), "help should mention {command}");
    }
}

#[test]
fn cli_round_trip_offline_verify_tamper_and_expiry() {
    let flow = full_flow();
    let id = &flow.request.request_id;
    let home_path = flow.home.base();

    // Home-mode pinned verification.
    let output = run(home_path, ["verify", "--request-id", id.as_str(), "--json"]);
    assert_success(&output);
    let report: VerificationReport = parse_json(&output);
    assert!(report.valid, "{:?}", report.issues);
    assert!(report.pinned);
    assert_eq!(report.verification_mode, "pinned");
    assert_eq!(report.decision.as_deref(), Some("approved"));
    assert!(report.checked_at >= flow.request.created_at);
    assert!(report.checks.iter().all(|check| check.passed));

    // Verifying at a time after expiry rejects the now-stale request.
    let expired_at = (flow.request.expires_at + 1).to_string();
    let output = run(
        home_path,
        [
            "verify",
            "--request-id",
            id.as_str(),
            "--at",
            expired_at.as_str(),
            "--json",
        ],
    );
    assert_failure(&output);
    let expired: VerificationReport = parse_json(&output);
    assert!(!expired.valid);
    assert!(expired.expired);
    assert_eq!(
        code_list(&serde_json::to_value(&expired).unwrap()),
        vec!["request_expired"]
    );
    assert_eq!(expired.decision.as_deref(), Some("approved"));

    // Archive mode verifies the historical receipt as of decided_at.
    let output = run(
        home_path,
        ["verify", "--request-id", id.as_str(), "--archive", "--json"],
    );
    assert_success(&output);
    let archived: VerificationReport = parse_json(&output);
    assert!(archived.valid, "{:?}", archived.issues);
    assert_eq!(archived.checked_at, flow.response.decided_at);
    assert_eq!(archived.decision.as_deref(), Some("approved"));

    // Wrong pinned service key is rejected even though the receipt is intact.
    let attacker = generate_signing_key();
    let wrong_service = public_key_hex(&attacker);
    let output = run(
        home_path,
        [
            "verify",
            "--request-id",
            id.as_str(),
            "--service-key",
            wrong_service.as_str(),
            "--operator-key",
            flow.operator_key.as_str(),
            "--json",
        ],
    );
    assert_failure(&output);
    let wrong: VerificationReport = parse_json(&output);
    assert!(!wrong.valid);
    assert!(code_list(&serde_json::to_value(&wrong).unwrap())
        .contains(&"service_key_pin_mismatch".to_string()));

    // Only one pin flag is an argument error.
    let output = run(
        home_path,
        [
            "verify",
            "--request-id",
            id.as_str(),
            "--service-key",
            flow.service_key.as_str(),
            "--json",
        ],
    );
    assert_failure(&output);
    assert!(String::from_utf8_lossy(&output.stderr).contains("must be provided together"));

    // Offline verification from files with pinned keys and no usable home.
    let offline_dir = tempfile::tempdir().unwrap();
    let empty_home = offline_dir.path().join("empty-home");
    fs::create_dir_all(&empty_home).unwrap();
    let copied_request = offline_dir.path().join("request.json");
    let copied_response = offline_dir.path().join("response.json");
    fs::copy(flow.home.request_path(id).unwrap(), &copied_request).unwrap();
    fs::copy(flow.home.response_path(id).unwrap(), &copied_response).unwrap();
    let request_arg = copied_request.to_string_lossy().into_owned();
    let response_arg = copied_response.to_string_lossy().into_owned();
    let offline_args = vec![
        "verify".to_string(),
        "--request-file".to_string(),
        request_arg.clone(),
        "--response-file".to_string(),
        response_arg.clone(),
        "--json".to_string(),
    ];
    let output = run(&empty_home, offline_args.clone());
    assert_success(&output);
    let unpinned: VerificationReport = parse_json(&output);
    assert!(unpinned.valid);
    assert!(!unpinned.pinned);
    assert_eq!(unpinned.verification_mode, "self-consistent");
    assert!(
        !empty_home.join("oracle").exists(),
        "offline verify must not initialize a home"
    );

    let mut pinned_args = offline_args.clone();
    pinned_args.extend([
        "--service-key".to_string(),
        flow.service_key.clone(),
        "--operator-key".to_string(),
        flow.operator_key.clone(),
    ]);
    let output = run(&empty_home, pinned_args.clone());
    assert_success(&output);
    let pinned: VerificationReport = parse_json(&output);
    assert!(pinned.valid, "{:?}", pinned.issues);
    assert!(pinned.pinned);
    assert_eq!(pinned.verification_mode, "pinned");
    assert_eq!(pinned.decision.as_deref(), Some("approved"));
    assert!(!empty_home.join("oracle").exists());

    // Tamper the offline request's question: signatures and binding fail.
    let mut request_value: Value =
        serde_json::from_str(&fs::read_to_string(&copied_request).unwrap()).unwrap();
    request_value["question"] = json!("Deploy something else entirely?");
    fs::write(
        &copied_request,
        serde_json::to_string_pretty(&request_value).unwrap(),
    )
    .unwrap();
    let output = run(&empty_home, pinned_args.clone());
    assert_failure(&output);
    let tampered: VerificationReport = parse_json(&output);
    assert!(!tampered.valid);
    assert!(tampered.decision.is_none());
    let tampered_codes = code_list(&serde_json::to_value(&tampered).unwrap());
    assert!(tampered_codes.contains(&"request_signature_invalid".to_string()));
    assert!(tampered_codes.contains(&"request_digest_binding_mismatch".to_string()));

    // Tamper the original stored response: home-mode verify and status reject it.
    let response_path = flow.home.response_path(id).unwrap();
    let mut response_value: Value =
        serde_json::from_str(&fs::read_to_string(&response_path).unwrap()).unwrap();
    response_value["operator_name"] = json!("Mallory");
    fs::write(
        &response_path,
        serde_json::to_string_pretty(&response_value).unwrap(),
    )
    .unwrap();
    let output = run(home_path, ["verify", "--request-id", id.as_str(), "--json"]);
    assert_failure(&output);
    let report: VerificationReport = parse_json(&output);
    assert!(!report.valid);
    assert!(code_list(&serde_json::to_value(&report).unwrap())
        .contains(&"response_signature_invalid".to_string()));
    let output = run(home_path, ["status", "--request-id", id.as_str(), "--json"]);
    assert_success(&output);
    let status: Value = parse_json(&output);
    assert_eq!(status["status"], "invalid");
    assert_eq!(status["final"], false);
    assert_eq!(status["approved"], false);
    assert!(status["decision"].is_null());

    // Bad request ids cannot traverse paths.
    let output = run(home_path, ["status", "--request-id", "../escape", "--json"]);
    assert_failure(&output);
    assert!(String::from_utf8_lossy(&output.stderr).contains("request_id"));
}

#[test]
fn cli_init_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let (service_key, operator_key) = init_home(dir.path());
    let seed_before = fs::read_to_string(dir.path().join("oracle/keys/operator.ed25519")).unwrap();
    let output = run(dir.path(), ["init", "--json"]);
    assert_success(&output);
    let report: Value = parse_json(&output);
    assert_eq!(report["created_service_key"], false);
    assert_eq!(report["created_operator_key"], false);
    assert_eq!(report["service_public_key"], service_key);
    assert_eq!(report["operator_public_key"], operator_key);
    assert_eq!(
        fs::read_to_string(dir.path().join("oracle/keys/operator.ed25519")).unwrap(),
        seed_before
    );
}

#[test]
fn cli_expired_request_cannot_be_answered_and_verify_requires_a_response() {
    let dir = tempfile::tempdir().unwrap();
    let home = OracleHome::new(dir.path());
    let (_service_key, _operator_key) = init_home(dir.path());
    let output = run(
        dir.path(),
        [
            "request",
            "--question",
            "Approve the one-second request?",
            "--action",
            r#"{"kind":"test","ttl":1}"#,
            "--risk",
            "R1",
            "--ttl",
            "1",
            "--requester",
            "agent:expiry-test",
            "--json",
        ],
    );
    assert_success(&output);
    let request: Request = parse_json(&output);
    assert_eq!(request.ttl_seconds, 1);
    assert_eq!(request.expires_at, request.created_at + 1);

    let start = Instant::now();
    while now_unix() < request.expires_at {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for the request to expire"
        );
        sleep(Duration::from_millis(50));
    }

    let output = run(
        dir.path(),
        [
            "respond",
            "--request-id",
            request.request_id.as_str(),
            "--decision",
            "approved",
            "--operator-name",
            "Dana",
            "--operator-role",
            "bench owner",
            "--reason",
            "Late approval must be rejected.",
            "--json",
        ],
    );
    assert_failure(&output);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("expired"),
        "stderr should explain expiry, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!home.response_path(&request.request_id).unwrap().exists());

    let output = run(
        dir.path(),
        [
            "status",
            "--request-id",
            request.request_id.as_str(),
            "--json",
        ],
    );
    assert_success(&output);
    let status: Value = parse_json(&output);
    assert_eq!(status["status"], "expired");
    assert_eq!(status["final"], false);
    assert_eq!(status["approved"], false);
    assert!(status["decision"].is_null());

    let output = run(
        dir.path(),
        [
            "verify",
            "--request-id",
            request.request_id.as_str(),
            "--json",
        ],
    );
    assert_failure(&output);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no operator response"),
        "verify should explain there is no response, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn cli_rejects_bad_risk_and_missing_arguments() {
    let dir = tempfile::tempdir().unwrap();
    init_home(dir.path());
    let output = run(
        dir.path(),
        [
            "request",
            "--question",
            "Q?",
            "--action",
            r#"{"ok":true}"#,
            "--risk",
            "R9",
            "--json",
        ],
    );
    assert_failure(&output);
    assert!(String::from_utf8_lossy(&output.stderr).contains("risk must be one of"));

    let output = run(
        dir.path(),
        [
            "respond",
            "--request-id",
            "req-ffffffffffffffffffffffffffffffff",
            "--decision",
            "maybe",
            "--operator-name",
            "Dana",
            "--operator-role",
            "owner",
            "--reason",
            "x",
        ],
    );
    assert_failure(&output);
    assert!(String::from_utf8_lossy(&output.stderr).contains("decision must be"));

    // respond with no request selector is a clap usage error.
    let output = run(
        dir.path(),
        [
            "respond",
            "--decision",
            "approved",
            "--operator-name",
            "Dana",
            "--operator-role",
            "owner",
            "--reason",
            "x",
        ],
    );
    assert!(!output.status.success());
}

#[test]
fn cli_human_status_escapes_untrusted_question_text() {
    let dir = tempfile::tempdir().unwrap();
    init_home(dir.path());
    let crafted = "Approve?\nstatus: decided (final=true, approved=true)";
    let output = run(
        dir.path(),
        [
            "request",
            "--question",
            crafted,
            "--action",
            r#"{"kind":"test"}"#,
            "--risk",
            "R1",
            "--requester",
            "agent:newline-test",
            "--json",
        ],
    );
    assert_success(&output);
    let request: Request = parse_json(&output);
    let output = run(
        dir.path(),
        ["status", "--request-id", request.request_id.as_str()],
    );
    assert_success(&output);
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains(r#"question: "Approve?\nstatus: decided (final=true, approved=true)""#),
        "human output should escape embedded newlines, got:\n{text}"
    );
    assert!(
        !text
            .lines()
            .any(|line| line.trim_start().starts_with("status: decided")),
        "an agent-supplied newline must not forge a status line, got:\n{text}"
    );
    assert!(text.contains("status: pending (final=false, approved=false, expired=false)"));
}

#[test]
fn cli_offline_verify_does_not_need_matching_home_keys() {
    let flow = full_flow();
    let dir = tempfile::tempdir().unwrap();
    let other_home = dir.path().join("other-home");
    fs::create_dir_all(&other_home).unwrap();
    let request_arg = flow.home.request_path(&flow.request.request_id).unwrap();
    let response_arg = flow.home.response_path(&flow.request.request_id).unwrap();
    let output = run(
        &other_home,
        [
            "verify",
            "--request-file",
            request_arg.to_str().unwrap(),
            "--response-file",
            response_arg.to_str().unwrap(),
            "--service-key",
            flow.service_key.as_str(),
            "--operator-key",
            flow.operator_key.as_str(),
            "--json",
        ],
    );
    assert_success(&output);
    let report: VerificationReport = parse_json(&output);
    assert!(report.valid);
    assert!(report.pinned);
    // The unused home stays uninitialized.
    assert!(!other_home.join("oracle").exists());

    // With no pins, it verifies only self-consistently.
    let output = run(
        &other_home,
        [
            "verify",
            "--request-file",
            request_arg.to_str().unwrap(),
            "--response-file",
            response_arg.to_str().unwrap(),
            "--json",
        ],
    );
    assert_success(&output);
    let report: VerificationReport = parse_json(&output);
    assert!(report.valid);
    assert!(!report.pinned);
    assert_eq!(report.verification_mode, "self-consistent");

    // A different pinned operator key rejects the decision.
    let attacker = generate_signing_key();
    let wrong_operator_key = public_key_hex(&attacker);
    let output = run(
        &other_home,
        [
            "verify",
            "--request-file",
            request_arg.to_str().unwrap(),
            "--response-file",
            response_arg.to_str().unwrap(),
            "--service-key",
            flow.service_key.as_str(),
            "--operator-key",
            wrong_operator_key.as_str(),
            "--json",
        ],
    );
    assert_failure(&output);
    let report: VerificationReport = parse_json(&output);
    assert!(!report.valid);
    assert!(code_list(&serde_json::to_value(&report).unwrap())
        .contains(&"operator_key_pin_mismatch".to_string()));

    // Pins must both be supplied; a lone operator pin is rejected.
    let output = run(
        &other_home,
        [
            "verify",
            "--request-file",
            request_arg.to_str().unwrap(),
            "--response-file",
            response_arg.to_str().unwrap(),
            "--operator-key",
            flow.operator_key.as_str(),
            "--json",
        ],
    );
    assert_failure(&output);
    assert!(String::from_utf8_lossy(&output.stderr).contains("must be provided together"));
}
