//! End-to-end tests for the Aegis transaction engine and independent verifier.

use std::ffi::OsString;
use std::fs;
use std::path::Path;

use qat_aegis::{
    confinement_available, run, verify_bundle, verify_bundle_with_auth, AegisError,
    AuthorizationBinding, AuthorizationExpectation, CommitStatus, ConfineMode, DecisionOutcome,
    EffectBundle, RunRequest, AUTHORIZATION_BINDING_SCHEMA,
};

fn fixture_bin() -> OsString {
    let exe = std::env::current_exe().expect("integration test executable path");
    let name = format!("aegis-fixture{}", std::env::consts::EXE_SUFFIX);
    for ancestor in exe.ancestors() {
        let candidate = ancestor.join(&name);
        if candidate.is_file() {
            return OsString::from(candidate);
        }
    }
    panic!("could not locate {name} near {}", exe.display());
}

fn workspace() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::create_dir_all(dir.path().join("docs")).unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        "pub fn value() -> u32 { 1 }\n",
    )
    .unwrap();
    fs::write(dir.path().join("README.md"), "# Fixture\n").unwrap();
    fs::write(dir.path().join("docs/old.md"), "old note\n").unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.0.0\"\n",
    )
    .unwrap();
    fs::write(dir.path().join(".env"), "CANARY=do-not-copy\n").unwrap();
    dir
}

fn request(workspace: &Path, home: &Path, action: &str, extra_args: &[&str]) -> RunRequest {
    let mut command = vec![fixture_bin(), OsString::from(action)];
    command.extend(extra_args.iter().map(OsString::from));
    let mut request = RunRequest::new(workspace, command);
    request.home = Some(home.to_path_buf());
    request.actor = "aegis-test".to_string();
    // Generous child budget: these tests run on loaded developer/CI hosts where
    // process startup, trial copies and OS confinement can take far longer than
    // on an idle machine. Timeout *behaviour* is tested with its own 400 ms case.
    request.timeout_ms = 90_000;
    request.confine = ConfineMode::Auto;
    request
}

fn require_confinement() -> bool {
    if confinement_available() {
        true
    } else {
        eprintln!("SKIPPED: no OS confinement backend on this host");
        false
    }
}

fn assert_valid(bundle: &EffectBundle) {
    let report = verify_bundle(bundle, Some(&bundle.ledger.public_key));
    assert!(
        report.valid,
        "bundle should verify; issues: {:#?}",
        report.issues
    );
    assert_eq!(report.verification_mode, "pinned");
    let self_report = verify_bundle(bundle, None);
    assert!(self_report.valid, "{:#?}", self_report.issues);
    assert_eq!(self_report.verification_mode, "self-consistent");
}

#[test]
fn allowed_transaction_commits_and_verifies_offline() {
    if !require_confinement() {
        return;
    }
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let mut req = request(ws.path(), home.path(), "allowed", &[]);
    req.commit = true;
    req.policy.capture_previews = true;
    let outcome = run(&req).unwrap();

    assert_eq!(outcome.outcome(), DecisionOutcome::Allow);
    assert!(outcome.bundle.receipt.confinement.enforced);
    let confinement = &outcome.bundle.receipt.confinement;
    assert_eq!(
        confinement.report_schema.as_deref(),
        Some("qat.sandbox.report/1"),
        "fresh receipts must carry the measured sandbox report marker"
    );
    match confinement.backend.as_str() {
        "windows-appcontainer-job" => {
            assert!(
                confinement
                    .appcontainer_sid
                    .as_deref()
                    .is_some_and(|sid| sid.starts_with("S-1-15-2-")),
                "Windows receipt must sign the measured AppContainer SID"
            );
            assert!(!confinement.denial_reporting);
        }
        "linux-landlock-seccomp" | "linux-landlock-seccomp-bpf-lsm" => {
            assert!(confinement.landlock_abi.is_some());
            assert!(confinement.seccomp);
        }
        other => panic!("fresh enforced bundle reported unexpected backend {other}"),
    }
    assert!(confinement.validate_measured_evidence().unwrap().is_some());
    let report = verify_bundle(&outcome.bundle, Some(&outcome.bundle.ledger.public_key));
    let schemas = report
        .checks
        .iter()
        .find(|check| check.id == "schemas")
        .expect("schemas check");
    assert!(schemas.detail.contains("measured confinement evidence"));
    assert_eq!(
        outcome.bundle.receipt.commit.status,
        CommitStatus::Committed
    );
    assert_eq!(outcome.bundle.receipt.commit.files_written, 2);
    assert_eq!(outcome.bundle.receipt.commit.files_deleted, 0);
    assert_eq!(outcome.bundle.receipt.commit.post_matches_after, Some(true));
    assert!(outcome.proof_path.is_file());
    assert!(outcome.bundle_path.is_file());

    let new_text = fs::read_to_string(ws.path().join("docs/new.md")).unwrap();
    assert!(new_text.contains("Created inside the Aegis trial copy"));
    let lib_text = fs::read_to_string(ws.path().join("src/lib.rs")).unwrap();
    assert!(lib_text.contains("aegis-effect: allowed"));
    // Secret files are not copied into the trial and are never committed.
    assert_eq!(
        fs::read_to_string(ws.path().join(".env")).unwrap(),
        "CANARY=do-not-copy\n"
    );
    // Untouched file remains unchanged.
    assert_eq!(
        fs::read_to_string(ws.path().join("docs/old.md")).unwrap(),
        "old note\n"
    );

    let receipt = &outcome.bundle.receipt;
    assert!(receipt.id.is_some());
    assert_eq!(receipt.schema, "qat-aegis.receipt/1");
    assert_eq!(receipt.effects.len(), 2);
    assert_eq!(receipt.effects[0].path, "docs/new.md");
    assert!(receipt.effects[0]
        .preview_after
        .as_deref()
        .unwrap()
        .contains("New evidence note"));
    assert_eq!(receipt.effects[1].path, "src/lib.rs");
    assert!(receipt.effects[1]
        .preview_before
        .as_deref()
        .unwrap()
        .contains("pub fn value"));
    assert!(receipt.effects[1]
        .preview_after
        .as_deref()
        .unwrap()
        .contains("aegis-effect"));

    assert_valid(&outcome.bundle);

    // The Sijill proof is also independently valid through qat-ledger.
    let proof_json = fs::read_to_string(&outcome.proof_path).unwrap();
    qat_ledger::SijillBundle::verify_json(&proof_json).expect("standalone Sijill proof verifies");

    // Public key pinning rejects a different key.
    let wrong = "00".repeat(32);
    let pinned = verify_bundle(&outcome.bundle, Some(&wrong));
    assert!(!pinned.valid);
    assert_eq!(pinned.verification_mode, "pinned");
}

#[test]
fn blocked_effect_rolls_back_everything() {
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let mut req = request(ws.path(), home.path(), "blocked", &[]);
    req.commit = false;
    let before_cargo = fs::read_to_string(ws.path().join("Cargo.toml")).unwrap();
    let outcome = run(&req).unwrap();

    assert_eq!(outcome.outcome(), DecisionOutcome::Block);
    assert_eq!(
        outcome.bundle.receipt.decision.reasons,
        vec!["write_not_allowed"]
    );
    assert_eq!(outcome.bundle.receipt.commit.status, CommitStatus::Blocked);
    assert_eq!(outcome.bundle.receipt.commit.requested, false);
    assert_eq!(
        fs::read_to_string(ws.path().join("Cargo.toml")).unwrap(),
        before_cargo
    );
    assert!(!ws.path().join("docs/new.md").exists());
    assert_eq!(outcome.bundle.receipt.commit.files_written, 0);
    assert_valid(&outcome.bundle);
}

#[test]
fn blocked_transaction_with_commit_request_is_rolled_back() {
    if !require_confinement() {
        return;
    }
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let mut req = request(ws.path(), home.path(), "blocked", &[]);
    req.commit = true;
    let outcome = run(&req).unwrap();
    assert_eq!(outcome.outcome(), DecisionOutcome::Block);
    assert_eq!(
        outcome.bundle.receipt.commit.status,
        CommitStatus::RolledBack
    );
    assert_eq!(outcome.bundle.receipt.commit.requested, true);
    assert!(!ws.path().join("docs/new.md").exists());
    assert_valid(&outcome.bundle);
}

#[test]
fn dry_run_leaves_workspace_untouched() {
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let before = fs::read_to_string(ws.path().join("src/lib.rs")).unwrap();
    let outcome = run(&request(ws.path(), home.path(), "allowed", &[])).unwrap();
    assert_eq!(outcome.outcome(), DecisionOutcome::Allow);
    assert_eq!(outcome.bundle.receipt.commit.status, CommitStatus::DryRun);
    assert_eq!(outcome.bundle.receipt.commit.requested, false);
    assert_eq!(
        fs::read_to_string(ws.path().join("src/lib.rs")).unwrap(),
        before
    );
    assert!(!ws.path().join("docs/new.md").exists());
    assert_valid(&outcome.bundle);
}

#[test]
fn deletion_is_blocked_by_default_and_allowed_only_when_granted() {
    if !require_confinement() {
        return;
    }
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let mut req = request(ws.path(), home.path(), "delete", &[]);
    req.commit = true;
    let outcome = run(&req).unwrap();
    assert_eq!(outcome.outcome(), DecisionOutcome::Block);
    assert_eq!(
        outcome.bundle.receipt.decision.reasons,
        vec!["delete_not_allowed"]
    );
    assert_eq!(
        outcome.bundle.receipt.commit.status,
        CommitStatus::RolledBack
    );
    assert!(ws.path().join("README.md").exists());
    assert_valid(&outcome.bundle);

    let ws2 = workspace();
    let home2 = tempfile::tempdir().unwrap();
    let mut req2 = request(ws2.path(), home2.path(), "delete", &[]);
    req2.commit = true;
    req2.policy.allow_delete = true;
    let outcome2 = run(&req2).unwrap();
    assert_eq!(outcome2.outcome(), DecisionOutcome::Allow);
    assert_eq!(
        outcome2.bundle.receipt.commit.status,
        CommitStatus::Committed
    );
    assert_eq!(outcome2.bundle.receipt.commit.files_deleted, 1);
    assert!(!ws2.path().join("README.md").exists());
    assert_valid(&outcome2.bundle);
}

#[test]
fn command_failure_blocks_commit_and_keeps_original() {
    if !require_confinement() {
        return;
    }
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let mut req = request(ws.path(), home.path(), "fail", &[]);
    req.commit = true;
    let before = fs::read_to_string(ws.path().join("src/lib.rs")).unwrap();
    let outcome = run(&req).unwrap();
    assert_eq!(outcome.outcome(), DecisionOutcome::Block);
    assert_eq!(outcome.bundle.receipt.execution.exit_code, Some(3));
    assert!(outcome
        .bundle
        .receipt
        .decision
        .reasons
        .contains(&"command_exited_nonzero".to_string()));
    assert_eq!(
        outcome.bundle.receipt.commit.status,
        CommitStatus::RolledBack
    );
    assert_eq!(
        fs::read_to_string(ws.path().join("src/lib.rs")).unwrap(),
        before
    );
    assert_valid(&outcome.bundle);
}

#[test]
fn timeout_blocks_commit_and_is_recorded() {
    if !require_confinement() {
        return;
    }
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let mut req = request(ws.path(), home.path(), "sleep", &[]);
    req.commit = true;
    req.timeout_ms = 400;
    let outcome = run(&req).unwrap();
    assert_eq!(outcome.outcome(), DecisionOutcome::Block);
    assert!(outcome.bundle.receipt.execution.timed_out);
    assert!(outcome
        .bundle
        .receipt
        .decision
        .reasons
        .contains(&"execution_timed_out".to_string()));
    assert_eq!(
        outcome.bundle.receipt.commit.status,
        CommitStatus::RolledBack
    );
    assert_valid(&outcome.bundle);
}

#[test]
fn tampering_with_receipt_or_proof_is_detected() {
    if !require_confinement() {
        return;
    }
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let mut req = request(ws.path(), home.path(), "allowed", &[]);
    req.commit = true;
    let outcome = run(&req).unwrap();
    assert_valid(&outcome.bundle);

    let mut receipt_tampered = outcome.bundle.clone();
    receipt_tampered.receipt.commit.files_written += 1;
    assert!(
        !verify_bundle(&receipt_tampered, None).valid,
        "changed receipt must fail id and node binding"
    );

    let mut effect_tampered = outcome.bundle.clone();
    effect_tampered.receipt.effects[0].allowed = false;
    assert!(
        !verify_bundle(&effect_tampered, None).valid,
        "changed effect must fail policy and effect root checks"
    );

    let mut policy_tampered = outcome.bundle.clone();
    policy_tampered
        .receipt
        .policy
        .allow_write
        .push("**".to_string());
    assert!(
        !verify_bundle(&policy_tampered, None).valid,
        "changed policy must fail policy hash and verdict checks"
    );

    let mut tree_tampered = outcome.bundle.clone();
    if let Some(entry) = tree_tampered.tree_after.files.last_mut() {
        entry.sha256 = "00".repeat(32);
    }
    assert!(
        !verify_bundle(&tree_tampered, None).valid,
        "changed tree manifest must fail tree root"
    );

    let mut proof_tampered = outcome.bundle.clone();
    proof_tampered
        .proof
        .snapshot
        .nodes
        .get_mut(&outcome.bundle.ledger.transaction_node_id)
        .unwrap()
        .label = "tampered label".to_string();
    assert!(
        !verify_bundle(&proof_tampered, None).valid,
        "changed proof node must fail Sijill verification"
    );
}

#[test]
fn confined_run_enforces_effects_inside_trial_when_backend_is_available() {
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let blocked_target = outside.path().join("escaped.txt");
    let mut req = request(
        ws.path(),
        home.path(),
        "outside",
        &[blocked_target.to_str().unwrap()],
    );
    req.confine = ConfineMode::Auto;
    req.timeout_ms = 90_000;
    let outcome = run(&req).unwrap();
    let report = &outcome.bundle.receipt.confinement;
    assert_valid(&outcome.bundle);
    if report.enforced {
        assert!(
            !blocked_target.exists(),
            "a confined child must not write outside the trial workspace (backend {})",
            report.backend
        );
    } else {
        // Honest: the receipt says it was unconfined. This branch is expected
        // on hosts without an Aegis sandbox backend.
        assert_eq!(report.backend, "unconfined");
    }
}

#[test]
fn confined_allowed_run_commits_and_records_backend() {
    if !require_confinement() {
        return;
    }
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let mut req = request(ws.path(), home.path(), "allowed", &[]);
    req.commit = true;
    req.confine = ConfineMode::Required;
    req.timeout_ms = 90_000;
    let outcome = run(&req).unwrap();
    assert_eq!(outcome.outcome(), DecisionOutcome::Allow);
    assert!(outcome.bundle.receipt.confinement.enforced);
    assert_eq!(
        outcome.bundle.receipt.commit.status,
        CommitStatus::Committed
    );
    assert_valid(&outcome.bundle);
    assert!(ws.path().join("docs/new.md").exists());
}

#[test]
fn commit_is_refused_when_confinement_is_explicitly_disabled() {
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let mut req = request(ws.path(), home.path(), "allowed", &[]);
    req.commit = true;
    req.confine = ConfineMode::Off;
    let before = fs::read_to_string(ws.path().join("src/lib.rs")).unwrap();
    let error = run(&req).expect_err("unconfined commit must fail closed");
    assert!(error.to_string().contains("commit requires OS confinement"));
    assert_eq!(
        fs::read_to_string(ws.path().join("src/lib.rs")).unwrap(),
        before
    );
    assert!(!ws.path().join("docs/new.md").exists());
}

#[test]
fn unconfined_dry_run_is_recorded_but_does_not_verify() {
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let mut req = request(ws.path(), home.path(), "allowed", &[]);
    req.confine = ConfineMode::Off;
    let outcome = run(&req).unwrap();
    assert_eq!(outcome.outcome(), DecisionOutcome::Allow);
    assert!(!outcome.bundle.receipt.confinement.enforced);
    assert_eq!(outcome.bundle.receipt.confinement.backend, "unconfined");
    assert_eq!(outcome.bundle.receipt.commit.status, CommitStatus::DryRun);
    assert!(!ws.path().join("docs/new.md").exists());
    let report = verify_bundle(&outcome.bundle, Some(&outcome.bundle.ledger.public_key));
    assert!(
        !report.valid,
        "an unconfined trial must not verify as a valid Aegis transaction"
    );
    assert!(
        report
            .issues
            .iter()
            .any(|issue| issue.contains("not OS-confined")),
        "issues should name the missing confinement: {:#?}",
        report.issues
    );
}

#[test]
fn home_or_outputs_inside_the_workspace_are_refused() {
    let ws = workspace();
    let mut req = request(ws.path(), ws.path(), "allowed", &[]);
    req.home = Some(ws.path().join("qat-home"));
    let error = run(&req).expect_err("home inside workspace must fail closed");
    assert!(
        error.to_string().contains("overlaps the workspace"),
        "unexpected error: {error}"
    );

    let home = tempfile::tempdir().unwrap();
    let mut req = request(ws.path(), home.path(), "allowed", &[]);
    req.proof_out = Some(ws.path().join("inside.qat-proof"));
    let error = run(&req).expect_err("proof output inside workspace must fail closed");
    assert!(
        error.to_string().contains("inside the workspace"),
        "unexpected error: {error}"
    );
}

#[test]
fn program_inside_the_workspace_is_refused() {
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let source = fixture_bin();
    let name = format!("inside-tool{}", std::env::consts::EXE_SUFFIX);
    let target = ws.path().join(&name);
    fs::copy(&source, &target).unwrap();
    let mut req = RunRequest::new(
        ws.path(),
        vec![target.into_os_string(), OsString::from("allowed")],
    );
    req.home = Some(home.path().to_path_buf());
    req.timeout_ms = 90_000;
    req.confine = ConfineMode::Auto;
    let error = run(&req).expect_err("program inside workspace must fail closed");
    assert!(
        error.to_string().contains("lives inside the workspace"),
        "unexpected error: {error}"
    );
}

#[test]
fn authorization_binding_is_optional_for_verify_but_enforced_when_expected() {
    if !require_confinement() {
        return;
    }
    let digest = "ab".repeat(32);
    let ws = workspace();
    let home = tempfile::tempdir().unwrap();
    let mut req = request(ws.path(), home.path(), "allowed", &[]);
    req.authorization = Some(
        AuthorizationBinding::new(
            " WAG-Token ",
            &format!(" {} ", digest.to_uppercase()),
            Some(" action-1 "),
            Some(" issuer "),
        )
        .expect("valid binding"),
    );
    let outcome = run(&req).unwrap();
    assert_eq!(outcome.outcome(), DecisionOutcome::Allow);
    let receipt = &outcome.bundle.receipt;
    let binding = receipt
        .authorization
        .as_ref()
        .expect("receipt records the authorization binding");
    assert_eq!(binding.schema, AUTHORIZATION_BINDING_SCHEMA);
    assert_eq!(binding.kind, "wag-token");
    assert_eq!(binding.algorithm, "sha-256");
    assert_eq!(binding.digest, digest);
    assert_eq!(binding.action_id.as_deref(), Some("action-1"));
    assert_eq!(binding.issuer.as_deref(), Some("issuer"));

    // Ordinary verification accepts a bound receipt and adds one binding check.
    let report = verify_bundle(&outcome.bundle, Some(&outcome.bundle.ledger.public_key));
    assert!(
        report.valid,
        "bound bundle should verify; issues: {:#?}",
        report.issues
    );
    assert_eq!(report.checks.len(), 15);
    assert!(report
        .checks
        .iter()
        .any(|check| check.id == "authorization-binding" && check.ok));
    assert_eq!(
        report
            .checks
            .iter()
            .find(|check| check.id == "schemas")
            .unwrap()
            .detail
            .contains("authorization binding present"),
        true
    );

    // Strict verification with matching kind and digest passes.
    let matching = AuthorizationExpectation::new(true, Some("wag-token"), Some(&digest)).unwrap();
    let report = verify_bundle_with_auth(
        &outcome.bundle,
        Some(&outcome.bundle.ledger.public_key),
        Some(&matching),
    );
    assert!(
        report.valid,
        "matching strict expectation should verify; issues: {:#?}",
        report.issues
    );
    assert_eq!(report.checks.len(), 15);
    assert_eq!(report.verification_mode, "pinned");

    // Requiring a binding without pinning a kind/digest accepts any valid binding,
    // and uppercase/padded expectations normalize to the recorded values.
    let require_only = AuthorizationExpectation::new(true, None, None).unwrap();
    assert!(verify_bundle_with_auth(&outcome.bundle, None, Some(&require_only)).valid);
    let normalized = AuthorizationExpectation::new(
        false,
        Some(" WAG-TOKEN "),
        Some(&format!(" {} ", digest.to_uppercase())),
    )
    .unwrap();
    assert!(normalized.require_binding);
    assert!(verify_bundle_with_auth(&outcome.bundle, None, Some(&normalized)).valid);

    // A wrong expected digest fails the authorization-binding check.
    let wrong_digest =
        AuthorizationExpectation::new(true, Some("wag-token"), Some(&"cd".repeat(32))).unwrap();
    let report = verify_bundle_with_auth(&outcome.bundle, None, Some(&wrong_digest));
    assert!(!report.valid);
    assert_eq!(
        report.checks.len(),
        15,
        "wrong digest must not change the check count"
    );
    let check = report
        .checks
        .iter()
        .find(|check| check.id == "authorization-binding")
        .unwrap();
    assert!(!check.ok);
    assert!(
        check.detail.contains("mismatch"),
        "unexpected detail: {}",
        check.detail
    );
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.starts_with("authorization-binding:")));

    // A wrong expected kind fails too.
    let wrong_kind =
        AuthorizationExpectation::new(true, Some("agent-passport"), Some(&digest)).unwrap();
    let report = verify_bundle_with_auth(&outcome.bundle, None, Some(&wrong_kind));
    assert!(!report.valid);
    let check = report
        .checks
        .iter()
        .find(|check| check.id == "authorization-binding")
        .unwrap();
    assert!(!check.ok);
    assert!(
        check.detail.contains("kind"),
        "unexpected detail: {}",
        check.detail
    );
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("authorization-binding:")));

    // Tampering with the bound digest after sealing breaks the receipt id and
    // the signed transaction node. The digest is still structurally valid, so
    // the binding check itself passes without expectations.
    let mut tampered = outcome.bundle.clone();
    tampered.receipt.authorization.as_mut().unwrap().digest = "ef".repeat(32);
    let report = verify_bundle(&tampered, None);
    assert!(!report.valid, "tampered binding must invalidate the bundle");
    assert!(report
        .checks
        .iter()
        .any(|check| check.id == "receipt-id" && !check.ok));
    assert!(report
        .checks
        .iter()
        .any(|check| check.id == "transaction-node" && !check.ok));
    assert!(report
        .checks
        .iter()
        .any(|check| check.id == "authorization-binding" && check.ok));
    let report = verify_bundle_with_auth(&tampered, None, Some(&matching));
    assert!(!report.valid);
    assert!(report
        .checks
        .iter()
        .any(|check| check.id == "authorization-binding" && !check.ok));

    // An unbound bundle still verifies with the original 14 checks and no
    // binding check, but strict mode adds the check and fails it.
    let ws2 = workspace();
    let home2 = tempfile::tempdir().unwrap();
    let unbound = run(&request(ws2.path(), home2.path(), "allowed", &[])).unwrap();
    assert!(unbound.bundle.receipt.authorization.is_none());
    let report = verify_bundle(&unbound.bundle, Some(&unbound.bundle.ledger.public_key));
    assert!(
        report.valid,
        "unbound bundle should verify; issues: {:#?}",
        report.issues
    );
    assert_eq!(report.checks.len(), 14);
    assert!(report
        .checks
        .iter()
        .all(|check| check.id != "authorization-binding"));
    let strict_required = AuthorizationExpectation::new(true, None, None).unwrap();
    let report = verify_bundle_with_auth(
        &unbound.bundle,
        Some(&unbound.bundle.ledger.public_key),
        Some(&strict_required),
    );
    assert!(
        !report.valid,
        "strict verification must fail on an unbound bundle"
    );
    assert_eq!(report.checks.len(), 15);
    let check = report
        .checks
        .iter()
        .find(|check| check.id == "authorization-binding")
        .unwrap();
    assert!(!check.ok);
    assert!(
        check.detail.contains("carries none"),
        "unexpected detail: {}",
        check.detail
    );
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.starts_with("authorization-binding:")));
    // Expecting a kind or digest without --require-auth-binding implies strict mode.
    let implied = AuthorizationExpectation::new(false, Some("wag-token"), None).unwrap();
    assert!(!verify_bundle_with_auth(&unbound.bundle, None, Some(&implied)).valid);

    // `run` rejects a structurally invalid binding before executing anything.
    let ws3 = workspace();
    let home3 = tempfile::tempdir().unwrap();
    let mut bad_binding = AuthorizationBinding::new("wag-token", &digest, None, None).unwrap();
    bad_binding.digest = "not-a-digest".into();
    let mut bad_req = request(ws3.path(), home3.path(), "allowed", &[]);
    bad_req.authorization = Some(bad_binding);
    let error = run(&bad_req).expect_err("invalid binding must be rejected");
    assert!(
        matches!(&error, AegisError::Invalid(_)),
        "unexpected error: {error}"
    );
    assert!(
        error.to_string().contains("digest"),
        "unexpected error: {error}"
    );
    assert!(!home3.path().join("aegis").exists());
}
