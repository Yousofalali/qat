//! End-to-end tests for the qat-exec capability kernel.
//!
//! The clock is fixed (`NOW_US`) and every certificate is signed with a fixed
//! test key, so all decisions are deterministic.

use ed25519_dalek::SigningKey;
use qat_exec::{
    capability_request_hash, execute, execute_at, module_sha256_hex, now_unix_us,
    DecisionCertificate, DenyCode, ExecError, ExecLimits, RunOutcome, ACTION_CONSTANT, ACTION_NOW,
    CAP_CONSTANT,
};

const FS_PROBE: &str = include_str!("fixtures/fs_probe.wat");
const CAP_CONSTANT_WAT: &str = include_str!("fixtures/cap_constant.wat");
const CAP_CONSTANT_OTHER_WAT: &str = include_str!("fixtures/cap_constant_other.wat");
const CAP_NOW_WAT: &str = include_str!("fixtures/cap_now.wat");
const SPIN_WAT: &str = include_str!("fixtures/spin.wat");

const NOW_US: i64 = 1_800_000_000_000_000;
const TTL_US: i64 = 60_000_000;

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x42u8; 32])
}

fn other_key() -> SigningKey {
    SigningKey::from_bytes(&[0x24u8; 32])
}

fn issuer_hex(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

fn mint_cert(
    wasm: &[u8],
    key: &SigningKey,
    action: &str,
    arg: i64,
    allowed: &[&str],
    not_before_us: i64,
    expires_at_us: i64,
) -> Vec<u8> {
    let module_sha256 = module_sha256_hex(wasm);
    let request_hash = capability_request_hash(&module_sha256, action, arg).expect("request hash");
    let cert = DecisionCertificate::sign(
        key,
        "test-cert",
        request_hash,
        allowed.iter().map(|action| action.to_string()).collect(),
        not_before_us,
        expires_at_us,
    )
    .expect("sign certificate");
    serde_json::to_vec(&cert).expect("certificate JSON")
}

fn tamper_signature(cert_json: &[u8]) -> Vec<u8> {
    let mut value: serde_json::Value = serde_json::from_slice(cert_json).unwrap();
    let mut bytes = value["signature"].as_str().unwrap().as_bytes().to_vec();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'0' { b'1' } else { b'0' };
    value["signature"] = serde_json::Value::String(String::from_utf8(bytes).unwrap());
    serde_json::to_vec(&value).unwrap()
}

fn assert_denied(report: &qat_exec::ExecReport, expected_result: i64, code: DenyCode, state: &str) {
    assert_eq!(
        report.outcome,
        RunOutcome::Return {
            result: expected_result
        },
        "report: {report:?}"
    );
    assert_eq!(report.certificate, state);
    assert_eq!(report.capabilities.len(), 1, "report: {report:?}");
    let event = &report.capabilities[0];
    assert!(!event.allowed);
    assert_eq!(event.deny_code, Some(code));
    assert_eq!(event.returned, code.as_i32() as i64);
}

// --- (a) no ambient filesystem authority -----------------------------------

#[test]
fn wasi_filesystem_is_denied_without_preopens() {
    let report = execute_at(
        FS_PROBE.as_bytes(),
        None,
        None,
        NOW_US,
        &ExecLimits::default(),
    )
    .expect("the WASI guest should run to its proc_exit");
    // path_open(fd=3, ...) with no preopens fails with WASI EBADF (8); the
    // guest exits with that errno. Exit 0 would mean a path was opened.
    assert_eq!(
        report.outcome,
        RunOutcome::Exit { code: 8 },
        "expected WASI EBADF from path_open with no preopens; report: {report:?}"
    );
    assert!(report.capabilities.is_empty());
    assert_eq!(report.certificate, "missing_cert");
}

// --- (b) gated capability without a certificate -----------------------------

#[test]
fn gated_capability_without_certificate_is_denied() {
    let report = execute_at(
        CAP_CONSTANT_WAT.as_bytes(),
        None,
        Some(&issuer_hex(&signing_key())),
        NOW_US,
        &ExecLimits::default(),
    )
    .unwrap();
    assert_denied(&report, -1, DenyCode::MissingCert, "missing_cert");
    assert_eq!(report.capabilities[0].action, ACTION_CONSTANT);
    assert_eq!(report.capabilities[0].arg, 0);
}

#[test]
fn certificate_without_a_pinned_issuer_key_is_denied() {
    let wasm = CAP_CONSTANT_WAT.as_bytes();
    let key = signing_key();
    let cert = mint_cert(
        wasm,
        &key,
        ACTION_CONSTANT,
        0,
        &[ACTION_CONSTANT],
        NOW_US - TTL_US,
        NOW_US + TTL_US,
    );
    // No --issuer-key: the certificate is never trusted on its own word.
    let report = execute_at(wasm, Some(&cert), None, NOW_US, &ExecLimits::default()).unwrap();
    assert_denied(&report, -3, DenyCode::UntrustedIssuer, "untrusted_issuer");

    // A different pinned issuer key must not trust this certificate either.
    let report = execute_at(
        wasm,
        Some(&cert),
        Some(&issuer_hex(&other_key())),
        NOW_US,
        &ExecLimits::default(),
    )
    .unwrap();
    assert_denied(&report, -3, DenyCode::UntrustedIssuer, "untrusted_issuer");
}

// --- (c) valid certificate allows the gated capability ----------------------

#[test]
fn valid_certificate_allows_gated_constant() {
    let wasm = CAP_CONSTANT_WAT.as_bytes();
    let key = signing_key();
    let cert = mint_cert(
        wasm,
        &key,
        ACTION_CONSTANT,
        0,
        &[ACTION_CONSTANT],
        NOW_US - TTL_US,
        NOW_US + TTL_US,
    );
    let report = execute_at(
        wasm,
        Some(&cert),
        Some(&issuer_hex(&key)),
        NOW_US,
        &ExecLimits::default(),
    )
    .unwrap();
    assert_eq!(
        report.outcome,
        RunOutcome::Return {
            result: CAP_CONSTANT as i64
        }
    );
    assert_eq!(report.outcome, RunOutcome::Return { result: 20820 });
    assert_eq!(report.certificate, "valid");
    let event = &report.capabilities[0];
    assert!(event.allowed);
    assert_eq!(event.deny_code, None);
    assert_eq!(event.action, ACTION_CONSTANT);
    assert_eq!(event.returned, 20820);
    assert!(report.fuel_consumed > 0);
}

#[test]
fn valid_certificate_allows_gated_clock() {
    let wasm = CAP_NOW_WAT.as_bytes();
    let key = signing_key();
    let cert = mint_cert(
        wasm,
        &key,
        ACTION_NOW,
        0,
        &[ACTION_NOW],
        NOW_US - TTL_US,
        NOW_US + TTL_US,
    );
    let report = execute_at(
        wasm,
        Some(&cert),
        Some(&issuer_hex(&key)),
        NOW_US,
        &ExecLimits::default(),
    )
    .unwrap();
    assert_eq!(
        report.outcome,
        RunOutcome::Return {
            result: NOW_US / 1_000_000
        }
    );
    assert_eq!(report.certificate, "valid");
    assert!(report.capabilities[0].allowed);
    assert_eq!(report.capabilities[0].returned, NOW_US / 1_000_000);
}

#[test]
fn execute_uses_the_real_host_clock() {
    let now_us = now_unix_us();
    let wasm = CAP_CONSTANT_WAT.as_bytes();
    let key = signing_key();
    let cert = mint_cert(
        wasm,
        &key,
        ACTION_CONSTANT,
        0,
        &[ACTION_CONSTANT],
        now_us - 5_000_000,
        now_us + TTL_US,
    );
    let report = execute(
        wasm,
        Some(&cert),
        Some(&issuer_hex(&key)),
        &ExecLimits::default(),
    )
    .unwrap();
    assert_eq!(
        report.outcome,
        RunOutcome::Return {
            result: CAP_CONSTANT as i64
        }
    );
    assert_eq!(report.certificate, "valid");
}

// --- (d) expired certificate ------------------------------------------------

#[test]
fn expired_certificate_is_denied() {
    let wasm = CAP_CONSTANT_WAT.as_bytes();
    let key = signing_key();
    let cert = mint_cert(
        wasm,
        &key,
        ACTION_CONSTANT,
        0,
        &[ACTION_CONSTANT],
        NOW_US - 2 * TTL_US,
        NOW_US - 1,
    );
    let report = execute_at(
        wasm,
        Some(&cert),
        Some(&issuer_hex(&key)),
        NOW_US,
        &ExecLimits::default(),
    )
    .unwrap();
    assert_denied(&report, -5, DenyCode::Expired, "expired");
    assert_eq!(report.capabilities[0].action, ACTION_CONSTANT);
}

#[test]
fn certificate_not_yet_valid_is_denied() {
    let wasm = CAP_CONSTANT_WAT.as_bytes();
    let key = signing_key();
    let cert = mint_cert(
        wasm,
        &key,
        ACTION_CONSTANT,
        0,
        &[ACTION_CONSTANT],
        NOW_US + 1,
        NOW_US + TTL_US,
    );
    let report = execute_at(
        wasm,
        Some(&cert),
        Some(&issuer_hex(&key)),
        NOW_US,
        &ExecLimits::default(),
    )
    .unwrap();
    assert_denied(&report, -6, DenyCode::NotYetValid, "not_yet_valid");
}

// --- signature, scope and request binding -----------------------------------

#[test]
fn tampered_signature_is_denied() {
    let wasm = CAP_CONSTANT_WAT.as_bytes();
    let key = signing_key();
    let cert = mint_cert(
        wasm,
        &key,
        ACTION_CONSTANT,
        0,
        &[ACTION_CONSTANT],
        NOW_US - TTL_US,
        NOW_US + TTL_US,
    );
    let tampered = tamper_signature(&cert);
    let report = execute_at(
        wasm,
        Some(&tampered),
        Some(&issuer_hex(&key)),
        NOW_US,
        &ExecLimits::default(),
    )
    .unwrap();
    assert_denied(&report, -4, DenyCode::BadSignature, "bad_signature");
}

#[test]
fn action_outside_allowed_scope_is_denied() {
    let wasm = CAP_CONSTANT_WAT.as_bytes();
    let key = signing_key();
    // The request hash matches this exact `constant` request, but the
    // certificate's scope covers only `now`.
    let cert = mint_cert(
        wasm,
        &key,
        ACTION_CONSTANT,
        0,
        &[ACTION_NOW],
        NOW_US - TTL_US,
        NOW_US + TTL_US,
    );
    let report = execute_at(
        wasm,
        Some(&cert),
        Some(&issuer_hex(&key)),
        NOW_US,
        &ExecLimits::default(),
    )
    .unwrap();
    assert_denied(&report, -7, DenyCode::ActionNotAllowed, "valid");
}

#[test]
fn request_hash_mismatch_is_denied() {
    let key = signing_key();
    let issuer = issuer_hex(&key);

    // A certificate minted for another module must not authorize this module.
    let cert_for_other_module = mint_cert(
        CAP_CONSTANT_OTHER_WAT.as_bytes(),
        &key,
        ACTION_CONSTANT,
        0,
        &[ACTION_CONSTANT],
        NOW_US - TTL_US,
        NOW_US + TTL_US,
    );
    let report = execute_at(
        CAP_CONSTANT_WAT.as_bytes(),
        Some(&cert_for_other_module),
        Some(&issuer),
        NOW_US,
        &ExecLimits::default(),
    )
    .unwrap();
    assert_denied(&report, -8, DenyCode::RequestHashMismatch, "valid");

    // A certificate minted for `now` does not authorize the `constant` request,
    // even when its scope lists `constant`.
    let cert_for_other_action = mint_cert(
        CAP_CONSTANT_WAT.as_bytes(),
        &key,
        ACTION_NOW,
        0,
        &[ACTION_CONSTANT, ACTION_NOW],
        NOW_US - TTL_US,
        NOW_US + TTL_US,
    );
    let report = execute_at(
        CAP_CONSTANT_WAT.as_bytes(),
        Some(&cert_for_other_action),
        Some(&issuer),
        NOW_US,
        &ExecLimits::default(),
    )
    .unwrap();
    assert_denied(&report, -8, DenyCode::RequestHashMismatch, "valid");
}

#[test]
fn malformed_certificate_is_denied() {
    let wasm = CAP_CONSTANT_WAT.as_bytes();
    let key = signing_key();
    let report = execute_at(
        wasm,
        Some(b"{ this is not a certificate"),
        Some(&issuer_hex(&key)),
        NOW_US,
        &ExecLimits::default(),
    )
    .unwrap();
    assert_denied(&report, -2, DenyCode::InvalidCert, "invalid_cert");
}

#[test]
fn unknown_host_import_is_rejected() {
    // Only the three documented imports exist: WASI preview1 and qat:cap.{constant,now}.
    let wat = br#"(module
        (import "qat:cap" "read" (func (result i32)))
        (func (export "run") (result i64) (i64.const 0)))"#;
    let result = execute_at(wat, None, None, NOW_US, &ExecLimits::default());
    assert!(
        result.is_err(),
        "unknown host capability import must not be linked: {result:?}"
    );
}

// --- certificate primitives --------------------------------------------------

#[test]
fn certificate_signature_verifies_and_rejects_tampering() {
    let key = signing_key();
    let wasm = CAP_CONSTANT_WAT.as_bytes();
    let sha = module_sha256_hex(wasm);
    let hash = capability_request_hash(&sha, ACTION_CONSTANT, 0).unwrap();
    let cert = DecisionCertificate::sign(
        &key,
        "id-1",
        hash,
        vec![ACTION_CONSTANT.to_string()],
        NOW_US - 1,
        NOW_US + TTL_US,
    )
    .unwrap();
    assert!(cert
        .signing_payload()
        .unwrap()
        .starts_with(b"qat-exec.decision.v1\0"));
    cert.verify_signature(&key.verifying_key()).unwrap();
    assert!(cert.verify_signature(&other_key().verifying_key()).is_err());

    let mut changed = cert.clone();
    changed.allowed_actions.push(ACTION_NOW.to_string());
    assert!(changed.verify_signature(&key.verifying_key()).is_err());

    let parsed: DecisionCertificate =
        serde_json::from_slice(&serde_json::to_vec(&cert).unwrap()).unwrap();
    assert_eq!(parsed, cert);
}

#[test]
fn request_hash_binds_module_action_and_argument() {
    let sha = module_sha256_hex(CAP_CONSTANT_WAT.as_bytes());
    let hash = capability_request_hash(&sha, ACTION_CONSTANT, 0).unwrap();
    assert_eq!(hash.len(), 64);
    assert_eq!(
        hash,
        capability_request_hash(&sha, ACTION_CONSTANT, 0).unwrap()
    );
    assert_ne!(
        hash,
        capability_request_hash(&sha, ACTION_CONSTANT, 1).unwrap()
    );
    assert_ne!(hash, capability_request_hash(&sha, ACTION_NOW, 0).unwrap());
    assert_ne!(
        hash,
        capability_request_hash(
            &module_sha256_hex(CAP_CONSTANT_OTHER_WAT.as_bytes()),
            ACTION_CONSTANT,
            0
        )
        .unwrap()
    );
    assert!(capability_request_hash("not-a-sha256", ACTION_CONSTANT, 0).is_err());
}

// --- resource limits ---------------------------------------------------------

#[test]
fn fuel_exhaustion_is_reported_as_a_limit_error() {
    let limits = ExecLimits {
        fuel: 100_000,
        ..ExecLimits::default()
    };
    let error = execute_at(SPIN_WAT.as_bytes(), None, None, NOW_US, &limits).unwrap_err();
    match error {
        ExecError::Limit(message) => assert!(message.contains("fuel"), "unexpected: {message}"),
        other => panic!("expected a fuel limit error, got {other:?}"),
    }
}

#[test]
fn wall_clock_timeout_is_reported_as_a_limit_error() {
    let limits = ExecLimits {
        fuel: 1_000_000_000_000,
        wall_timeout_ms: 100,
        ..ExecLimits::default()
    };
    let error = execute_at(SPIN_WAT.as_bytes(), None, None, NOW_US, &limits).unwrap_err();
    match error {
        ExecError::Limit(message) => assert!(message.contains("timeout"), "unexpected: {message}"),
        other => panic!("expected a timeout limit error, got {other:?}"),
    }
}
