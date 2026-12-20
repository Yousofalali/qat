//! Incident-bundle learning, verification and issuer pinning.

use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use qat_immunity::{
    learn_from_incident, load_pinned_incident_bundle, verify_incident_bundle,
    INCIDENT_BUNDLE_FORMAT,
};
use serde_json::Value;

fn temp_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "qat-immunity-{tag}-{}-{}.json",
        std::process::id(),
        tag.len()
    ))
}

#[test]
fn learn_verify_and_pin_roundtrip() {
    let signing = SigningKey::from_bytes(&[3u8; 32]);
    let (bundle, hash) =
        learn_from_incident("..%2f..%2fetc/passwd", "read_file", &signing, "test").expect("learn");
    assert_eq!(bundle["format"], INCIDENT_BUNDLE_FORMAT);
    assert_eq!(hash.len(), 64);
    let verified = verify_incident_bundle(&bundle).expect("verify");
    assert_eq!(verified.incident, "..%2f..%2fetc/passwd");
    assert_eq!(verified.bundle_hash, hash);
    assert_eq!(verified.rule.family.as_str(), "path_traversal");

    let path = temp_path("roundtrip");
    std::fs::write(&path, serde_json::to_string_pretty(&bundle).unwrap()).unwrap();
    let issuer = hex::encode(signing.verifying_key().to_bytes());
    let loaded = load_pinned_incident_bundle(&path, &issuer).expect("pinned load");
    assert_eq!(loaded.bundle_hash, hash);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn unexplained_incident_is_refused() {
    let signing = SigningKey::from_bytes(&[3u8; 32]);
    let error = learn_from_incident("notes/todo.txt", "read_file", &signing, "test")
        .expect_err("benign path must not invent a detector");
    let message = format!("{error:#}");
    assert!(
        message.contains("does not match a vetted family"),
        "unexpected error: {message}"
    );
}

#[test]
fn tampered_or_wrong_issuer_bundle_is_refused() {
    let signing = SigningKey::from_bytes(&[3u8; 32]);
    let other = SigningKey::from_bytes(&[4u8; 32]);
    let (mut bundle, _) =
        learn_from_incident("a\r\nX-Injected: 1", "fetch_url", &signing, "test").expect("learn");
    bundle["incident"] = Value::String("notes/todo.txt".to_string());
    assert!(
        verify_incident_bundle(&bundle).is_err(),
        "tampered incident must fail signature or re-derivation"
    );

    let (bundle, _) =
        learn_from_incident("a\r\nX-Injected: 1", "fetch_url", &signing, "test").expect("learn");
    let path = temp_path("issuer");
    std::fs::write(&path, serde_json::to_string_pretty(&bundle).unwrap()).unwrap();
    let wrong = hex::encode(other.verifying_key().to_bytes());
    let error = load_pinned_incident_bundle(&path, &wrong).expect_err("wrong issuer must fail");
    let message = format!("{error:#}");
    assert!(
        message.contains("not by the pinned issuer"),
        "unexpected error: {message}"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn resigning_a_rule_that_does_not_follow_from_the_incident_is_refused() {
    let signing = SigningKey::from_bytes(&[5u8; 32]);
    let (mut bundle, _) =
        learn_from_incident("..\\..\\windows\\win.ini", "read_file", &signing, "test")
            .expect("learn");
    bundle["family"] = Value::String("smuggling".to_string());
    bundle["rule_wire"] = Value::String("incident:smuggling".to_string());
    qat_immunity::sign_bundle_value(&mut bundle, &signing).expect("re-sign");
    let error = verify_incident_bundle(&bundle).expect_err("re-signed wrong family must fail");
    let message = format!("{error:#}");
    assert!(
        message.contains("does not match") || message.contains("re-derived"),
        "unexpected error: {message}"
    );
}
