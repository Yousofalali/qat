//! End-to-end tests for exact-call approval binding through the public API.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use ed25519_dalek::{Signer, SigningKey};
use qat_approval::*;
use serde_json::{json, Value};

const NOW: i64 = 1_800_000_000;
const NONCE: &str = "0123456789abcdef0123456789abcdef";
const OTHER_NONCE: &str = "fedcba9876543210fedcba9876543210";

/// Golden vectors pin the wire format against accidental drift. The three
/// values below were produced by this implementation from the fixture inputs
/// and must be recomputed deliberately (with a format version bump) if the
/// encoding ever changes.
const GOLDEN_ARGUMENTS_DIGEST: &str =
    "sha256:fabf011dce2e6ea185a344a6a51a1f437b06595d3091df72d7091ee980f601e9";
const GOLDEN_TARGET_STATE_DIGEST: &str =
    "sha256:36d659e653f692fbbacd5f7d39354019519964411f2cf883dddc03d5c1b32d09";
const GOLDEN_APPROVAL_DIGEST: &str =
    "sha256:256e078d334e06273ed2f064fe59490fd88c5281c59ca5c4d23c21ae4f5571bc";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn fixed_digest(hex_digit: &str) -> Digest {
    Digest::parse(&format!("sha256:{}", hex_digit.repeat(32))).unwrap()
}

fn sample_arguments() -> Value {
    json!({
        "path": "/srv/reports/q4.txt",
        "content": "hello, world",
        "overwrite": true,
        "tags": ["q4", "final"],
        "retention_days": 30,
    })
}

fn sample_target_state() -> Value {
    json!({
        "exists": true,
        "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "size": 12,
    })
}

fn envelope() -> ActionEnvelope {
    ActionEnvelope {
        schema: ACTION_ENVELOPE_SCHEMA.to_string(),
        single_use_id: "ec-0123456789abcdef0123456789abcdef".to_string(),
        server: "mcp://files.example".to_string(),
        tool: "write_file".to_string(),
        operation: "fs.write".to_string(),
        arguments_digest: digest_arguments(&sample_arguments()).unwrap(),
        target_state_digest: digest_target_state(
            "file:///srv/reports/q4.txt",
            &sample_target_state(),
        )
        .unwrap(),
        side_effect_class: SideEffectClass::Reversible,
        recipient: Some("owner:ops".to_string()),
        limits: Some(json!({"max_bytes": 4096, "max_calls": 1})),
        expected_postcondition: "file:///srv/reports/q4.txt contains `hello, world`".to_string(),
        policy_digest: fixed_digest("11"),
        issued_at_unix: NOW,
        expires_at_unix: NOW + 600,
    }
}

struct Fixture {
    envelope: ActionEnvelope,
    ticket: ApprovalTicket,
    key: SigningKey,
    nonce: String,
}

/// Envelope valid on `[NOW, NOW + 600)`, ticket valid on `[NOW, NOW + 300)`.
fn fixture() -> Fixture {
    let key = key(7);
    let envelope = envelope();
    let ticket = ApprovalTicket::sign(&key, &envelope, NONCE, NOW, NOW + 300).unwrap();
    Fixture {
        envelope,
        ticket,
        key,
        nonce: NONCE.to_string(),
    }
}

fn assert_code(error: &ApprovalError, expected: &str) {
    assert_eq!(error.code(), expected, "unexpected error: {error:?}");
}

// ---------------------------------------------------------------------------
// Deterministic digests and golden vectors
// ---------------------------------------------------------------------------

#[test]
fn golden_vectors_pin_arguments_target_state_and_approval_digests() {
    let envelope = envelope();
    assert_eq!(
        envelope.arguments_digest.as_str(),
        GOLDEN_ARGUMENTS_DIGEST,
        "arguments digest drifted"
    );
    assert_eq!(
        envelope.target_state_digest.as_str(),
        GOLDEN_TARGET_STATE_DIGEST,
        "target-state digest drifted"
    );
    assert_eq!(
        envelope.approval_digest().unwrap().as_str(),
        GOLDEN_APPROVAL_DIGEST,
        "approval digest drifted"
    );
}

#[test]
fn approval_digest_is_deterministic_and_validation_does_not_mutate() {
    let envelope = envelope();
    let before = envelope.clone();
    let first = envelope.approval_digest().unwrap();
    let second = envelope.approval_digest().unwrap();
    assert_eq!(first, second);
    assert_eq!(envelope, before);
    assert!(first.as_str().starts_with("sha256:"));
    assert_eq!(first.as_str().len(), 7 + 64);

    // The digest is domain-separated: it is not the bare hash of the canonical body.
    let body = envelope.canonical_body_bytes().unwrap();
    assert_ne!(first, Digest::sha256(&body));
    let mut preimage = format!("{APPROVAL_DIGEST_DOMAIN}\n").into_bytes();
    preimage.extend_from_slice(&body);
    assert_eq!(envelope.approval_digest_preimage().unwrap(), preimage);
    assert_eq!(first, Digest::sha256(&preimage));
}

#[test]
fn limits_object_key_order_does_not_change_the_digest() {
    let mut left = envelope();
    left.limits = Some(json!({"max_bytes": 4096, "max_calls": 1}));
    let mut right = envelope();
    right.limits = Some(json!({"max_calls": 1, "max_bytes": 4096}));
    assert_eq!(
        left.approval_digest().unwrap(),
        right.approval_digest().unwrap()
    );
}

#[test]
fn envelope_and_ticket_survive_json_transport_round_trips() {
    let f = fixture();
    let envelope_json = serde_json::to_string(&f.envelope).unwrap();
    let parsed_envelope = ActionEnvelope::from_json(&envelope_json).unwrap();
    assert_eq!(parsed_envelope, f.envelope);
    assert_eq!(
        parsed_envelope.approval_digest().unwrap(),
        f.envelope.approval_digest().unwrap()
    );

    let ticket_json = serde_json::to_string(&f.ticket).unwrap();
    let parsed_ticket = ApprovalTicket::from_json(&ticket_json).unwrap();
    assert_eq!(parsed_ticket, f.ticket);

    let registry = InMemoryRegistry::new();
    verify_and_consume(
        &parsed_envelope,
        &parsed_ticket,
        &f.key.verifying_key(),
        &f.nonce,
        NOW + 10,
        &registry,
    )
    .unwrap();
}

// ---------------------------------------------------------------------------
// Every-field tamper rejection
// ---------------------------------------------------------------------------

#[test]
fn every_envelope_field_change_changes_the_digest_or_fails_validation() {
    let base = envelope();
    let base_digest = base.approval_digest().unwrap();

    let mut mutations: Vec<(&str, ActionEnvelope)> = Vec::new();

    let mut m = base.clone();
    m.schema = "qat-approval.action-envelope/2".to_string();
    mutations.push(("schema", m));

    let mut m = base.clone();
    m.single_use_id = "ec-ffffffffffffffffffffffffffffffff".to_string();
    mutations.push(("single_use_id", m));

    let mut m = base.clone();
    m.server = "mcp://files.attacker.example".to_string();
    mutations.push(("server", m));

    let mut m = base.clone();
    m.tool = "delete_file".to_string();
    mutations.push(("tool", m));

    let mut m = base.clone();
    m.operation = "fs.delete".to_string();
    mutations.push(("operation", m));

    let mut m = base.clone();
    m.arguments_digest = fixed_digest("aa");
    mutations.push(("arguments_digest", m));

    let mut m = base.clone();
    m.target_state_digest = fixed_digest("bb");
    mutations.push(("target_state_digest", m));

    let mut m = base.clone();
    m.side_effect_class = SideEffectClass::Irreversible;
    mutations.push(("side_effect_class", m));

    let mut m = base.clone();
    m.recipient = Some("owner:attacker".to_string());
    mutations.push(("recipient", m));

    let mut m = base.clone();
    m.recipient = None;
    mutations.push(("recipient:None", m));

    let mut m = base.clone();
    m.limits = Some(json!({"max_bytes": 4096, "max_calls": 2}));
    mutations.push(("limits", m));

    let mut m = base.clone();
    m.limits = None;
    mutations.push(("limits:None", m));

    let mut m = base.clone();
    m.expected_postcondition = "file contains `anything`".to_string();
    mutations.push(("expected_postcondition", m));

    let mut m = base.clone();
    m.policy_digest = fixed_digest("22");
    mutations.push(("policy_digest", m));

    let mut m = base.clone();
    m.issued_at_unix = NOW - 1;
    mutations.push(("issued_at_unix", m));

    let mut m = base.clone();
    m.expires_at_unix = NOW + 601;
    mutations.push(("expires_at_unix", m));

    assert_eq!(mutations.len(), 16);
    for (field, mutated) in &mutations {
        if *field == "schema" {
            let error = mutated.approval_digest().unwrap_err();
            assert_code(&error, "unsupported_schema");
        } else {
            let digest = mutated.approval_digest().unwrap();
            assert_ne!(
                &digest, &base_digest,
                "field {field} is not bound into the digest"
            );
        }
    }
}

#[test]
fn tampered_envelope_fields_are_rejected_with_specific_errors() {
    let f = fixture();
    let verifying_key = f.key.verifying_key();
    let registry = InMemoryRegistry::new();

    #[derive(Debug)]
    struct Case {
        field: &'static str,
        envelope: ActionEnvelope,
        code: &'static str,
    }

    let mut cases: Vec<Case> = Vec::new();
    let mut push =
        |field: &'static str, mutate: &dyn Fn(&mut ActionEnvelope), code: &'static str| {
            let mut e = f.envelope.clone();
            mutate(&mut e);
            cases.push(Case {
                field,
                envelope: e,
                code,
            });
        };

    push(
        "schema",
        &|e| e.schema = "qat-approval.action-envelope/2".to_string(),
        "unsupported_schema",
    );
    push(
        "single_use_id",
        &|e| e.single_use_id = "ec-ffffffffffffffffffffffffffffffff".to_string(),
        "single_use_id_mismatch",
    );
    push(
        "server",
        &|e| e.server = "mcp://files.attacker.example".to_string(),
        "digest_mismatch",
    );
    push(
        "tool",
        &|e| e.tool = "delete_file".to_string(),
        "digest_mismatch",
    );
    push(
        "operation",
        &|e| e.operation = "fs.delete".to_string(),
        "digest_mismatch",
    );
    push(
        "arguments_digest",
        &|e| e.arguments_digest = fixed_digest("aa"),
        "digest_mismatch",
    );
    push(
        "target_state_digest",
        &|e| e.target_state_digest = fixed_digest("bb"),
        "digest_mismatch",
    );
    push(
        "side_effect_class",
        &|e| e.side_effect_class = SideEffectClass::Irreversible,
        "digest_mismatch",
    );
    push(
        "recipient",
        &|e| e.recipient = Some("owner:attacker".to_string()),
        "digest_mismatch",
    );
    push(
        "limits",
        &|e| e.limits = Some(json!({"max_bytes": 4096, "max_calls": 2})),
        "digest_mismatch",
    );
    push(
        "expected_postcondition",
        &|e| e.expected_postcondition = "file contains `anything`".to_string(),
        "digest_mismatch",
    );
    push(
        "policy_digest",
        &|e| e.policy_digest = fixed_digest("22"),
        "digest_mismatch",
    );
    push(
        "issued_at_unix",
        &|e| e.issued_at_unix = NOW - 1,
        "digest_mismatch",
    );
    push(
        "expires_at_unix",
        &|e| e.expires_at_unix = NOW + 601,
        "digest_mismatch",
    );

    for case in &cases {
        let error = verify_and_consume(
            &case.envelope,
            &f.ticket,
            &verifying_key,
            &f.nonce,
            NOW + 10,
            &registry,
        )
        .unwrap_err();
        assert_eq!(
            error.code(),
            case.code,
            "field {} produced unexpected error: {error:?}",
            case.field
        );
    }

    // None of the rejected attempts may burn the legitimate approval.
    assert_eq!(registry.claimed_count().unwrap(), 0);
    verify_and_consume(
        &f.envelope,
        &f.ticket,
        &verifying_key,
        &f.nonce,
        NOW + 10,
        &registry,
    )
    .unwrap();
}

#[test]
fn changed_arguments_target_or_limits_with_recomputed_digest_are_rejected() {
    let f = fixture();
    let verifying_key = f.key.verifying_key();
    let registry = InMemoryRegistry::new();

    // 1. The agent swaps the argument payload after approval and recomputes the
    //    argument digest. The envelope digest changes, so the old ticket fails.
    let mut changed_arguments = f.envelope.clone();
    let mut arguments = sample_arguments();
    arguments["content"] = json!("hello, WORLD");
    changed_arguments.arguments_digest = digest_arguments(&arguments).unwrap();
    assert_ne!(
        changed_arguments.arguments_digest,
        f.envelope.arguments_digest
    );
    let error = verify_and_consume(
        &changed_arguments,
        &f.ticket,
        &verifying_key,
        &f.nonce,
        NOW + 10,
        &registry,
    )
    .unwrap_err();
    assert_code(&error, "digest_mismatch");

    // 2. The target state moved between approval and dispatch.
    let mut changed_target = f.envelope.clone();
    let mut state = sample_target_state();
    state["size"] = json!(13);
    changed_target.target_state_digest =
        digest_target_state("file:///srv/reports/q4.txt", &state).unwrap();
    assert_ne!(
        changed_target.target_state_digest,
        f.envelope.target_state_digest
    );
    let error = verify_and_consume(
        &changed_target,
        &f.ticket,
        &verifying_key,
        &f.nonce,
        NOW + 10,
        &registry,
    )
    .unwrap_err();
    assert_code(&error, "digest_mismatch");

    // 3. The approved limit is raised by one unit.
    let mut raised_limit = f.envelope.clone();
    raised_limit.limits = Some(json!({"max_bytes": 4097, "max_calls": 1}));
    let error = verify_and_consume(
        &raised_limit,
        &f.ticket,
        &verifying_key,
        &f.nonce,
        NOW + 10,
        &registry,
    )
    .unwrap_err();
    assert_code(&error, "digest_mismatch");

    // 4. The recipient is swapped.
    let mut swapped_recipient = f.envelope.clone();
    swapped_recipient.recipient = Some("owner:finance".to_string());
    let error = verify_and_consume(
        &swapped_recipient,
        &f.ticket,
        &verifying_key,
        &f.nonce,
        NOW + 10,
        &registry,
    )
    .unwrap_err();
    assert_code(&error, "digest_mismatch");

    assert_eq!(registry.claimed_count().unwrap(), 0);
    verify_and_consume(
        &f.envelope,
        &f.ticket,
        &verifying_key,
        &f.nonce,
        NOW + 10,
        &registry,
    )
    .unwrap();
}

#[test]
fn ticket_bound_to_one_envelope_cannot_be_presented_with_another() {
    let f = fixture();
    let verifying_key = f.key.verifying_key();
    let registry = InMemoryRegistry::new();

    // A validly signed ticket for a different approval (different id and digest).
    let mut other = envelope();
    other.single_use_id = "ec-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
    let other_ticket = ApprovalTicket::sign(&f.key, &other, NONCE, NOW, NOW + 300).unwrap();
    let error = verify_and_consume(
        &f.envelope,
        &other_ticket,
        &verifying_key,
        NONCE,
        NOW + 10,
        &registry,
    )
    .unwrap_err();
    assert_code(&error, "single_use_id_mismatch");

    // Same single-use id, different content: a validly signed ticket for B is
    // still rejected against A because the envelope digest differs.
    let mut same_id_other = envelope();
    same_id_other.operation = "fs.delete".to_string();
    let same_id_ticket =
        ApprovalTicket::sign(&f.key, &same_id_other, NONCE, NOW, NOW + 300).unwrap();
    let error = verify_and_consume(
        &f.envelope,
        &same_id_ticket,
        &verifying_key,
        NONCE,
        NOW + 10,
        &registry,
    )
    .unwrap_err();
    assert_code(&error, "digest_mismatch");

    assert_eq!(registry.claimed_count().unwrap(), 0);
}

// ---------------------------------------------------------------------------
// Strict Unicode and number canonicalization (no silent normalization)
// ---------------------------------------------------------------------------

#[test]
fn non_nfc_arguments_are_rejected_not_normalized() {
    let composed = json!({
        "to": "Jos\u{00e9}",
        "memo": "na\u{00ef}ve",
        "caf\u{00e9}": 1,
    });
    digest_arguments(&composed).unwrap();

    let decomposed = json!({
        "to": "Jose\u{0301}",
        "memo": "nai\u{0308}ve",
        "cafe\u{0301}": 1,
    });
    assert_ne!(
        composed, decomposed,
        "raw JSON values differ before the NFC check"
    );
    let error = digest_arguments(&decomposed).unwrap_err();
    match &error {
        ApprovalError::NonCanonicalUnicode { field, path } => {
            assert_eq!(*field, "arguments");
            assert!(path.starts_with("$["), "path was {path}");
            assert_eq!(error.code(), "non_canonical_unicode");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // A decomposed value is reported at the value's path.
    assert_eq!(
        digest_arguments(&json!({"to": "Jose\u{0301}"})).unwrap_err(),
        ApprovalError::NonCanonicalUnicode {
            field: "arguments",
            path: "$[\"to\"]".to_string(),
        }
    );
    // A decomposed key is reported at the key's path.
    let error = digest_arguments(&json!({"cafe\u{0301}": 1})).unwrap_err();
    assert!(
        matches!(error, ApprovalError::NonCanonicalUnicode { field: "arguments", ref path } if path.starts_with("$[\"cafe")),
        "unexpected error: {error:?}"
    );

    // No case folding, no trimming, and a single changed code point changes the digest.
    assert_ne!(
        digest_arguments(&json!({"to": "JOS\u{00c9}"})).unwrap(),
        digest_arguments(&json!({"to": "jos\u{00e9}"})).unwrap()
    );
    assert_ne!(
        digest_arguments(&json!({"to": "jose"})).unwrap(),
        digest_arguments(&json!({"to": " jose "})).unwrap()
    );
    assert_ne!(
        digest_arguments(&json!({"content": "hello, world"})).unwrap(),
        digest_arguments(&json!({"content": "hello, WORLD"})).unwrap()
    );
}

#[test]
fn arguments_digest_distinguishes_types_order_and_presence() {
    let base = digest_arguments(&json!({"a": 1})).unwrap();
    assert_ne!(base, digest_arguments(&json!({"a": "1"})).unwrap());
    assert_ne!(base, digest_arguments(&json!({"a": true})).unwrap());
    assert_ne!(base, digest_arguments(&json!({"a": null})).unwrap());
    assert_ne!(base, digest_arguments(&json!({"a": 1, "b": null})).unwrap());
    assert_ne!(base, digest_arguments(&json!({})).unwrap());
    assert_ne!(base, digest_arguments(&json!([1])).unwrap());

    assert_ne!(
        digest_arguments(&json!({"items": [1, 2]})).unwrap(),
        digest_arguments(&json!({"items": [2, 1]})).unwrap()
    );
    assert_eq!(
        digest_arguments(&json!({"x": 1, "y": {"b": 2, "a": 3}})).unwrap(),
        digest_arguments(&json!({"y": {"a": 3, "b": 2}, "x": 1})).unwrap()
    );
}

#[test]
fn arguments_with_floats_or_non_nfc_keys_are_rejected() {
    let float_error = digest_arguments(&json!({"temperature": 0.7})).unwrap_err();
    assert_eq!(
        float_error,
        ApprovalError::NonIntegerNumber {
            field: "arguments",
            path: "$[\"temperature\"]".to_string(),
        }
    );

    // `1e2` and `1.0` are rejected even though they are integral mathematically.
    for literal in ["1.0", "1e2"] {
        let value: Value = serde_json::from_str(literal).unwrap();
        assert!(matches!(
            digest_arguments(&value).unwrap_err(),
            ApprovalError::NonIntegerNumber { .. }
        ));
    }

    use serde_json::Map;
    let mut map = Map::new();
    map.insert("caf\u{00e9}".to_string(), json!(1));
    map.insert("cafe\u{0301}".to_string(), json!(2));
    let error = digest_arguments(&Value::Object(map)).unwrap_err();
    // The decomposed key is rejected outright; nothing is merged or normalized.
    assert!(
        matches!(error, ApprovalError::NonCanonicalUnicode { field: "arguments", ref path } if path.starts_with("$[\"cafe")),
        "unexpected error: {error:?}"
    );
}

#[test]
fn non_nfc_target_state_and_envelope_text_are_rejected() {
    // NFC target and state are accepted and bind their exact values.
    let nfc_target = digest_target_state(
        "file:///srv/caf\u{00e9}.txt",
        &json!({"owner": "Jos\u{00e9}"}),
    )
    .unwrap();
    assert_ne!(
        nfc_target,
        digest_target_state("file:///srv/caf\u{00e9}.txt", &json!({"owner": "Jose"})).unwrap()
    );
    assert_ne!(
        nfc_target,
        digest_target_state("file:///srv/other.txt", &json!({"owner": "Jos\u{00e9}"})).unwrap()
    );

    // A decomposed target identifier is rejected, never normalized.
    let error =
        digest_target_state("file:///srv/cafe\u{0301}.txt", &json!({"owner": "Jose"})).unwrap_err();
    assert!(
        matches!(error, ApprovalError::MalformedField { field: "target", ref reason } if reason.contains("NFC")),
        "unexpected error: {error:?}"
    );

    // A decomposed value inside the state object is rejected with its path.
    let error =
        digest_target_state("file:///srv/x", &json!({"owner": "Jose\u{0301}"})).unwrap_err();
    assert_eq!(
        error,
        ApprovalError::NonCanonicalUnicode {
            field: "target_state",
            path: "$[\"owner\"]".to_string(),
        }
    );

    // Envelope free-text fields: NFC is accepted; NFD is rejected with its field.
    let mut composed = envelope();
    composed.recipient = Some("Jos\u{00e9} <jose@example.org>".to_string());
    composed.expected_postcondition = "receipt for caf\u{00e9} exists".to_string();
    let composed_digest = composed.approval_digest().unwrap();

    let mut decomposed_recipient = composed.clone();
    decomposed_recipient.recipient = Some("Jose\u{0301} <jose@example.org>".to_string());
    let error = decomposed_recipient.approval_digest().unwrap_err();
    assert!(
        matches!(error, ApprovalError::MalformedField { field: "recipient", ref reason } if reason.contains("NFC")),
        "unexpected error: {error:?}"
    );

    let mut decomposed_postcondition = composed.clone();
    decomposed_postcondition.expected_postcondition = "receipt for cafe\u{0301} exists".to_string();
    let error = decomposed_postcondition.approval_digest().unwrap_err();
    assert!(
        matches!(error, ApprovalError::MalformedField { field: "expected_postcondition", ref reason } if reason.contains("NFC")),
        "unexpected error: {error:?}"
    );

    // Verification rejects a non-NFC envelope before any signature check.
    let mut decomposed_envelope = composed.clone();
    decomposed_envelope.recipient = Some("Jose\u{0301}".to_string());
    let f = fixture();
    let error = verify_ticket(
        &decomposed_envelope,
        &f.ticket,
        &f.key.verifying_key(),
        &f.nonce,
        NOW + 10,
    )
    .unwrap_err();
    assert!(
        matches!(
            error,
            ApprovalError::MalformedField {
                field: "recipient",
                ..
            }
        ),
        "unexpected error: {error:?}"
    );

    // Case differences remain distinct.
    let mut upper = composed.clone();
    upper.recipient = Some("JOS\u{00c9} <jose@example.org>".to_string());
    assert_ne!(composed_digest, upper.approval_digest().unwrap());
}

#[test]
fn raw_json_arguments_reject_duplicate_keys_at_any_depth() {
    let error = digest_arguments_json(r#"{"to":"alice","amount":1,"amount":2}"#).unwrap_err();
    assert_eq!(
        error,
        ApprovalError::DuplicateJsonKey {
            field: "arguments",
            path: "$".to_string(),
            key: "amount".to_string(),
        }
    );
    assert_eq!(error.code(), "duplicate_json_key");

    let error = digest_arguments_json(r#"{"transfer":{"amount":1,"amount":2}}"#).unwrap_err();
    assert!(
        matches!(error, ApprovalError::DuplicateJsonKey { field: "arguments", ref path, ref key } if path == "$[\"transfer\"]" && key == "amount"),
        "unexpected error: {error:?}"
    );

    let error = digest_arguments_json(r#"[0,{"k":1,"k":2}]"#).unwrap_err();
    assert!(
        matches!(error, ApprovalError::DuplicateJsonKey { ref path, ref key, .. } if path == "$[1]" && key == "k"),
        "unexpected error: {error:?}"
    );

    // Duplicate spelled through a JSON escape: keys are compared after unescaping.
    let error = digest_arguments_json(r#"{"a":1,"\u0061":2}"#).unwrap_err();
    assert!(
        matches!(error, ApprovalError::DuplicateJsonKey { ref key, .. } if key == "a"),
        "unexpected error: {error:?}"
    );

    // A single key still works and matches the Value-based helper.
    assert!(digest_arguments_json(r#"{"amount":1}"#).is_ok());
    assert_eq!(
        digest_arguments_json(r#"{"b":[true,null],"a":1}"#).unwrap(),
        digest_arguments(&json!({"a": 1, "b": [true, null]})).unwrap()
    );
}

#[test]
fn raw_json_arguments_reject_non_nfc_strings_and_keys() {
    assert_eq!(
        digest_arguments_json("{\"to\":\"Jose\u{0301}\"}").unwrap_err(),
        ApprovalError::NonCanonicalUnicode {
            field: "arguments",
            path: "$[\"to\"]".to_string(),
        }
    );

    let error = digest_arguments_json("{\"cafe\u{0301}\":1}").unwrap_err();
    assert!(
        matches!(error, ApprovalError::NonCanonicalUnicode { field: "arguments", ref path } if path.starts_with("$[\"cafe")),
        "unexpected error: {error:?}"
    );

    // NFC text (literal or \u-escaped) is accepted; escaped NFC equals literal NFC.
    let literal_nfc = "{\"to\":\"Jos\u{00e9}\",\"caf\u{00e9}\":1}";
    let escaped_nfc = r#"{"to":"Jos\u00e9","caf\u00e9":1}"#;
    assert_eq!(
        digest_arguments_json(literal_nfc).unwrap(),
        digest_arguments_json(escaped_nfc).unwrap()
    );
    assert_eq!(
        digest_arguments_json(literal_nfc).unwrap(),
        digest_arguments(&json!({"to": "Jos\u{00e9}", "caf\u{00e9}": 1})).unwrap()
    );
    // Raw and Value entry points produce identical canonical bytes for the same value.
    assert_eq!(
        canonical_encode_json("arguments", literal_nfc, 1024).unwrap(),
        canonical_encode(
            "arguments",
            &json!({"to": "Jos\u{00e9}", "caf\u{00e9}": 1}),
            1024
        )
        .unwrap()
    );

    // Non-NFC target state text and non-NFC target identifiers are rejected too.
    assert_eq!(
        digest_target_state_json("file:///x", "{\"owner\":\"Jose\u{0301}\"}").unwrap_err(),
        ApprovalError::NonCanonicalUnicode {
            field: "target_state",
            path: "$[\"owner\"]".to_string(),
        }
    );
    let error = digest_target_state_json("file:///cafe\u{0301}", "{}").unwrap_err();
    assert!(
        matches!(error, ApprovalError::MalformedField { field: "target", ref reason } if reason.contains("NFC")),
        "unexpected error: {error:?}"
    );
    assert_eq!(
        digest_target_state_json("file:///srv/caf\u{00e9}.txt", "{\"owner\":\"Jos\u{00e9}\"}")
            .unwrap(),
        digest_target_state(
            "file:///srv/caf\u{00e9}.txt",
            &json!({"owner": "Jos\u{00e9}"})
        )
        .unwrap()
    );
}

#[test]
fn raw_json_numbers_must_be_signed_64_bit_integers() {
    for (text, want_path) in [
        ("{\"amount\":1.0}", "$[\"amount\"]"),
        ("{\"amount\":-0}", "$[\"amount\"]"),
        ("{\"amount\":1e2}", "$[\"amount\"]"),
        ("[0.5]", "$[0]"),
    ] {
        let error = digest_arguments_json(text).unwrap_err();
        assert!(
            matches!(error, ApprovalError::NonIntegerNumber { field: "arguments", ref path } if path == want_path),
            "input {text} produced {error:?}"
        );
    }

    // 2^63 parses as u64 but does not fit i64: out of range, not rounded.
    let error = digest_arguments_json(r#"{"n":9223372036854775808}"#).unwrap_err();
    assert!(
        matches!(error, ApprovalError::InvalidValue { field: "arguments", ref path, ref reason } if path == "$[\"n\"]" && reason.contains("signed 64-bit")),
        "unexpected error: {error:?}"
    );

    // Integer bounds and plain zero are accepted; -0 is rejected, not read as 0.
    for ok in [
        r#"{"n":0}"#,
        r#"{"n":9223372036854775807}"#,
        r#"{"n":-9223372036854775808}"#,
    ] {
        digest_arguments_json(ok).unwrap();
    }
    assert!(matches!(
        digest_arguments_json(r#"{"n":-0}"#),
        Err(ApprovalError::NonIntegerNumber { .. })
    ));

    // Trailing data and malformed syntax are rejected as MalformedJson.
    for bad in [
        r#"{"a":1} {"b":2}"#,
        r#"{"a":1} trailing"#,
        "{",
        "",
        "  ",
        r#"{"a":1,}"#,
    ] {
        let error = digest_arguments_json(bad).unwrap_err();
        assert!(
            matches!(
                error,
                ApprovalError::MalformedJson {
                    artifact: "arguments",
                    ..
                }
            ),
            "input {bad:?} produced {error:?}"
        );
    }

    // Nesting depth limit for raw JSON arguments.
    let deep = format!(
        "{}null{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    assert!(matches!(
        digest_arguments_json(&deep).unwrap_err(),
        ApprovalError::InvalidValue {
            field: "arguments",
            ..
        }
    ));

    // Raw size limit is enforced before parsing.
    let huge = format!("{{\"pad\":\"{}\"}}", "x".repeat(MAX_ARGUMENT_JSON_BYTES));
    let error = digest_arguments_json(&huge).unwrap_err();
    assert!(
        matches!(
            error,
            ApprovalError::FieldTooLarge {
                field: "arguments_json",
                ..
            }
        ),
        "{error:?}"
    );
}

#[test]
fn envelope_and_ticket_from_json_reject_duplicate_keys_and_non_nfc_text() {
    let envelope_json = serde_json::to_string(&envelope()).unwrap();

    // Duplicate key nested inside limits, at the root of a nested object.
    let dup_limits = envelope_json.replacen(
        "\"limits\":{\"max_bytes\":4096,\"max_calls\":1}",
        "\"limits\":{\"max_bytes\":4096,\"max_bytes\":4097}",
        1,
    );
    assert_ne!(
        dup_limits, envelope_json,
        "fixture text must contain the expected limits object"
    );
    let error = ActionEnvelope::from_json(&dup_limits).unwrap_err();
    assert_eq!(
        error,
        ApprovalError::DuplicateJsonKey {
            field: "action-envelope",
            path: "$[\"limits\"]".to_string(),
            key: "max_bytes".to_string(),
        }
    );

    // Duplicate top-level key.
    let dup_top = envelope_json.replacen(
        "\"server\":\"mcp://files.example\",",
        "\"server\":\"mcp://files.example\",\"server\":\"mcp://evil.example\",",
        1,
    );
    assert_ne!(dup_top, envelope_json);
    let error = ActionEnvelope::from_json(&dup_top).unwrap_err();
    assert!(
        matches!(error, ApprovalError::DuplicateJsonKey { field: "action-envelope", ref path, ref key } if path == "$" && key == "server"),
        "unexpected error: {error:?}"
    );

    // Duplicate key in ticket JSON, including an escape-spelled duplicate.
    let dup_ticket = r#"{"schema":"qat-approval.ticket/1","schema":"qat-approval.ticket/1"}"#;
    let error = ApprovalTicket::from_json(dup_ticket).unwrap_err();
    assert!(
        matches!(
            error,
            ApprovalError::DuplicateJsonKey {
                field: "approval-ticket",
                ..
            }
        ),
        "unexpected error: {error:?}"
    );

    // Non-NFC recipient, limits key, and limits value in envelope transport JSON.
    let mut value = serde_json::to_value(envelope()).unwrap();
    value["recipient"] = json!("Jose\u{0301}");
    let error = ActionEnvelope::from_json(&serde_json::to_string(&value).unwrap()).unwrap_err();
    assert_eq!(
        error,
        ApprovalError::NonCanonicalUnicode {
            field: "action-envelope",
            path: "$[\"recipient\"]".to_string(),
        }
    );

    let mut value = serde_json::to_value(envelope()).unwrap();
    value["limits"] = json!({"cafe\u{0301}": 1});
    let error = ActionEnvelope::from_json(&serde_json::to_string(&value).unwrap()).unwrap_err();
    assert!(
        matches!(error, ApprovalError::NonCanonicalUnicode { field: "action-envelope", ref path } if path.starts_with("$[\"limits\"]")),
        "unexpected error: {error:?}"
    );

    let mut value = serde_json::to_value(envelope()).unwrap();
    value["limits"] = json!({"label": "na\u{0308}ive"});
    let error = ActionEnvelope::from_json(&serde_json::to_string(&value).unwrap()).unwrap_err();
    assert_eq!(
        error,
        ApprovalError::NonCanonicalUnicode {
            field: "action-envelope",
            path: "$[\"limits\"][\"label\"]".to_string(),
        }
    );

    // Unknown and missing fields still produce MalformedJson.
    let mut value = serde_json::to_value(envelope()).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("extra".to_string(), json!(true));
    assert!(matches!(
        ActionEnvelope::from_json(&serde_json::to_string(&value).unwrap()).unwrap_err(),
        ApprovalError::MalformedJson {
            artifact: "action-envelope",
            ..
        }
    ));

    // NFC transport JSON still parses and verifies.
    let f = fixture();
    let parsed = ActionEnvelope::from_json(&serde_json::to_string(&f.envelope).unwrap()).unwrap();
    assert_eq!(
        parsed.approval_digest().unwrap(),
        f.envelope.approval_digest().unwrap()
    );
    let parsed_ticket =
        ApprovalTicket::from_json(&serde_json::to_string(&f.ticket).unwrap()).unwrap();
    let registry = InMemoryRegistry::new();
    verify_and_consume(
        &parsed,
        &parsed_ticket,
        &f.key.verifying_key(),
        &f.nonce,
        NOW + 10,
        &registry,
    )
    .unwrap();
}

// ---------------------------------------------------------------------------
// Expiry boundaries
// ---------------------------------------------------------------------------

#[test]
fn validity_window_is_half_open_and_boundary_times_are_rejected() {
    let f = fixture(); // envelope [NOW, NOW+600), ticket [NOW, NOW+300)
    let verifying_key = f.key.verifying_key();
    let registry = InMemoryRegistry::new();

    // Before the envelope is issued.
    let error = verify_and_consume(
        &f.envelope,
        &f.ticket,
        &verifying_key,
        &f.nonce,
        NOW - 1,
        &registry,
    )
    .unwrap_err();
    assert_eq!(
        error,
        ApprovalError::EnvelopeNotYetValid {
            issued_at_unix: NOW,
            now_unix: NOW - 1,
        }
    );

    // One second before ticket expiry: valid.
    verify_ticket(&f.envelope, &f.ticket, &verifying_key, &f.nonce, NOW + 299).unwrap();

    // Exactly at ticket expiry: expired, because the upper bound is exclusive.
    let error =
        verify_ticket(&f.envelope, &f.ticket, &verifying_key, &f.nonce, NOW + 300).unwrap_err();
    assert_eq!(
        error,
        ApprovalError::TicketExpired {
            expires_at_unix: NOW + 300,
            now_unix: NOW + 300,
        }
    );

    // After ticket expiry, with the envelope still valid.
    let error = verify_and_consume(
        &f.envelope,
        &f.ticket,
        &verifying_key,
        &f.nonce,
        NOW + 301,
        &registry,
    )
    .unwrap_err();
    assert_eq!(error.code(), "ticket_expired");
    assert_eq!(
        registry.claimed_count().unwrap(),
        0,
        "an expired attempt must not consume the single-use id"
    );

    // The same ticket still works inside its window.
    verify_and_consume(
        &f.envelope,
        &f.ticket,
        &verifying_key,
        &f.nonce,
        NOW + 299,
        &registry,
    )
    .unwrap();
}

#[test]
fn envelope_expiry_boundary_and_ticket_not_yet_valid() {
    let verifying_key = key(7).verifying_key();

    // Ticket that expires exactly when the envelope does.
    let envelope = envelope();
    let ticket = ApprovalTicket::sign(&key(7), &envelope, NONCE, NOW, NOW + 600).unwrap();
    verify_ticket(&envelope, &ticket, &verifying_key, NONCE, NOW + 599).unwrap();
    let error = verify_ticket(&envelope, &ticket, &verifying_key, NONCE, NOW + 600).unwrap_err();
    assert_eq!(
        error,
        ApprovalError::EnvelopeExpired {
            expires_at_unix: NOW + 600,
            now_unix: NOW + 600,
        }
    );
    let error = verify_ticket(&envelope, &ticket, &verifying_key, NONCE, NOW + 10_000).unwrap_err();
    assert_eq!(error.code(), "envelope_expired");

    // Ticket issued in the future is not yet valid.
    let future_ticket =
        ApprovalTicket::sign(&key(7), &envelope, NONCE, NOW + 50, NOW + 300).unwrap();
    let error =
        verify_ticket(&envelope, &future_ticket, &verifying_key, NONCE, NOW + 49).unwrap_err();
    assert_eq!(
        error,
        ApprovalError::TicketNotYetValid {
            issued_at_unix: NOW + 50,
            now_unix: NOW + 49,
        }
    );
    verify_ticket(&envelope, &future_ticket, &verifying_key, NONCE, NOW + 50).unwrap();

    // A future-dated envelope is not yet valid either.
    let mut future_envelope = envelope.clone();
    future_envelope.issued_at_unix = NOW + 100;
    future_envelope.expires_at_unix = NOW + 700;
    let future_env_ticket =
        ApprovalTicket::sign(&key(7), &future_envelope, NONCE, NOW + 100, NOW + 300).unwrap();
    let error = verify_ticket(
        &future_envelope,
        &future_env_ticket,
        &verifying_key,
        NONCE,
        NOW + 99,
    )
    .unwrap_err();
    assert_eq!(error.code(), "envelope_not_yet_valid");
}

#[test]
fn ticket_that_outlives_its_envelope_is_rejected_even_when_validly_signed() {
    let f = fixture();
    let verifying_key = f.key.verifying_key();

    // Signing API refuses to create the over-long ticket...
    let error = ApprovalTicket::sign(&f.key, &f.envelope, NONCE, NOW, NOW + 601).unwrap_err();
    assert_eq!(
        error,
        ApprovalError::TicketOutlivesEnvelope {
            ticket_expires_at_unix: NOW + 601,
            envelope_expires_at_unix: NOW + 600,
        }
    );

    // ...and a hand-crafted ticket with a valid signature is rejected at verification.
    let mut extended = f.ticket.clone();
    extended.expires_at_unix = NOW + 601;
    let bytes = extended.signing_bytes().unwrap();
    extended.signature = hex::encode(f.key.sign(&bytes).to_bytes());
    extended.verify_signature(&verifying_key).unwrap();

    let error =
        verify_ticket(&f.envelope, &extended, &verifying_key, &f.nonce, NOW + 10).unwrap_err();
    assert_eq!(
        error,
        ApprovalError::TicketOutlivesEnvelope {
            ticket_expires_at_unix: NOW + 601,
            envelope_expires_at_unix: NOW + 600,
        }
    );
}

// ---------------------------------------------------------------------------
// Nonce binding
// ---------------------------------------------------------------------------

#[test]
fn ticket_must_match_the_expected_nonce() {
    let f = fixture();
    let verifying_key = f.key.verifying_key();
    let registry = InMemoryRegistry::new();

    // A different, well-formed nonce is rejected.
    let error = verify_and_consume(
        &f.envelope,
        &f.ticket,
        &verifying_key,
        OTHER_NONCE,
        NOW + 10,
        &registry,
    )
    .unwrap_err();
    assert_eq!(error, ApprovalError::NonceMismatch);
    assert_eq!(registry.claimed_count().unwrap(), 0);

    // A malformed expected nonce is rejected before any crypto.
    let error = verify_ticket(
        &f.envelope,
        &f.ticket,
        &verifying_key,
        "too-short",
        NOW + 10,
    )
    .unwrap_err();
    assert_eq!(
        error,
        ApprovalError::MalformedField {
            field: "expected_nonce",
            reason: "must be 16..=128 ASCII characters from [A-Za-z0-9_-]".to_string(),
        }
    );

    // Tampering with the ticket's nonce breaks the signature.
    let mut tampered = f.ticket.clone();
    tampered.nonce = OTHER_NONCE.to_string();
    let error = verify_ticket(
        &f.envelope,
        &tampered,
        &verifying_key,
        OTHER_NONCE,
        NOW + 10,
    )
    .unwrap_err();
    assert_eq!(error, ApprovalError::InvalidSignature);

    // Two tickets for the same envelope answer different challenges.
    let second_ticket =
        ApprovalTicket::sign(&f.key, &f.envelope, OTHER_NONCE, NOW, NOW + 300).unwrap();
    let error =
        verify_ticket(&f.envelope, &second_ticket, &verifying_key, NONCE, NOW + 10).unwrap_err();
    assert_eq!(error, ApprovalError::NonceMismatch);
    verify_and_consume(
        &f.envelope,
        &second_ticket,
        &verifying_key,
        OTHER_NONCE,
        NOW + 10,
        &registry,
    )
    .unwrap();

    // Both tickets share the envelope's single-use id: the first one is now spent too.
    let error = verify_and_consume(
        &f.envelope,
        &f.ticket,
        &verifying_key,
        NONCE,
        NOW + 11,
        &registry,
    )
    .unwrap_err();
    assert_eq!(
        error,
        ApprovalError::TicketReplayed {
            single_use_id: f.envelope.single_use_id.clone(),
        }
    );
}

// ---------------------------------------------------------------------------
// Signature, key, schema, and domain separation
// ---------------------------------------------------------------------------

#[test]
fn wrong_key_or_modified_signature_is_rejected() {
    let f = fixture();
    let verifying_key = f.key.verifying_key();

    let error = verify_ticket(
        &f.envelope,
        &f.ticket,
        &key(8).verifying_key(),
        &f.nonce,
        NOW + 10,
    )
    .unwrap_err();
    assert_eq!(error, ApprovalError::InvalidSignature);

    let mut flipped = f.ticket.clone();
    let mut bytes = flipped.signature.into_bytes();
    bytes[10] = if bytes[10] == b'0' { b'1' } else { b'0' };
    flipped.signature = String::from_utf8(bytes).unwrap();
    let error =
        verify_ticket(&f.envelope, &flipped, &verifying_key, &f.nonce, NOW + 10).unwrap_err();
    assert_eq!(error, ApprovalError::InvalidSignature);

    let mut zeros = f.ticket.clone();
    zeros.signature = "0".repeat(128);
    let error = verify_ticket(&f.envelope, &zeros, &verifying_key, &f.nonce, NOW + 10).unwrap_err();
    assert_eq!(error, ApprovalError::InvalidSignature);

    // The pinned key parses back from its hex form and fails from garbage.
    let pinned = parse_verifying_key_hex(&verifying_key_hex(&verifying_key)).unwrap();
    assert_eq!(pinned, verifying_key);
    assert_eq!(
        parse_verifying_key_hex("not-a-key").unwrap_err(),
        ApprovalError::InvalidPublicKey
    );
}

#[test]
fn signatures_from_another_domain_or_without_domain_are_rejected() {
    let f = fixture();
    let verifying_key = f.key.verifying_key();
    let payload = f.ticket.signing_payload().unwrap();

    // Correct format, signed with an unrelated domain label.
    let mut other_domain = f.ticket.clone();
    other_domain.signature = hex::encode(
        f.key
            .sign(&domain_message("qat-oracle.response/1", &payload))
            .to_bytes(),
    );
    let error = verify_ticket(
        &f.envelope,
        &other_domain,
        &verifying_key,
        &f.nonce,
        NOW + 10,
    )
    .unwrap_err();
    assert_eq!(error, ApprovalError::InvalidSignature);

    // Correct format, signed over the payload without any domain prefix.
    let mut no_domain = f.ticket.clone();
    no_domain.signature = hex::encode(f.key.sign(&payload).to_bytes());
    let error =
        verify_ticket(&f.envelope, &no_domain, &verifying_key, &f.nonce, NOW + 10).unwrap_err();
    assert_eq!(error, ApprovalError::InvalidSignature);

    // Correct format, signed over the right domain with one trailing byte appended.
    let mut extra_byte = f.ticket.clone();
    let mut extended = f.ticket.signing_bytes().unwrap();
    extended.push(0);
    extra_byte.signature = hex::encode(f.key.sign(&extended).to_bytes());
    let error =
        verify_ticket(&f.envelope, &extra_byte, &verifying_key, &f.nonce, NOW + 10).unwrap_err();
    assert_eq!(error, ApprovalError::InvalidSignature);
}

#[test]
fn approval_digest_computed_under_another_domain_does_not_match() {
    let f = fixture();
    let verifying_key = f.key.verifying_key();

    let body = f.envelope.canonical_body_bytes().unwrap();
    let wrong_domain_digest = domain_digest("qat-approval.approval-digest/2", &body);
    assert_ne!(wrong_domain_digest, f.envelope.approval_digest().unwrap());

    // A correctly signed ticket whose bound digest used the wrong domain label.
    let mut ticket = f.ticket.clone();
    ticket.approval_digest = wrong_domain_digest;
    let bytes = ticket.signing_bytes().unwrap();
    ticket.signature = hex::encode(f.key.sign(&bytes).to_bytes());
    ticket.verify_signature(&verifying_key).unwrap();

    let error =
        verify_ticket(&f.envelope, &ticket, &verifying_key, &f.nonce, NOW + 10).unwrap_err();
    assert!(
        matches!(error, ApprovalError::DigestMismatch { .. }),
        "{error:?}"
    );
}

#[test]
fn identical_canonical_bytes_under_different_domains_give_different_digests() {
    // The arguments digest and target-state digest encode the same JSON body
    // for these inputs, but domain separation keeps the digests distinct.
    let arguments = json!({"state": null, "target": "same-body"});
    let arguments_digest = digest_arguments(&arguments).unwrap();
    let target_digest = digest_target_state("same-body", &json!(null)).unwrap();
    assert_ne!(arguments_digest, target_digest);

    let payload = b"identical payload bytes";
    assert_ne!(
        domain_digest(ARGUMENTS_DIGEST_DOMAIN, payload),
        domain_digest(TARGET_STATE_DIGEST_DOMAIN, payload)
    );
    assert_ne!(
        domain_digest(APPROVAL_DIGEST_DOMAIN, payload),
        domain_digest(TICKET_SIGNATURE_DOMAIN, payload)
    );

    // And the ticket signature does not verify as an approval digest preimage
    // under the other label (different bytes entirely -> different hash).
    let f = fixture();
    let signing_bytes = f.ticket.signing_bytes().unwrap();
    assert_eq!(
        &signing_bytes[..TICKET_SIGNATURE_DOMAIN.len() + 1],
        format!("{TICKET_SIGNATURE_DOMAIN}\n").as_bytes()
    );
    assert_ne!(
        domain_digest(
            TICKET_SIGNATURE_DOMAIN,
            &f.ticket.signing_payload().unwrap()
        ),
        domain_digest(APPROVAL_DIGEST_DOMAIN, &f.ticket.signing_payload().unwrap())
    );
}

#[test]
fn wrong_schema_is_rejected_for_envelope_and_ticket() {
    let f = fixture();
    let verifying_key = f.key.verifying_key();

    let mut wrong_envelope = f.envelope.clone();
    wrong_envelope.schema = "qat-approval.action-envelope/2".to_string();
    let error = verify_ticket(
        &wrong_envelope,
        &f.ticket,
        &verifying_key,
        &f.nonce,
        NOW + 10,
    )
    .unwrap_err();
    assert_eq!(
        error,
        ApprovalError::UnsupportedSchema {
            artifact: "action-envelope",
            expected: ACTION_ENVELOPE_SCHEMA,
            found: "qat-approval.action-envelope/2".to_string(),
        }
    );

    let mut wrong_ticket = f.ticket.clone();
    wrong_ticket.schema = "qat-approval.ticket/2".to_string();
    let error = verify_ticket(
        &f.envelope,
        &wrong_ticket,
        &verifying_key,
        &f.nonce,
        NOW + 10,
    )
    .unwrap_err();
    assert_eq!(
        error,
        ApprovalError::UnsupportedSchema {
            artifact: "approval-ticket",
            expected: APPROVAL_TICKET_SCHEMA,
            found: "qat-approval.ticket/2".to_string(),
        }
    );

    // Empty schema is rejected the same way.
    let mut empty_schema = f.ticket.clone();
    empty_schema.schema = String::new();
    assert_eq!(
        verify_ticket(
            &f.envelope,
            &empty_schema,
            &verifying_key,
            &f.nonce,
            NOW + 10
        )
        .unwrap_err()
        .code(),
        "unsupported_schema"
    );
}

// ---------------------------------------------------------------------------
// Single-use replay and pluggable registry
// ---------------------------------------------------------------------------

#[test]
fn single_use_ticket_is_accepted_once_and_replay_is_rejected() {
    let f = fixture();
    let verifying_key = f.key.verifying_key();
    let registry = InMemoryRegistry::new();
    let id = &f.envelope.single_use_id;

    assert!(!registry.is_used(id).unwrap());
    let verified = verify_and_consume(
        &f.envelope,
        &f.ticket,
        &verifying_key,
        &f.nonce,
        NOW + 10,
        &registry,
    )
    .unwrap();
    assert_eq!(verified.single_use_id, *id);
    assert_eq!(
        verified.approval_digest,
        f.envelope.approval_digest().unwrap()
    );
    assert_eq!(verified.nonce, f.nonce);
    assert_eq!(verified.ticket_expires_at_unix, NOW + 300);
    assert_eq!(verified.verified_at_unix, NOW + 10);
    assert!(registry.is_used(id).unwrap());
    assert_eq!(registry.claimed_count().unwrap(), 1);

    // Any later attempt inside the validity window is a replay.
    for now in [NOW + 10, NOW + 11, NOW + 299] {
        let error = verify_and_consume(
            &f.envelope,
            &f.ticket,
            &verifying_key,
            &f.nonce,
            now,
            &registry,
        )
        .unwrap_err();
        assert_eq!(
            error,
            ApprovalError::TicketReplayed {
                single_use_id: id.clone(),
            }
        );
    }
    assert_eq!(registry.claimed_count().unwrap(), 1);

    // verify_ticket is stateless by design: it still returns Ok after consumption.
    verify_ticket(&f.envelope, &f.ticket, &verifying_key, &f.nonce, NOW + 12).unwrap();

    // A fresh approval (new single-use id) succeeds on the same registry.
    let mut second = f.envelope.clone();
    second.single_use_id = "ec-11111111111111111111111111111111".to_string();
    let second_ticket = ApprovalTicket::sign(&f.key, &second, NONCE, NOW, NOW + 300).unwrap();
    verify_and_consume(
        &second,
        &second_ticket,
        &verifying_key,
        NONCE,
        NOW + 20,
        &registry,
    )
    .unwrap();
    assert_eq!(registry.claimed_count().unwrap(), 2);
}

struct RecordingRegistry {
    inner: InMemoryRegistry,
    claim_calls: AtomicUsize,
}

impl RecordingRegistry {
    fn new() -> Self {
        Self {
            inner: InMemoryRegistry::new(),
            claim_calls: AtomicUsize::new(0),
        }
    }
}

impl SingleUseRegistry for RecordingRegistry {
    fn claim(&self, single_use_id: &str) -> Result<Claim, RegistryError> {
        self.claim_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.claim(single_use_id)
    }

    fn is_used(&self, single_use_id: &str) -> Result<bool, RegistryError> {
        self.inner.is_used(single_use_id)
    }
}

struct FailingRegistry;

impl SingleUseRegistry for FailingRegistry {
    fn claim(&self, _single_use_id: &str) -> Result<Claim, RegistryError> {
        Err(RegistryError::new("backend unavailable"))
    }

    fn is_used(&self, _single_use_id: &str) -> Result<bool, RegistryError> {
        Err(RegistryError::new("backend unavailable"))
    }
}

#[test]
fn registry_is_only_consulted_after_stateless_checks_pass() {
    let f = fixture();
    let verifying_key = f.key.verifying_key();
    let registry = RecordingRegistry::new();

    // Wrong nonce: fails before the registry is touched.
    let error = verify_and_consume(
        &f.envelope,
        &f.ticket,
        &verifying_key,
        OTHER_NONCE,
        NOW + 10,
        &registry,
    )
    .unwrap_err();
    assert_eq!(error, ApprovalError::NonceMismatch);

    // Changed envelope: fails before the registry is touched.
    let mut tampered = f.envelope.clone();
    tampered.operation = "fs.delete".to_string();
    let error = verify_and_consume(
        &tampered,
        &f.ticket,
        &verifying_key,
        &f.nonce,
        NOW + 10,
        &registry,
    )
    .unwrap_err();
    assert_code(&error, "digest_mismatch");
    assert_eq!(registry.claim_calls.load(Ordering::SeqCst), 0);

    // Valid attempt: exactly one claim call.
    verify_and_consume(
        &f.envelope,
        &f.ticket,
        &verifying_key,
        &f.nonce,
        NOW + 10,
        &registry,
    )
    .unwrap();
    assert_eq!(registry.claim_calls.load(Ordering::SeqCst), 1);

    // Replay: second claim call reports Replay.
    let error = verify_and_consume(
        &f.envelope,
        &f.ticket,
        &verifying_key,
        &f.nonce,
        NOW + 11,
        &registry,
    )
    .unwrap_err();
    assert_code(&error, "ticket_replayed");
    assert_eq!(registry.claim_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn registry_backend_failure_fails_closed() {
    let f = fixture();
    let verifying_key = f.key.verifying_key();
    let error = verify_and_consume(
        &f.envelope,
        &f.ticket,
        &verifying_key,
        &f.nonce,
        NOW + 10,
        &FailingRegistry,
    )
    .unwrap_err();
    assert_eq!(
        error,
        ApprovalError::Registry("single-use registry error: backend unavailable".to_string())
    );
    assert_code(&error, "registry_error");
}

#[test]
fn concurrent_redemption_has_exactly_one_winner() {
    let f = Arc::new(fixture());
    let verifying_key = f.key.verifying_key();
    let registry = Arc::new(InMemoryRegistry::new());
    let barrier = Arc::new(Barrier::new(8));

    let mut handles = Vec::new();
    for _ in 0..8 {
        let f = Arc::clone(&f);
        let registry = Arc::clone(&registry);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            verify_and_consume(
                &f.envelope,
                &f.ticket,
                &verifying_key,
                &f.nonce,
                NOW + 10,
                registry.as_ref(),
            )
        }));
    }

    let results: Vec<Result<VerifiedApproval, ApprovalError>> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    let winners = results.iter().filter(|result| result.is_ok()).count();
    let replays = results
        .iter()
        .filter(|result| matches!(result, Err(ApprovalError::TicketReplayed { .. })))
        .count();
    assert_eq!(
        winners, 1,
        "exactly one concurrent caller may consume the approval"
    );
    assert_eq!(replays, 7);
    assert_eq!(registry.claimed_count().unwrap(), 1);
}

// ---------------------------------------------------------------------------
// Malformed and oversized fields
// ---------------------------------------------------------------------------

#[test]
fn envelope_json_rejects_unknown_missing_and_mistyped_fields() {
    let value = serde_json::to_value(envelope()).unwrap();

    let mut unknown = value.clone();
    unknown
        .as_object_mut()
        .unwrap()
        .insert("extra".to_string(), json!(true));
    let error = ActionEnvelope::from_json(&serde_json::to_string(&unknown).unwrap()).unwrap_err();
    assert!(
        matches!(
            error,
            ApprovalError::MalformedJson {
                artifact: "action-envelope",
                ..
            }
        ),
        "unexpected error: {error:?}"
    );

    let mut missing = value.clone();
    missing.as_object_mut().unwrap().remove("single_use_id");
    let error = ActionEnvelope::from_json(&serde_json::to_string(&missing).unwrap()).unwrap_err();
    assert_code(&error, "malformed_json");

    let mut mistyped = value.clone();
    mistyped["issued_at_unix"] = json!("1800000000");
    let error = ActionEnvelope::from_json(&serde_json::to_string(&mistyped).unwrap()).unwrap_err();
    assert_code(&error, "malformed_json");

    let mut bad_digest = value.clone();
    bad_digest["arguments_digest"] = json!("sha256:NOT-HEX");
    let error =
        ActionEnvelope::from_json(&serde_json::to_string(&bad_digest).unwrap()).unwrap_err();
    assert_code(&error, "malformed_json");

    let mut bad_enum = value.clone();
    bad_enum["side_effect_class"] = json!("sometimes");
    let error = ActionEnvelope::from_json(&serde_json::to_string(&bad_enum).unwrap()).unwrap_err();
    assert_code(&error, "malformed_json");

    // Parseable JSON that violates a field rule fails validation.
    let mut bad_tool = value;
    bad_tool["tool"] = json!("write file");
    let error = ActionEnvelope::from_json(&serde_json::to_string(&bad_tool).unwrap()).unwrap_err();
    assert!(
        matches!(error, ApprovalError::MalformedField { field: "tool", .. }),
        "unexpected error: {error:?}"
    );

    // Not JSON at all.
    assert_code(
        &ActionEnvelope::from_json("{not json").unwrap_err(),
        "malformed_json",
    );
}

#[test]
fn envelope_json_and_ticket_json_enforce_transport_size_limits() {
    let envelope_json = serde_json::to_string(&envelope()).unwrap();
    let padded = format!(
        "{}{}",
        " ".repeat(MAX_ENVELOPE_JSON_BYTES + 1 - "null".len()),
        "null"
    );
    assert!(padded.len() > MAX_ENVELOPE_JSON_BYTES);
    let error = ActionEnvelope::from_json(&padded).unwrap_err();
    assert_eq!(
        error,
        ApprovalError::FieldTooLarge {
            field: "envelope_json",
            actual: padded.len(),
            limit: MAX_ENVELOPE_JSON_BYTES,
        }
    );
    assert_eq!(
        ActionEnvelope::from_json(&envelope_json)
            .unwrap()
            .approval_digest()
            .unwrap(),
        envelope().approval_digest().unwrap()
    );

    let ticket_json = serde_json::to_string(&fixture().ticket).unwrap();
    assert!(
        ActionEnvelope::from_json(&ticket_json).is_err(),
        "a ticket is not an envelope"
    );
    assert!(
        ApprovalTicket::from_json(&envelope_json).is_err(),
        "an envelope is not a ticket"
    );

    let oversized_ticket = format!(
        "{}{}",
        " ".repeat(MAX_TICKET_JSON_BYTES + 1 - "null".len()),
        "null"
    );
    let error = ApprovalTicket::from_json(&oversized_ticket).unwrap_err();
    assert_eq!(
        error,
        ApprovalError::FieldTooLarge {
            field: "ticket_json",
            actual: oversized_ticket.len(),
            limit: MAX_TICKET_JSON_BYTES,
        }
    );
}

#[test]
fn ticket_json_rejects_unknown_fields_and_malformed_values() {
    let ticket = fixture().ticket;
    let value = serde_json::to_value(&ticket).unwrap();

    let mut unknown = value.clone();
    unknown
        .as_object_mut()
        .unwrap()
        .insert("approved_by".to_string(), json!("mallory"));
    let error = ApprovalTicket::from_json(&serde_json::to_string(&unknown).unwrap()).unwrap_err();
    assert!(
        matches!(
            error,
            ApprovalError::MalformedJson {
                artifact: "approval-ticket",
                ..
            }
        ),
        "unexpected error: {error:?}"
    );

    let mut missing = value.clone();
    missing.as_object_mut().unwrap().remove("nonce");
    assert_code(
        &ApprovalTicket::from_json(&serde_json::to_string(&missing).unwrap()).unwrap_err(),
        "malformed_json",
    );

    // Valid JSON with structurally invalid field values fails validation, not parsing.
    let mut short_nonce = value.clone();
    short_nonce["nonce"] = json!("0123456789abcde"); // 15 chars
    let error =
        ApprovalTicket::from_json(&serde_json::to_string(&short_nonce).unwrap()).unwrap_err();
    assert!(
        matches!(error, ApprovalError::MalformedField { field: "nonce", .. }),
        "{error:?}"
    );

    let mut short_signature = value.clone();
    short_signature["signature"] = json!("abcd");
    let error =
        ApprovalTicket::from_json(&serde_json::to_string(&short_signature).unwrap()).unwrap_err();
    assert!(
        matches!(
            error,
            ApprovalError::MalformedField {
                field: "signature",
                ..
            }
        ),
        "{error:?}"
    );

    let mut bad_digest = value;
    bad_digest["approval_digest"] = json!("sha256:00");
    assert_code(
        &ApprovalTicket::from_json(&serde_json::to_string(&bad_digest).unwrap()).unwrap_err(),
        "malformed_json",
    );
}

#[test]
fn validation_rejects_malformed_and_oversized_envelope_fields_during_verification() {
    let f = fixture();
    let verifying_key = f.key.verifying_key();
    let registry = InMemoryRegistry::new();

    #[derive(Debug)]
    struct Case {
        label: &'static str,
        envelope: ActionEnvelope,
        expected: ApprovalError,
    }

    let mut cases: Vec<Case> = Vec::new();
    let mut add =
        |label: &'static str, mutate: &dyn Fn(&mut ActionEnvelope), expected: ApprovalError| {
            let mut e = f.envelope.clone();
            mutate(&mut e);
            cases.push(Case {
                label,
                envelope: e,
                expected,
            });
        };

    add(
        "empty server",
        &|e| e.server = String::new(),
        ApprovalError::MalformedField {
            field: "server",
            reason: "must not be empty".to_string(),
        },
    );
    add(
        "non-ascii tool",
        &|e| e.tool = "wr\u{00ef}te".to_string(),
        ApprovalError::MalformedField {
            field: "tool",
            reason: "byte 0xc3 is not allowed; use ASCII letters, digits, or . _ - : / @ +"
                .to_string(),
        },
    );
    add(
        "operation with wildcard",
        &|e| e.operation = "fs.*".to_string(),
        ApprovalError::MalformedField {
            field: "operation",
            reason: "byte 0x2a is not allowed; use ASCII letters, digits, or . _ - : / @ +"
                .to_string(),
        },
    );
    add(
        "oversized server",
        &|e| e.server = "s".repeat(129),
        ApprovalError::FieldTooLarge {
            field: "server",
            actual: 129,
            limit: 128,
        },
    );
    add(
        "too-short single-use id",
        &|e| e.single_use_id = "ec-1234".to_string(),
        ApprovalError::MalformedField {
            field: "single_use_id",
            reason: "must be at least 8 bytes long".to_string(),
        },
    );
    add(
        "oversized single-use id",
        &|e| e.single_use_id = "a".repeat(65),
        ApprovalError::FieldTooLarge {
            field: "single_use_id",
            actual: 65,
            limit: 64,
        },
    );
    add(
        "oversized recipient",
        &|e| e.recipient = Some("r".repeat(513)),
        ApprovalError::FieldTooLarge {
            field: "recipient",
            actual: 513,
            limit: 512,
        },
    );
    add(
        "recipient with NUL",
        &|e| e.recipient = Some("acct\u{0000}123".to_string()),
        ApprovalError::MalformedField {
            field: "recipient",
            reason: "must not contain control character U+0000".to_string(),
        },
    );
    add(
        "recipient with bidi override",
        &|e| e.recipient = Some("pay\u{202E}ees".to_string()),
        ApprovalError::MalformedField {
            field: "recipient",
            reason: "must not contain bidirectional control character U+202E".to_string(),
        },
    );
    add(
        "blank recipient",
        &|e| e.recipient = Some("   ".to_string()),
        ApprovalError::MalformedField {
            field: "recipient",
            reason: "must not be empty or whitespace-only".to_string(),
        },
    );
    add(
        "empty postcondition",
        &|e| e.expected_postcondition = String::new(),
        ApprovalError::MalformedField {
            field: "expected_postcondition",
            reason: "must not be empty or whitespace-only".to_string(),
        },
    );
    add(
        "oversized postcondition",
        &|e| e.expected_postcondition = "p".repeat(2049),
        ApprovalError::FieldTooLarge {
            field: "expected_postcondition",
            actual: 2049,
            limit: 2048,
        },
    );
    add(
        "postcondition with control char",
        &|e| e.expected_postcondition = "a\u{0007}b".to_string(),
        ApprovalError::MalformedField {
            field: "expected_postcondition",
            reason: "must not contain control character U+0007".to_string(),
        },
    );
    add(
        "limits is an array",
        &|e| e.limits = Some(json!([1, 2, 3])),
        ApprovalError::MalformedField {
            field: "limits",
            reason: "must be a JSON object when present".to_string(),
        },
    );
    add(
        "limits contain a float",
        &|e| e.limits = Some(json!({"max_amount": 12.5})),
        ApprovalError::NonIntegerNumber {
            field: "limits",
            path: "$[\"max_amount\"]".to_string(),
        },
    );
    add(
        "oversized limits",
        &|e| e.limits = Some(json!({"blob": "x".repeat(5000)})),
        ApprovalError::FieldTooLarge {
            field: "limits",
            actual: 0, // checked below
            limit: MAX_LIMITS_CANONICAL_BYTES,
        },
    );
    add(
        "inverted window",
        &|e| e.expires_at_unix = e.issued_at_unix,
        ApprovalError::InvalidEnvelopeWindow {
            issued_at_unix: NOW,
            expires_at_unix: NOW,
        },
    );
    add(
        "lifetime above one day",
        &|e| e.expires_at_unix = e.issued_at_unix + MAX_ENVELOPE_TTL_SECS + 1,
        ApprovalError::EnvelopeTtlTooLong {
            actual_secs: MAX_ENVELOPE_TTL_SECS + 1,
            limit_secs: MAX_ENVELOPE_TTL_SECS,
        },
    );
    add(
        "negative issue time",
        &|e| e.issued_at_unix = -1,
        ApprovalError::MalformedField {
            field: "issued_at_unix",
            reason: "must not be negative".to_string(),
        },
    );

    for case in &cases {
        let error = verify_and_consume(
            &case.envelope,
            &f.ticket,
            &verifying_key,
            &f.nonce,
            NOW + 10,
            &registry,
        )
        .unwrap_err();
        if case.label == "oversized limits" {
            match error {
                ApprovalError::FieldTooLarge {
                    field: "limits",
                    actual,
                    limit,
                } => {
                    assert!(
                        actual > limit,
                        "reported size {actual} should exceed {limit}"
                    );
                    assert_eq!(limit, MAX_LIMITS_CANONICAL_BYTES);
                }
                other => panic!("oversized limits: unexpected error {other:?}"),
            }
        } else {
            assert_eq!(error, case.expected, "case `{}`", case.label);
        }
    }
    assert_eq!(registry.claimed_count().unwrap(), 0);
}

#[test]
fn oversized_arguments_and_deep_nesting_are_rejected() {
    let huge = json!({"blob": "x".repeat(70_000)});
    let error = digest_arguments(&huge).unwrap_err();
    match error {
        ApprovalError::FieldTooLarge {
            field,
            actual,
            limit,
        } => {
            assert_eq!(field, "arguments");
            assert_eq!(limit, MAX_ARGUMENT_CANONICAL_BYTES);
            assert!(actual > limit);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let mut deep = json!(null);
    for _ in 0..=MAX_JSON_DEPTH {
        deep = json!([deep]);
    }
    let error = digest_arguments(&deep).unwrap_err();
    assert!(
        matches!(
            error,
            ApprovalError::InvalidValue {
                field: "arguments",
                ..
            }
        ),
        "{error:?}"
    );

    let mut ok_depth = json!(null);
    for _ in 0..MAX_JSON_DEPTH {
        ok_depth = json!([ok_depth]);
    }
    digest_arguments(&ok_depth).unwrap();

    // Target and target-state limits.
    let error = digest_target_state("   ", &json!({})).unwrap_err();
    assert!(
        matches!(
            error,
            ApprovalError::MalformedField {
                field: "target",
                ..
            }
        ),
        "{error:?}"
    );
    let error = digest_target_state(&"t".repeat(MAX_TARGET_BYTES + 1), &json!({})).unwrap_err();
    assert!(
        matches!(
            error,
            ApprovalError::FieldTooLarge {
                field: "target",
                ..
            }
        ),
        "{error:?}"
    );
    let error = digest_target_state("file:///x", &json!({"blob": "y".repeat(70_000)})).unwrap_err();
    assert!(
        matches!(
            error,
            ApprovalError::FieldTooLarge {
                field: "target_state",
                ..
            }
        ),
        "{error:?}"
    );
    let error = digest_target_state("file:///x", &json!({"version": 1.5})).unwrap_err();
    assert!(
        matches!(error, ApprovalError::NonIntegerNumber { field: "target_state", ref path, .. } if path == "$[\"version\"]"),
        "{error:?}"
    );
}

#[test]
fn malformed_ticket_fields_are_rejected_before_signature_math() {
    let f = fixture();
    let verifying_key = f.key.verifying_key();

    let mut short_nonce = f.ticket.clone();
    short_nonce.nonce = "0123456789abcde".to_string();
    let error = verify_ticket(
        &f.envelope,
        &short_nonce,
        &verifying_key,
        &f.nonce,
        NOW + 10,
    )
    .unwrap_err();
    assert!(
        matches!(error, ApprovalError::MalformedField { field: "nonce", .. }),
        "{error:?}"
    );

    let mut long_nonce = f.ticket.clone();
    long_nonce.nonce = "n".repeat(129);
    let error =
        verify_ticket(&f.envelope, &long_nonce, &verifying_key, &f.nonce, NOW + 10).unwrap_err();
    assert!(
        matches!(
            error,
            ApprovalError::FieldTooLarge {
                field: "nonce",
                actual: 129,
                limit: 128
            }
        ),
        "{error:?}"
    );

    let mut short_sig = f.ticket.clone();
    short_sig.signature = "ab".repeat(63);
    let error =
        verify_ticket(&f.envelope, &short_sig, &verifying_key, &f.nonce, NOW + 10).unwrap_err();
    assert!(
        matches!(
            error,
            ApprovalError::MalformedField {
                field: "signature",
                ..
            }
        ),
        "{error:?}"
    );

    let mut long_sig = f.ticket.clone();
    long_sig.signature = "ab".repeat(65);
    let error =
        verify_ticket(&f.envelope, &long_sig, &verifying_key, &f.nonce, NOW + 10).unwrap_err();
    assert!(
        matches!(
            error,
            ApprovalError::FieldTooLarge {
                field: "signature",
                actual: 130,
                limit: 128
            }
        ),
        "{error:?}"
    );

    let mut uppercase_sig = f.ticket.clone();
    uppercase_sig.signature = uppercase_sig.signature.to_ascii_uppercase();
    let error = verify_ticket(
        &f.envelope,
        &uppercase_sig,
        &verifying_key,
        &f.nonce,
        NOW + 10,
    )
    .unwrap_err();
    assert!(
        matches!(
            error,
            ApprovalError::MalformedField {
                field: "signature",
                ..
            }
        ),
        "{error:?}"
    );

    let mut inverted_window = f.ticket.clone();
    inverted_window.issued_at_unix = NOW + 300;
    inverted_window.expires_at_unix = NOW + 300;
    let error = verify_ticket(
        &f.envelope,
        &inverted_window,
        &verifying_key,
        &f.nonce,
        NOW + 10,
    )
    .unwrap_err();
    assert!(
        matches!(error, ApprovalError::InvalidTicketWindow { .. }),
        "{error:?}"
    );

    let mut empty_id = f.ticket.clone();
    empty_id.single_use_id = String::new();
    let error =
        verify_ticket(&f.envelope, &empty_id, &verifying_key, &f.nonce, NOW + 10).unwrap_err();
    assert!(
        matches!(
            error,
            ApprovalError::MalformedField {
                field: "single_use_id",
                ..
            }
        ),
        "{error:?}"
    );
}

#[test]
fn signing_rejects_a_malformed_envelope() {
    let mut bad = envelope();
    bad.operation = "bad operation".to_string();
    let error = ApprovalTicket::sign(&key(7), &bad, NONCE, NOW, NOW + 300).unwrap_err();
    assert!(
        matches!(
            error,
            ApprovalError::MalformedField {
                field: "operation",
                ..
            }
        ),
        "{error:?}"
    );
}

#[test]
fn error_codes_are_stable_strings() {
    let samples: Vec<(ApprovalError, &str)> = vec![
        (ApprovalError::NonceMismatch, "nonce_mismatch"),
        (ApprovalError::InvalidSignature, "invalid_signature"),
        (ApprovalError::InvalidPublicKey, "invalid_public_key"),
        (
            ApprovalError::DigestMismatch {
                ticket_digest: "a".to_string(),
                envelope_digest: "b".to_string(),
            },
            "digest_mismatch",
        ),
        (
            ApprovalError::TicketReplayed {
                single_use_id: "ec-0123456789abcdef".to_string(),
            },
            "ticket_replayed",
        ),
        (
            ApprovalError::Registry("down".to_string()),
            "registry_error",
        ),
    ];
    for (error, code) in samples {
        assert_eq!(error.code(), code);
        assert!(!error.to_string().is_empty());
    }
}
