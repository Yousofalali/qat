//! Minimal end-to-end demonstration of exact-call approval binding.
//!
//! Run with: `cargo run -p qat-approval --example approval_flow`

use qat_approval::*;
use serde_json::json;

fn main() {
    let approver = SigningKey::from_bytes(&[7u8; 32]);
    let verifying_key = approver.verifying_key();
    let now = 1_800_000_000i64;

    let target = "file:///srv/reports/q4.txt";

    let envelope = ActionEnvelope {
        schema: ACTION_ENVELOPE_SCHEMA.to_string(),
        single_use_id: generate_single_use_id(),
        server: "mcp://files.example".to_string(),
        tool: "write_file".to_string(),
        operation: "fs.write".to_string(),
        // Strict raw-JSON entry points: duplicate keys and non-NFC text are rejected.
        arguments_digest: digest_arguments_json(
            r#"{"path":"/srv/reports/q4.txt","content":"hello, world"}"#,
        )
        .unwrap(),
        target_state_digest: digest_target_state_json(target, r#"{"exists":false}"#).unwrap(),
        side_effect_class: SideEffectClass::Reversible,
        recipient: Some("owner:ops".to_string()),
        limits: Some(json!({"max_bytes": 4096})),
        expected_postcondition: format!("{target} exists and contains `hello, world`"),
        policy_digest: Digest::parse(&format!("sha256:{}", "11".repeat(32))).unwrap(),
        issued_at_unix: now,
        expires_at_unix: now + 600,
    };

    let digest = envelope.approval_digest().unwrap();
    println!("approval digest: {digest}");
    println!("single-use id:   {}", envelope.single_use_id);

    let nonce = generate_nonce();
    let ticket = ApprovalTicket::sign(&approver, &envelope, &nonce, now, now + 300).unwrap();
    let registry = InMemoryRegistry::new();

    // 1. Genuine call: accepted and consumed.
    let verified = verify_and_consume(
        &envelope,
        &ticket,
        &verifying_key,
        &nonce,
        now + 10,
        &registry,
    )
    .unwrap();
    println!(
        "[ok]      exact call accepted at {} (digest {})",
        verified.verified_at_unix, verified.approval_digest
    );

    // 2. Replay: the single-use id is already claimed.
    let replay = verify_and_consume(
        &envelope,
        &ticket,
        &verifying_key,
        &nonce,
        now + 11,
        &registry,
    )
    .unwrap_err();
    println!("[replay]  {}", replay.code());

    // 3. Changed argument: the recomputed envelope no longer matches the ticket.
    let mut changed = envelope.clone();
    changed.arguments_digest =
        digest_arguments_json(r#"{"path":"/srv/reports/q4.txt","content":"hello, WORLD"}"#)
            .unwrap();
    let tamper = verify_ticket(&changed, &ticket, &verifying_key, &nonce, now + 10).unwrap_err();
    println!("[tamper]  {}", tamper.code());

    // 4. Expiry boundary: the upper bound is exclusive.
    let expiry = verify_ticket(&envelope, &ticket, &verifying_key, &nonce, now + 300).unwrap_err();
    println!("[expiry]  {}", expiry.code());

    // 5. Wrong expected nonce.
    let wrong_nonce = "ffffffffffffffffffffffffffffffff";
    let nonce_error =
        verify_ticket(&envelope, &ticket, &verifying_key, wrong_nonce, now + 10).unwrap_err();
    println!("[nonce]   {}", nonce_error.code());

    // 6. Wrong pinned approver key.
    let other_key = SigningKey::from_bytes(&[8u8; 32]).verifying_key();
    let key_error = verify_ticket(&envelope, &ticket, &other_key, &nonce, now + 10).unwrap_err();
    println!("[key]     {}", key_error.code());
}
