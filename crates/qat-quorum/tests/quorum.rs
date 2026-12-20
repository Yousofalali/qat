//! Fault-tolerance and exact-result tests for the n=3, k=2 quorum policy.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::SigningKey;
use qat_quorum::{
    canonical_json, demo_certificate, demo_decision, demo_decision_hash, demo_policy,
    demo_signing_keys, public_key_hex, verify_quorum, Attestation, QuorumCertificate, QuorumPolicy,
    Verdict, Violation, CERTIFICATE_FORMAT, DEMO_K, DEMO_N, DEMO_TTL_SECS,
};
use serde_json::json;

const NOW: i64 = 1_800_000_000;
const TTL: u64 = 300;
const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const NONCE: &str = "nonce-0001";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn t0() -> SigningKey {
    key(0x11)
}
fn classifier() -> SigningKey {
    key(0x22)
}
fn critic() -> SigningKey {
    key(0x33)
}
fn mallory() -> SigningKey {
    key(0x44)
}

fn policy_with(k: usize, n: usize, ttl: u64) -> QuorumPolicy {
    let mut allowed_verifiers = BTreeMap::new();
    allowed_verifiers.insert("T0".to_string(), public_key_hex(&t0()));
    allowed_verifiers.insert("classifier".to_string(), public_key_hex(&classifier()));
    allowed_verifiers.insert("critic".to_string(), public_key_hex(&critic()));
    QuorumPolicy {
        k,
        n,
        allowed_verifiers,
        ttl,
    }
}

fn base_policy() -> QuorumPolicy {
    policy_with(2, 3, TTL)
}

fn valid_att(signing_key: &SigningKey, verifier_id: &str) -> Attestation {
    Attestation::sign(
        signing_key,
        verifier_id,
        HASH_A,
        Verdict::Allow,
        NONCE,
        NOW - 10,
        NOW + 290,
    )
}

fn cert_with(policy: &QuorumPolicy, attestations: Vec<Attestation>) -> QuorumCertificate {
    QuorumCertificate::new(HASH_A, NONCE, policy.clone(), attestations)
}

// ---------------------------------------------------------------------------
// Honest paths
// ---------------------------------------------------------------------------

#[test]
fn honest_majority_two_of_three_verifies() {
    let policy = base_policy();
    let cert = cert_with(
        &policy,
        vec![
            valid_att(&t0(), "T0"),
            valid_att(&classifier(), "classifier"),
        ],
    );
    let report = verify_quorum(&cert, &policy, NOW);
    assert!(report.valid, "violations: {:?}", report.violations);
    assert!(report.violations.is_empty());
    assert_eq!((report.k, report.n), (2, 3));
    assert_eq!(report.allow_count, 2);
    assert_eq!(report.deny_count, 0);
    assert_eq!(report.invalid_count, 0);
    assert_eq!(report.decision_hash, HASH_A);
    assert_eq!(report.nonce, NONCE);
    assert_eq!(report.policy_hash, policy.policy_hash());
}

#[test]
fn three_of_three_also_verifies_and_order_does_not_matter() {
    let policy = base_policy();
    let attestations = vec![
        valid_att(&t0(), "T0"),
        valid_att(&classifier(), "classifier"),
        valid_att(&critic(), "critic"),
    ];
    let report = verify_quorum(&cert_with(&policy, attestations.clone()), &policy, NOW);
    assert!(report.valid);
    assert_eq!(report.allow_count, 3);
    assert!(report.violations.is_empty());

    let mut reversed = attestations;
    reversed.reverse();
    let report = verify_quorum(&cert_with(&policy, reversed), &policy, NOW);
    assert!(report.valid);
    assert_eq!(report.allow_count, 3);
    assert!(report.violations.is_empty());
}

// ---------------------------------------------------------------------------
// Byzantine signer: equivocation
// ---------------------------------------------------------------------------

#[test]
fn equivocating_signer_cannot_break_honest_quorum() {
    let policy = base_policy();
    let t0_allow = valid_att(&t0(), "T0");
    let t0_deny = Attestation::sign(
        &t0(),
        "T0",
        HASH_A,
        Verdict::Deny,
        NONCE,
        NOW - 10,
        NOW + 290,
    );
    let classifier = valid_att(&classifier(), "classifier");
    let critic = valid_att(&critic(), "critic");

    // The two honest verifiers still form a valid certificate without T0.
    let honest = cert_with(&policy, vec![classifier.clone(), critic.clone()]);
    let report = verify_quorum(&honest, &policy, NOW);
    assert!(report.valid);
    assert_eq!(report.allow_count, 2);

    // T0 alone signing both ways cannot reach the threshold.
    let t0_only = cert_with(&policy, vec![t0_allow.clone(), t0_deny.clone()]);
    let report = verify_quorum(&t0_only, &policy, NOW);
    assert!(!report.valid);
    assert_eq!(
        report.violations,
        vec![
            Violation::DuplicateVerifier {
                verifier_id: "T0".to_string()
            },
            Violation::InsufficientQuorum { allow: 1, k: 2 },
        ]
    );
    assert_eq!(
        (report.allow_count, report.deny_count, report.invalid_count),
        (1, 0, 1)
    );

    // Bundling T0's allow, T0's deny and one honest allow is rejected even
    // though two allow attestations are present: a duplicate id is fatal.
    let bundle = cert_with(
        &policy,
        vec![t0_allow.clone(), t0_deny.clone(), classifier.clone()],
    );
    let report = verify_quorum(&bundle, &policy, NOW);
    assert!(!report.valid);
    assert_eq!(
        report.violations,
        vec![Violation::DuplicateVerifier {
            verifier_id: "T0".to_string()
        }]
    );
    assert_eq!(
        (report.allow_count, report.deny_count, report.invalid_count),
        (2, 0, 1)
    );
}

#[test]
fn duplicate_signer_cannot_reach_threshold() {
    let policy = base_policy();
    let t0_att = valid_att(&t0(), "T0");
    let cert = cert_with(&policy, vec![t0_att.clone(), t0_att]);
    let report = verify_quorum(&cert, &policy, NOW);
    assert!(!report.valid);
    assert_eq!(
        report.violations,
        vec![
            Violation::DuplicateVerifier {
                verifier_id: "T0".to_string()
            },
            Violation::InsufficientQuorum { allow: 1, k: 2 },
        ]
    );
    assert_eq!(
        (report.allow_count, report.deny_count, report.invalid_count),
        (1, 0, 1)
    );
}

// ---------------------------------------------------------------------------
// Deny votes
// ---------------------------------------------------------------------------

fn deny_att(signing_key: &SigningKey, verifier_id: &str) -> Attestation {
    Attestation::sign(
        signing_key,
        verifier_id,
        HASH_A,
        Verdict::Deny,
        NONCE,
        NOW - 10,
        NOW + 290,
    )
}

#[test]
fn deny_majority_is_rejected() {
    let policy = base_policy();
    let cert = cert_with(
        &policy,
        vec![
            valid_att(&t0(), "T0"),
            deny_att(&classifier(), "classifier"),
            deny_att(&critic(), "critic"),
        ],
    );
    let report = verify_quorum(&cert, &policy, NOW);
    assert!(!report.valid);
    assert_eq!(
        report.violations,
        vec![
            Violation::VerdictNotAllow {
                verifier_id: "classifier".to_string()
            },
            Violation::VerdictNotAllow {
                verifier_id: "critic".to_string()
            },
            Violation::InsufficientQuorum { allow: 1, k: 2 },
        ]
    );
    assert_eq!(
        (report.allow_count, report.deny_count, report.invalid_count),
        (1, 2, 0)
    );
}

#[test]
fn one_deny_poisons_a_certificate_even_with_k_allows() {
    let policy = base_policy();
    let cert = cert_with(
        &policy,
        vec![
            valid_att(&t0(), "T0"),
            valid_att(&classifier(), "classifier"),
            deny_att(&critic(), "critic"),
        ],
    );
    let report = verify_quorum(&cert, &policy, NOW);
    assert!(!report.valid);
    assert_eq!(
        report.violations,
        vec![Violation::VerdictNotAllow {
            verifier_id: "critic".to_string()
        }]
    );
    assert_eq!(
        (report.allow_count, report.deny_count, report.invalid_count),
        (2, 1, 0)
    );
}

// ---------------------------------------------------------------------------
// Freshness / binding / allow-list
// ---------------------------------------------------------------------------

#[test]
fn expired_attestations_are_rejected_at_the_expiry_boundary() {
    let policy = base_policy();
    // Issued at NOW-300, expires at exactly NOW: the window is half-open.
    let expired_t0 = Attestation::sign(&t0(), "T0", HASH_A, Verdict::Allow, NONCE, NOW - 300, NOW);
    let cert = cert_with(
        &policy,
        vec![expired_t0, valid_att(&classifier(), "classifier")],
    );

    let report = verify_quorum(&cert, &policy, NOW);
    assert!(!report.valid);
    assert_eq!(
        report.violations,
        vec![
            Violation::AttestationExpired {
                verifier_id: "T0".to_string()
            },
            Violation::InsufficientQuorum { allow: 1, k: 2 },
        ]
    );
    assert_eq!(
        (report.allow_count, report.deny_count, report.invalid_count),
        (1, 0, 1)
    );

    // One second before the boundary both attestations are valid.
    let report = verify_quorum(&cert, &policy, NOW - 1);
    assert!(report.valid, "violations: {:?}", report.violations);
    assert_eq!(report.allow_count, 2);
}

#[test]
fn wrong_nonce_is_rejected() {
    let policy = base_policy();
    let wrong_nonce = Attestation::sign(
        &classifier(),
        "classifier",
        HASH_A,
        Verdict::Allow,
        "other-nonce",
        NOW - 10,
        NOW + 290,
    );
    let cert = cert_with(&policy, vec![valid_att(&t0(), "T0"), wrong_nonce]);
    let report = verify_quorum(&cert, &policy, NOW);
    assert!(!report.valid);
    assert_eq!(
        report.violations,
        vec![
            Violation::NonceMismatch {
                verifier_id: "classifier".to_string()
            },
            Violation::InsufficientQuorum { allow: 1, k: 2 },
        ]
    );
    assert_eq!(
        (report.allow_count, report.deny_count, report.invalid_count),
        (1, 0, 1)
    );
}

#[test]
fn wrong_decision_hash_is_rejected() {
    let policy = base_policy();
    let wrong_decision = Attestation::sign(
        &classifier(),
        "classifier",
        HASH_B,
        Verdict::Allow,
        NONCE,
        NOW - 10,
        NOW + 290,
    );
    let cert = cert_with(&policy, vec![valid_att(&t0(), "T0"), wrong_decision]);
    let report = verify_quorum(&cert, &policy, NOW);
    assert!(!report.valid);
    assert_eq!(
        report.violations,
        vec![
            Violation::DecisionHashMismatch {
                verifier_id: "classifier".to_string()
            },
            Violation::InsufficientQuorum { allow: 1, k: 2 },
        ]
    );
    assert_eq!(
        (report.allow_count, report.deny_count, report.invalid_count),
        (1, 0, 1)
    );
}

#[test]
fn unknown_verifier_is_rejected() {
    let policy = base_policy();
    let outsider = Attestation::sign(
        &mallory(),
        "mallory",
        HASH_A,
        Verdict::Allow,
        NONCE,
        NOW - 10,
        NOW + 290,
    );
    let cert = cert_with(&policy, vec![valid_att(&t0(), "T0"), outsider.clone()]);
    let report = verify_quorum(&cert, &policy, NOW);
    assert!(!report.valid);
    assert_eq!(
        report.violations,
        vec![
            Violation::UnknownVerifier {
                verifier_id: "mallory".to_string()
            },
            Violation::InsufficientQuorum { allow: 1, k: 2 },
        ]
    );
    assert_eq!(
        (report.allow_count, report.deny_count, report.invalid_count),
        (1, 0, 1)
    );

    // An unknown signer poisons an otherwise complete certificate too.
    let cert = cert_with(
        &policy,
        vec![
            valid_att(&t0(), "T0"),
            valid_att(&classifier(), "classifier"),
            outsider,
        ],
    );
    let report = verify_quorum(&cert, &policy, NOW);
    assert!(!report.valid);
    assert_eq!(
        report.violations,
        vec![Violation::UnknownVerifier {
            verifier_id: "mallory".to_string()
        }]
    );
    assert_eq!(
        (report.allow_count, report.deny_count, report.invalid_count),
        (2, 0, 1)
    );
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

#[test]
fn signature_binds_every_signed_field() {
    let policy = base_policy();
    let classifier_att = valid_att(&classifier(), "classifier");

    let mut tampered: Vec<(&str, Attestation, &str)> = Vec::new();
    let mut att = valid_att(&t0(), "T0");
    att.verdict = Verdict::Deny;
    tampered.push(("verdict", att, "T0"));
    let mut att = valid_att(&t0(), "T0");
    att.nonce = "tampered-nonce".to_string();
    tampered.push(("nonce", att, "T0"));
    let mut att = valid_att(&t0(), "T0");
    att.issued_at += 1;
    tampered.push(("issued_at", att, "T0"));
    let mut att = valid_att(&t0(), "T0");
    att.expires_at += 1;
    tampered.push(("expires_at", att, "T0"));
    let mut att = valid_att(&t0(), "T0");
    att.decision_hash = HASH_B.to_string();
    tampered.push(("decision_hash", att, "T0"));
    let mut att = valid_att(&t0(), "T0");
    att.verifier_id = "critic".to_string();
    tampered.push(("verifier_id", att, "critic"));

    for (label, att, expected_id) in tampered {
        let cert = cert_with(&policy, vec![att, classifier_att.clone()]);
        let report = verify_quorum(&cert, &policy, NOW);
        assert!(!report.valid, "tampered `{label}` must be rejected");
        assert_eq!(
            report.violations,
            vec![
                Violation::InvalidSignature {
                    verifier_id: expected_id.to_string()
                },
                Violation::InsufficientQuorum { allow: 1, k: 2 },
            ],
            "tampered `{label}`"
        );
        assert_eq!(report.invalid_count, 1, "tampered `{label}`");
    }
}

#[test]
fn malformed_signature_is_rejected() {
    let policy = base_policy();
    let bad_sigs = vec![
        "zz".to_string(),
        String::new(),
        "00".to_string(),
        "00".repeat(63),
        "00".repeat(65),
    ];
    for bad_sig in bad_sigs {
        let mut att = valid_att(&t0(), "T0");
        att.sig = bad_sig.clone();
        let cert = cert_with(&policy, vec![att, valid_att(&classifier(), "classifier")]);
        let report = verify_quorum(&cert, &policy, NOW);
        assert!(!report.valid, "sig `{bad_sig}` must be rejected");
        assert_eq!(
            report.violations,
            vec![
                Violation::MalformedSignature {
                    verifier_id: "T0".to_string()
                },
                Violation::InsufficientQuorum { allow: 1, k: 2 },
            ],
            "sig `{bad_sig}`"
        );
    }
}

// ---------------------------------------------------------------------------
// Policy and validity-window rules
// ---------------------------------------------------------------------------

#[test]
fn policy_pin_mismatch_is_rejected() {
    let policy = base_policy();
    let cert = cert_with(
        &policy,
        vec![
            valid_att(&t0(), "T0"),
            valid_att(&classifier(), "classifier"),
        ],
    );

    // Same keys, stricter threshold than the certificate's embedded policy.
    let stricter = policy_with(3, 3, TTL);
    let report = verify_quorum(&cert, &stricter, NOW);
    assert!(!report.valid);
    assert_eq!(
        report.violations,
        vec![
            Violation::PolicyMismatch,
            Violation::InsufficientQuorum { allow: 2, k: 3 },
        ]
    );

    // A different allow-list is rejected; evaluation still uses the pinned
    // policy, so the swapped-out signer's attestation no longer verifies.
    let mut swapped = policy.clone();
    swapped
        .allowed_verifiers
        .insert("classifier".to_string(), public_key_hex(&mallory()));
    let report = verify_quorum(&cert, &swapped, NOW);
    assert!(!report.valid);
    assert_eq!(report.violations[0], Violation::PolicyMismatch);
    assert!(report.has_code("invalid_signature"));
    assert_eq!(report.allow_count, 1);
}

#[test]
fn invalid_policies_fail_closed() {
    let valid_policy = base_policy();
    let good_attestations = || {
        vec![
            valid_att(&t0(), "T0"),
            valid_att(&classifier(), "classifier"),
        ]
    };

    let mut zero_k = valid_policy.clone();
    zero_k.k = 0;
    let mut k_above_n = valid_policy.clone();
    k_above_n.k = 4;
    let mut n_mismatch = valid_policy.clone();
    n_mismatch.n = 2;
    let mut zero_ttl = valid_policy.clone();
    zero_ttl.ttl = 0;
    let mut bad_hex = valid_policy.clone();
    bad_hex
        .allowed_verifiers
        .insert("T0".to_string(), "not-hex".to_string());
    let mut short_key = valid_policy.clone();
    short_key
        .allowed_verifiers
        .insert("T0".to_string(), "00".to_string());
    let mut shared_key = valid_policy.clone();
    shared_key
        .allowed_verifiers
        .insert("classifier".to_string(), public_key_hex(&t0()));
    let mut empty_id = valid_policy.clone();
    let t0_key = empty_id.allowed_verifiers.remove("T0").unwrap();
    empty_id.allowed_verifiers.insert(" ".to_string(), t0_key);
    let mut wrong_n_but_valid_keys = valid_policy.clone();
    wrong_n_but_valid_keys.n = 4;

    let cases: Vec<(&str, QuorumPolicy, &str)> = vec![
        ("k=0", zero_k, "k must be at least 1"),
        ("k>n", k_above_n, "must not exceed n"),
        (
            "n != allowed",
            n_mismatch,
            "must equal the number of allowed_verifiers",
        ),
        ("ttl=0", zero_ttl, "ttl must be greater than 0"),
        ("bad hex", bad_hex, "not valid hex"),
        ("short key", short_key, "must be 32 bytes"),
        ("shared key", shared_key, "share the same public key"),
        ("empty id", empty_id, "empty verifier id"),
        (
            "n=4",
            wrong_n_but_valid_keys,
            "must equal the number of allowed_verifiers",
        ),
    ];
    for (label, policy, needle) in cases {
        assert!(policy.validate().is_err(), "{label} should be invalid");
        let cert = QuorumCertificate::new(HASH_A, NONCE, policy.clone(), good_attestations());
        let report = verify_quorum(&cert, &policy, NOW);
        assert!(!report.valid, "{label} must fail closed");
        assert_eq!(report.allow_count, 0, "{label}");
        assert_eq!(report.invalid_count, 2, "{label}");
        match report.violations.first() {
            Some(Violation::InvalidPolicy { reason }) => {
                assert!(reason.contains(needle), "{label}: {reason}")
            }
            other => panic!("{label}: expected InvalidPolicy, got {other:?}"),
        }
    }
}

#[test]
fn ttl_exceeded_is_rejected() {
    let policy = base_policy();
    // Lifetime 301s > ttl 300s, even though the attestation is still unexpired.
    let overlong = Attestation::sign(
        &t0(),
        "T0",
        HASH_A,
        Verdict::Allow,
        NONCE,
        NOW - 10,
        NOW + 291,
    );
    let cert = cert_with(
        &policy,
        vec![overlong, valid_att(&classifier(), "classifier")],
    );
    let report = verify_quorum(&cert, &policy, NOW);
    assert!(!report.valid);
    assert_eq!(
        report.violations,
        vec![
            Violation::TtlExceeded {
                verifier_id: "T0".to_string(),
                ttl: TTL
            },
            Violation::InsufficientQuorum { allow: 1, k: 2 },
        ]
    );
    assert_eq!(report.invalid_count, 1);
}

#[test]
fn future_and_inverted_validity_windows_are_rejected() {
    let policy = base_policy();
    let classifier_att = valid_att(&classifier(), "classifier");

    let future = Attestation::sign(
        &t0(),
        "T0",
        HASH_A,
        Verdict::Allow,
        NONCE,
        NOW + 1,
        NOW + 290,
    );
    let cert = cert_with(&policy, vec![future, classifier_att.clone()]);
    let report = verify_quorum(&cert, &policy, NOW);
    assert!(!report.valid);
    assert_eq!(
        report.violations,
        vec![
            Violation::AttestationNotYetValid {
                verifier_id: "T0".to_string()
            },
            Violation::InsufficientQuorum { allow: 1, k: 2 },
        ]
    );

    for (issued_at, expires_at) in [(NOW + 10, NOW + 5), (NOW, NOW)] {
        let inverted = Attestation::sign(
            &t0(),
            "T0",
            HASH_A,
            Verdict::Allow,
            NONCE,
            issued_at,
            expires_at,
        );
        let cert = cert_with(&policy, vec![inverted, classifier_att.clone()]);
        let report = verify_quorum(&cert, &policy, NOW);
        assert!(!report.valid);
        assert_eq!(
            report.violations,
            vec![
                Violation::InvalidValidityWindow {
                    verifier_id: "T0".to_string()
                },
                Violation::InsufficientQuorum { allow: 1, k: 2 },
            ]
        );
    }
}

// ---------------------------------------------------------------------------
// Envelope / serialization
// ---------------------------------------------------------------------------

#[test]
fn unsupported_format_is_rejected() {
    let policy = base_policy();
    let mut cert = cert_with(
        &policy,
        vec![
            valid_att(&t0(), "T0"),
            valid_att(&classifier(), "classifier"),
        ],
    );
    cert.format = "qat-quorum-cert/0".to_string();
    let report = verify_quorum(&cert, &policy, NOW);
    assert!(!report.valid);
    assert_eq!(
        report.violations,
        vec![Violation::UnsupportedFormat {
            format: "qat-quorum-cert/0".to_string()
        }]
    );
    assert_eq!(report.allow_count, 2);
}

#[test]
fn empty_decision_hash_or_nonce_is_rejected() {
    let policy = base_policy();
    let attestations = vec![
        Attestation::sign(&t0(), "T0", "", Verdict::Allow, "", NOW - 10, NOW + 290),
        Attestation::sign(
            &classifier(),
            "classifier",
            "",
            Verdict::Allow,
            "",
            NOW - 10,
            NOW + 290,
        ),
    ];
    let cert = QuorumCertificate::new("", "", policy.clone(), attestations);
    let report = verify_quorum(&cert, &policy, NOW);
    assert!(!report.valid);
    assert_eq!(
        report.violations,
        vec![Violation::EmptyDecisionHash, Violation::EmptyNonce]
    );
    assert_eq!(report.allow_count, 2);
}

#[test]
fn certificate_roundtrips_through_json() {
    let policy = base_policy();
    let cert = cert_with(
        &policy,
        vec![
            valid_att(&t0(), "T0"),
            valid_att(&classifier(), "classifier"),
        ],
    );
    let text = serde_json::to_string(&cert).unwrap();
    let decoded: QuorumCertificate = serde_json::from_str(&text).unwrap();
    assert_eq!(decoded, cert);
    assert_eq!(decoded.format, CERTIFICATE_FORMAT);
    assert!(verify_quorum(&decoded, &policy, NOW).valid);

    // `format` is defaulted on deserialization, but verification still
    // enforces the canonical value.
    let mut value = serde_json::to_value(&cert).unwrap();
    value.as_object_mut().unwrap().remove("format");
    let defaulted: QuorumCertificate = serde_json::from_value(value).unwrap();
    assert_eq!(defaulted.format, CERTIFICATE_FORMAT);
    assert!(verify_quorum(&defaulted, &policy, NOW).valid);
}

#[test]
fn report_json_exposes_stable_violation_codes() {
    let policy = base_policy();
    let outsider = Attestation::sign(
        &mallory(),
        "mallory",
        HASH_A,
        Verdict::Allow,
        NONCE,
        NOW - 10,
        NOW + 290,
    );
    let cert = cert_with(&policy, vec![valid_att(&t0(), "T0"), outsider]);
    let report = verify_quorum(&cert, &policy, NOW);
    assert_eq!(
        report.violation_codes(),
        vec!["unknown_verifier", "insufficient_quorum"]
    );
    let value = serde_json::to_value(&report).unwrap();
    assert_eq!(value["valid"], json!(false));
    assert_eq!(value["violations"][0]["code"], json!("unknown_verifier"));
    assert_eq!(value["violations"][0]["verifier_id"], json!("mallory"));
    assert_eq!(value["violations"][1]["code"], json!("insufficient_quorum"));
    assert_eq!(value["violations"][1]["allow"], json!(1));
    assert_eq!(value["violations"][1]["k"], json!(2));
    assert_eq!(value["allow_count"], json!(1));
    assert_eq!(value["policy_hash"], json!(policy.policy_hash()));
}

// ---------------------------------------------------------------------------
// Built-in demo
// ---------------------------------------------------------------------------

#[test]
fn demo_certificate_is_a_valid_two_of_three_quorum() {
    let demo = demo_certificate(NOW);
    let policy = demo_policy();

    assert_eq!((DEMO_K, DEMO_N), (2, 3));
    assert_eq!(policy.k, DEMO_K);
    assert_eq!(policy.n, DEMO_N);
    assert_eq!(policy.ttl, DEMO_TTL_SECS);
    assert!(policy.validate().is_ok());

    assert!(
        demo.report.valid,
        "violations: {:?}",
        demo.report.violations
    );
    assert_eq!((demo.report.k, demo.report.n), (2, 3));
    assert_eq!(demo.report.allow_count, 3);
    assert_eq!(demo.report.deny_count, 0);
    assert_eq!(demo.report.invalid_count, 0);
    assert!(demo.report.violations.is_empty());

    assert_eq!(demo.certificate.format, CERTIFICATE_FORMAT);
    assert_eq!(demo.certificate.decision_hash, demo_decision_hash());
    assert_eq!(demo.decision, demo_decision());
    assert_eq!(demo.signers, vec!["T0", "classifier", "critic"]);
    assert!(demo.withheld.is_empty());

    let ids: Vec<&str> = demo
        .certificate
        .attestations
        .iter()
        .map(|att| att.verifier_id.as_str())
        .collect();
    assert_eq!(ids, vec!["T0", "classifier", "critic"]);
    assert!(demo
        .certificate
        .attestations
        .iter()
        .all(|att| att.verdict == Verdict::Allow));

    // Every signer's signature verifies against its policy key.
    for att in &demo.certificate.attestations {
        let key = policy.allowed_verifiers.get(&att.verifier_id).unwrap();
        att.verify_signature(key).expect("demo signature verifies");
    }

    // The policy is 2-of-3: any two of the three attestations suffice.
    for (first, second) in [(0, 1), (0, 2), (1, 2)] {
        let mut two = demo.certificate.clone();
        two.attestations = vec![
            two.attestations[first].clone(),
            two.attestations[second].clone(),
        ];
        let report = verify_quorum(&two, &policy, NOW);
        assert!(
            report.valid,
            "pair {first},{second}: {:?}",
            report.violations
        );
        assert_eq!(report.allow_count, 2);
    }

    // TTL is enforced on the demo certificate too.
    assert!(verify_quorum(&demo.certificate, &policy, NOW + DEMO_TTL_SECS as i64 - 1).valid);
    let expired = verify_quorum(&demo.certificate, &policy, NOW + DEMO_TTL_SECS as i64);
    assert!(!expired.valid);
    assert_eq!(expired.allow_count, 0);
    assert_eq!(expired.invalid_count, 3);
    assert!(expired.has_code("attestation_expired"));
    assert!(expired.has_code("insufficient_quorum"));
}

#[test]
fn demo_uses_three_distinct_publicly_known_stand_in_keys() {
    let keys = demo_signing_keys();
    assert_eq!(keys.len(), 3);
    let ids: Vec<&str> = keys.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, vec!["T0", "classifier", "critic"]);

    let unique_pubkeys: BTreeSet<String> = keys
        .iter()
        .map(|(_, signing_key)| public_key_hex(signing_key))
        .collect();
    assert_eq!(unique_pubkeys.len(), 3, "each stand-in has its own key");

    let policy = demo_policy();
    for (id, signing_key) in &keys {
        assert_eq!(
            policy.allowed_verifiers.get(*id),
            Some(&public_key_hex(signing_key))
        );
    }
    assert_eq!(
        canonical_json(&demo_decision()),
        r#"{"action":"release-high-risk-payload","requested_by":"operator","risk":"high","target":"production://demo/high-risk-action","tool":"qat-quorum-demo"}"#
    );
}
