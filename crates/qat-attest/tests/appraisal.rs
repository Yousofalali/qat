//! SOFTWARE TEST ATTESTER FIXTURES ONLY — NOT HARDWARE TEE.
//!
//! Positive and negative appraisal tests built from real COSE_Sign1 / CBOR
//! tokens signed by software-held P-256 and Ed25519 test keys.

mod common;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ciborium::Value as CborValue;
use common::*;
use coset::iana;
use qat_attest::claims::parse_claims;
use qat_attest::sha256_hex;
use qat_attest::{
    appraise, export_binding, reappraise_binding, verify_binding, Appraisal, AppraisalPolicy,
    AttestationAlgorithm, Audience, Claims, DebugStatus, HexBytes, TrustKey, Verdict,
    APPRAISAL_SCHEMA, APPRAISER_VERSION, BINDING_SCHEMA, EVIDENCE_FORMAT_COSE_SIGN1_CWT,
};

const NOW: i64 = 1_800_000_000;

fn policy_for(claims: &FixtureClaims, now: i64) -> AppraisalPolicy {
    AppraisalPolicy::new(
        &claims.nonce,
        &claims.measurement,
        &claims.subject_digest,
        now,
    )
}

fn standard_claims() -> (FixtureClaims, SoftwareAttester) {
    let (claims, _, _, _) = valid_fixture(NOW);
    let attester = SoftwareAttester::es256([0x11; 32]);
    (claims, attester)
}

#[test]
fn positive_es256_bare_cose_sign1() {
    let (claims, attester) = standard_claims();
    let token = attester.sign_token(&claims, TokenTag::Bare);
    let appraisal = appraise(&token, &attester.trust_key(), &policy_for(&claims, NOW));

    assert_eq!(appraisal.schema, APPRAISAL_SCHEMA);
    assert_eq!(appraisal.algorithm, AttestationAlgorithm::Es256);
    assert_eq!(appraisal.verdict, Verdict::Appraised);
    assert!(appraisal.is_appraised());
    assert!(
        appraisal.issues.is_empty(),
        "issues: {:?}",
        appraisal.issues
    );
    assert!(appraisal.signature_valid);
    assert!(appraisal.nonce_matches);
    assert!(appraisal.measurement_matches);
    assert!(appraisal.subject_digest_matches);
    assert!(appraisal.time_valid);
    assert!(appraisal.debug_disabled);

    assert_eq!(appraisal.trusted_key, attester.public_key_hex());
    assert_eq!(appraisal.trusted_key.len(), 130);
    assert_eq!(
        appraisal.key_fingerprint,
        sha256_hex(&attester.public_key_bytes())
    );
    assert_eq!(appraisal.evidence_sha256, sha256_hex(&token));

    assert_eq!(appraisal.claims.iss, Some(claims.iss.clone()));
    assert_eq!(appraisal.claims.sub, Some(claims.sub.clone()));
    assert_eq!(
        appraisal.claims.aud,
        Some(Audience::Single("qat-receipt".into()))
    );
    assert_eq!(appraisal.claims.exp, claims.exp);
    assert_eq!(appraisal.claims.nbf, claims.nbf);
    assert_eq!(appraisal.claims.iat, claims.iat);
    assert_eq!(appraisal.claims.cti, Some(HexBytes(claims.cti.clone())));
    assert_eq!(appraisal.claims.nonce, Some(HexBytes(claims.nonce.clone())));
    assert_eq!(appraisal.claims.ueid, Some(HexBytes(claims.ueid.clone())));
    assert_eq!(appraisal.claims.oemid, Some(serde_json::json!(32473)));
    assert_eq!(
        appraisal.claims.hwmodel,
        Some(HexBytes(claims.hwmodel.clone()))
    );
    assert_eq!(
        appraisal.claims.hwversion,
        Some(serde_json::json!(["1.0.0", "semver"]))
    );
    assert_eq!(
        appraisal.claims.dbgstat,
        Some(DebugStatus::DisabledSinceBoot)
    );
    assert_eq!(
        appraisal.claims.measurement,
        Some(HexBytes(claims.measurement.clone()))
    );
    assert_eq!(
        appraisal.claims.subject_digest,
        Some(HexBytes(claims.subject_digest.clone()))
    );
    assert_eq!(appraisal.claims.report_data, None);

    // Audience arrays are preserved as a typed multi-audience value.
    let mut multi = claims.clone();
    multi.aud = vec!["first-aud".into(), "second-aud".into()];
    multi.aud_as_array = true;
    let token = attester.sign_token(&multi, TokenTag::Bare);
    let appraisal = appraise(&token, &attester.trust_key(), &policy_for(&multi, NOW));
    assert_eq!(appraisal.verdict, Verdict::Appraised);
    assert_eq!(
        appraisal.claims.aud,
        Some(Audience::Multiple(vec![
            "first-aud".into(),
            "second-aud".into()
        ]))
    );
}

#[test]
fn positive_eddsa_all_supported_tag_forms() {
    let (claims, _, _, _) = valid_fixture(NOW);
    let attester = SoftwareAttester::eddsa([0x22; 32]);
    let trust_key = attester.trust_key();
    assert_eq!(appraisal_key_len(&trust_key), 32);

    for tag in [
        TokenTag::Bare,
        TokenTag::Tag18,
        TokenTag::Tag61,
        TokenTag::Tag61Tag18,
    ] {
        let token = attester.sign_token(&claims, tag);
        let appraisal = appraise(&token, &trust_key, &policy_for(&claims, NOW));
        assert_eq!(appraisal.verdict, Verdict::Appraised, "tag {tag:?}");
        assert!(appraisal.signature_valid, "tag {tag:?}");
        assert!(appraisal.nonce_matches, "tag {tag:?}");
        assert!(appraisal.measurement_matches, "tag {tag:?}");
        assert!(appraisal.subject_digest_matches, "tag {tag:?}");
        assert!(appraisal.time_valid, "tag {tag:?}");
        assert!(appraisal.debug_disabled, "tag {tag:?}");
        assert_eq!(appraisal.algorithm, AttestationAlgorithm::EdDsa);
        assert_eq!(appraisal.trusted_key, attester.public_key_hex());
        assert_eq!(appraisal.trusted_key.len(), 64);
        assert_eq!(
            appraisal.key_fingerprint,
            sha256_hex(&attester.public_key_bytes())
        );
        assert_eq!(appraisal.evidence_sha256, sha256_hex(&token));
        assert!(
            appraisal.issues.is_empty(),
            "tag {tag:?}: {:?}",
            appraisal.issues
        );
    }
}

fn appraisal_key_len(key: &TrustKey) -> usize {
    key.public_key_bytes().len()
}

#[test]
fn textual_claim_fallbacks_and_report_data_alias() {
    let (mut claims, _, _, _) = valid_fixture(NOW);
    let attester = SoftwareAttester::eddsa([0x33; 32]);

    // Textual custom labels, hex-text digest values, report_data alias and
    // textual dbgstat name.
    claims.textual_custom_keys = true;
    claims.use_report_data_alias = true;
    claims.digest_values_as_hex_text = true;
    claims.dbgstat_as_text = true;
    let token = attester.sign_token(&claims, TokenTag::Tag18);
    let appraisal = appraise(&token, &attester.trust_key(), &policy_for(&claims, NOW));
    assert_eq!(appraisal.verdict, Verdict::Appraised);
    assert!(appraisal.measurement_matches);
    assert!(appraisal.subject_digest_matches);
    assert_eq!(appraisal.claims.subject_digest, None);
    assert_eq!(
        appraisal.claims.report_data,
        Some(HexBytes(claims.subject_digest.clone()))
    );
    assert_eq!(
        appraisal.claims.effective_subject_digest(),
        Some(&HexBytes(claims.subject_digest.clone()))
    );
    assert_eq!(
        appraisal.claims.dbgstat,
        Some(DebugStatus::DisabledSinceBoot)
    );
    assert_eq!(appraisal.claims.dbgstat.unwrap().code(), 2);
    assert_eq!(
        appraisal.claims.dbgstat.unwrap().name(),
        "disabled-since-boot"
    );

    let claims_json = serde_json::to_value(&appraisal.claims).unwrap();
    assert_eq!(
        claims_json["measurement"],
        serde_json::json!(hex::encode(&claims.measurement))
    );
    assert_eq!(
        claims_json["report_data"],
        serde_json::json!(hex::encode(&claims.subject_digest))
    );
    assert_eq!(claims_json["dbgstat"], serde_json::json!(2));
    assert!(claims_json.get("subject_digest").is_none());

    // Integer report_data key 1002 is also accepted as the digest claim.
    let mut integer_alias = claims.clone();
    integer_alias.textual_custom_keys = false;
    integer_alias.use_report_data_alias = true;
    integer_alias.digest_values_as_hex_text = false;
    integer_alias.dbgstat_as_text = false;
    let token = attester.sign_token(&integer_alias, TokenTag::Bare);
    let appraisal = appraise(
        &token,
        &attester.trust_key(),
        &policy_for(&integer_alias, NOW),
    );
    assert_eq!(appraisal.verdict, Verdict::Appraised);
    assert_eq!(
        appraisal.claims.report_data,
        Some(HexBytes(integer_alias.subject_digest.clone()))
    );
    assert!(appraisal.subject_digest_matches);
}

#[test]
fn tampered_signature_rejected_for_both_algorithms() {
    let (claims, _, _, _) = valid_fixture(NOW);
    for attester in [
        SoftwareAttester::es256([0x41; 32]),
        SoftwareAttester::eddsa([0x42; 32]),
    ] {
        let mut sign1 = attester.sign_claims(&claims);
        assert!(!sign1.signature.is_empty());
        sign1.signature[0] ^= 0x80;
        let token = encode_sign1(sign1, TokenTag::Tag18);
        let appraisal = appraise(&token, &attester.trust_key(), &policy_for(&claims, NOW));
        let codes = issue_codes(&appraisal);
        assert_eq!(appraisal.verdict, Verdict::Rejected);
        assert!(!appraisal.signature_valid);
        assert!(codes.contains(&"SIGNATURE_INVALID"), "codes: {codes:?}");
        assert!(!codes.contains(&"NONCE_MISMATCH"), "codes: {codes:?}");
        assert!(appraisal.nonce_matches);
        assert!(appraisal.measurement_matches);
        assert!(appraisal.subject_digest_matches);
    }
}

#[test]
fn wrong_trust_key_rejected_even_when_signature_bytes_are_well_formed() {
    let (claims, _, _, _) = valid_fixture(NOW);
    for (signer, other) in [
        (
            SoftwareAttester::es256([0x51; 32]),
            SoftwareAttester::es256([0x52; 32]),
        ),
        (
            SoftwareAttester::eddsa([0x53; 32]),
            SoftwareAttester::eddsa([0x54; 32]),
        ),
    ] {
        let token = signer.sign_token(&claims, TokenTag::Tag18);
        let other_key = other.trust_key();
        let appraisal = appraise(&token, &other_key, &policy_for(&claims, NOW));
        let codes = issue_codes(&appraisal);
        assert_eq!(appraisal.verdict, Verdict::Rejected);
        assert!(!appraisal.signature_valid);
        assert!(codes.contains(&"SIGNATURE_INVALID"), "codes: {codes:?}");
        assert_eq!(appraisal.trusted_key, other.public_key_hex());
        assert_eq!(appraisal.key_fingerprint, other_key.fingerprint());
        assert_ne!(appraisal.key_fingerprint, signer.trust_key().fingerprint());
    }
}

#[test]
fn wrong_nonce_rejected() {
    let (claims, attester) = standard_claims();
    let token = attester.sign_token(&claims, TokenTag::Bare);
    let mut policy = policy_for(&claims, NOW);
    policy.expected_nonce = vec![0x99; 32];
    let appraisal = appraise(&token, &attester.trust_key(), &policy);
    let codes = issue_codes(&appraisal);
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(appraisal.signature_valid);
    assert!(!appraisal.nonce_matches);
    assert!(appraisal.measurement_matches);
    assert!(appraisal.subject_digest_matches);
    assert!(appraisal.time_valid);
    assert!(appraisal.debug_disabled);
    assert!(codes.contains(&"NONCE_MISMATCH"), "codes: {codes:?}");
}

#[test]
fn wrong_measurement_rejected() {
    let (claims, attester) = standard_claims();
    let token = attester.sign_token(&claims, TokenTag::Bare);
    let mut policy = policy_for(&claims, NOW);
    policy.expected_measurement = vec![0x98; 32];
    let appraisal = appraise(&token, &attester.trust_key(), &policy);
    let codes = issue_codes(&appraisal);
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(appraisal.signature_valid);
    assert!(appraisal.nonce_matches);
    assert!(!appraisal.measurement_matches);
    assert!(appraisal.subject_digest_matches);
    assert!(codes.contains(&"MEASUREMENT_MISMATCH"), "codes: {codes:?}");
}

#[test]
fn wrong_subject_digest_rejected() {
    let (claims, attester) = standard_claims();
    let token = attester.sign_token(&claims, TokenTag::Bare);
    let mut policy = policy_for(&claims, NOW);
    policy.expected_subject_digest = vec![0x97; 48];
    let appraisal = appraise(&token, &attester.trust_key(), &policy);
    let codes = issue_codes(&appraisal);
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(appraisal.signature_valid);
    assert!(appraisal.nonce_matches);
    assert!(appraisal.measurement_matches);
    assert!(!appraisal.subject_digest_matches);
    assert!(
        codes.contains(&"SUBJECT_DIGEST_MISMATCH"),
        "codes: {codes:?}"
    );
}

#[test]
fn expired_token_and_expiry_boundary_rejected() {
    let (mut claims, attester) = standard_claims();
    let key = attester.trust_key();

    for exp in [NOW - 1, NOW] {
        claims.exp = Some(exp);
        let token = attester.sign_token(&claims, TokenTag::Bare);
        let appraisal = appraise(&token, &key, &policy_for(&claims, NOW));
        let codes = issue_codes(&appraisal);
        assert_eq!(appraisal.verdict, Verdict::Rejected, "exp={exp}");
        assert!(appraisal.signature_valid, "exp={exp}");
        assert!(!appraisal.time_valid, "exp={exp}");
        assert!(
            codes.contains(&"TOKEN_EXPIRED"),
            "exp={exp} codes: {codes:?}"
        );
    }

    // exp = now + 1 is still valid at now with zero skew.
    claims.exp = Some(NOW + 1);
    let token = attester.sign_token(&claims, TokenTag::Bare);
    let appraisal = appraise(&token, &key, &policy_for(&claims, NOW));
    assert_eq!(appraisal.verdict, Verdict::Appraised);
    assert!(appraisal.time_valid);

    // Allowed clock skew moves the boundary deterministically.
    claims.exp = Some(NOW);
    let token = attester.sign_token(&claims, TokenTag::Bare);
    let policy = policy_for(&claims, NOW).with_clock_skew(1);
    let skewed = appraise(&token, &key, &policy);
    assert_eq!(skewed.verdict, Verdict::Appraised);
    assert!(skewed.time_valid);

    claims.exp = Some(NOW - 1);
    let token = attester.sign_token(&claims, TokenTag::Bare);
    let policy = policy_for(&claims, NOW).with_clock_skew(1);
    let still_expired = appraise(&token, &key, &policy);
    assert_eq!(still_expired.verdict, Verdict::Rejected);
    assert!(issue_codes(&still_expired).contains(&"TOKEN_EXPIRED"));
}

#[test]
fn future_nbf_and_future_iat_rejected() {
    let (mut claims, attester) = standard_claims();
    let key = attester.trust_key();

    claims.nbf = Some(NOW + 1);
    let token = attester.sign_token(&claims, TokenTag::Bare);
    let appraisal = appraise(&token, &key, &policy_for(&claims, NOW));
    let codes = issue_codes(&appraisal);
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(appraisal.signature_valid);
    assert!(!appraisal.time_valid);
    assert!(codes.contains(&"TOKEN_NOT_YET_VALID"), "codes: {codes:?}");

    // Skew makes nbf = now + 1 acceptable.
    let policy = policy_for(&claims, NOW).with_clock_skew(1);
    let skewed = appraise(&token, &key, &policy);
    assert_eq!(skewed.verdict, Verdict::Appraised);
    assert!(skewed.time_valid);

    claims.nbf = Some(NOW - 60);
    claims.iat = Some(NOW + 1);
    let token = attester.sign_token(&claims, TokenTag::Bare);
    let appraisal = appraise(&token, &key, &policy_for(&claims, NOW));
    let codes = issue_codes(&appraisal);
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(!appraisal.time_valid);
    assert!(
        codes.contains(&"TOKEN_ISSUED_IN_FUTURE"),
        "codes: {codes:?}"
    );
}

#[test]
fn missing_time_claims_rejected() {
    let (base, attester) = standard_claims();
    let key = attester.trust_key();

    for (label, mutate) in [
        (
            "exp",
            (|claims: &mut FixtureClaims| claims.exp = None) as fn(&mut FixtureClaims),
        ),
        ("nbf", |claims: &mut FixtureClaims| claims.nbf = None),
        ("iat", |claims: &mut FixtureClaims| claims.iat = None),
    ] {
        let mut claims = base.clone();
        mutate(&mut claims);
        let token = attester.sign_token(&claims, TokenTag::Bare);
        let appraisal = appraise(&token, &key, &policy_for(&claims, NOW));
        let codes = issue_codes(&appraisal);
        assert_eq!(appraisal.verdict, Verdict::Rejected, "missing {label}");
        assert!(!appraisal.time_valid, "missing {label}");
        assert!(
            codes.contains(&"TIME_CLAIMS_MISSING"),
            "missing {label}: {codes:?}"
        );
        let issue = appraisal
            .issues
            .iter()
            .find(|issue| issue.code == "TIME_CLAIMS_MISSING")
            .unwrap();
        assert!(issue.detail.contains(label), "detail: {}", issue.detail);
    }
}

#[test]
fn debug_status_allowlist_and_require_secure() {
    let (base, attester) = standard_claims();
    let key = attester.trust_key();

    // RFC 9711: 1..=4 all mean debug is currently disabled.
    for code in 1..=4 {
        let mut claims = base.clone();
        claims.dbgstat = Some(code);
        let token = attester.sign_token(&claims, TokenTag::Bare);
        let default = appraise(&token, &key, &policy_for(&claims, NOW));
        assert_eq!(default.verdict, Verdict::Appraised, "dbgstat={code}");
        assert!(default.debug_disabled, "dbgstat={code}");
        assert_eq!(default.claims.dbgstat.unwrap().code(), code as u8);

        let mut policy = policy_for(&claims, NOW);
        policy.require_secure = true;
        let secure = appraise(&token, &key, &policy);
        if code == 1 {
            assert_eq!(secure.verdict, Verdict::Rejected, "secure dbgstat=1");
            assert!(
                secure.debug_disabled,
                "dbgstat=1 is disabled, just not since boot"
            );
            let codes = issue_codes(&secure);
            assert!(codes.contains(&"DEBUG_NOT_SECURE"), "codes: {codes:?}");
        } else {
            assert_eq!(secure.verdict, Verdict::Appraised, "secure dbgstat={code}");
            assert!(secure.debug_disabled);
        }
    }

    // RFC 9711 code 0 is "enabled", NOT disabled. It must never be accepted.
    let mut enabled = base.clone();
    enabled.dbgstat = Some(0);
    let token = attester.sign_token(&enabled, TokenTag::Bare);
    let appraisal = appraise(&token, &key, &policy_for(&enabled, NOW));
    let codes = issue_codes(&appraisal);
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(!appraisal.debug_disabled);
    assert_eq!(appraisal.claims.dbgstat.unwrap().name(), "enabled");
    assert_eq!(appraisal.claims.dbgstat.unwrap().code(), 0);
    assert!(codes.contains(&"DEBUG_ENABLED"), "codes: {codes:?}");
    let mut policy = policy_for(&enabled, NOW);
    policy.require_secure = true;
    let secure = appraise(&token, &key, &policy);
    assert_eq!(secure.verdict, Verdict::Rejected);
    assert!(issue_codes(&secure).contains(&"DEBUG_ENABLED"));

    // Missing dbgstat is rejected (no implicit "probably not debug").
    let mut missing = base.clone();
    missing.dbgstat = None;
    let token = attester.sign_token(&missing, TokenTag::Bare);
    let appraisal = appraise(&token, &key, &policy_for(&missing, NOW));
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(!appraisal.debug_disabled);
    assert!(issue_codes(&appraisal).contains(&"DEBUG_STATUS_MISSING"));

    // Unknown dbgstat codes are malformed claims, not a new disabled state.
    let mut unknown = base.clone();
    unknown.dbgstat = Some(5);
    let token = attester.sign_token(&unknown, TokenTag::Bare);
    let appraisal = appraise(&token, &key, &policy_for(&unknown, NOW));
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(!appraisal.debug_disabled);
    assert!(issue_codes(&appraisal).contains(&"MALFORMED_CLAIMS"));
    assert!(appraisal.claims.dbgstat.is_none());

    // Explicit DebugStatus helpers match RFC 9711 section 4.2.9.
    let all = [
        DebugStatus::Enabled,
        DebugStatus::Disabled,
        DebugStatus::DisabledSinceBoot,
        DebugStatus::DisabledPermanently,
        DebugStatus::DisabledFullyAndPermanently,
    ];
    for status in all {
        assert_eq!(
            DebugStatus::from_code(i64::from(status.code())),
            Some(status)
        );
        assert_eq!(DebugStatus::from_name(status.name()), Some(status));
        assert_eq!(status.debug_disabled(), status != DebugStatus::Enabled);
    }
    assert!(!DebugStatus::Disabled.secure_disabled());
    assert!(DebugStatus::DisabledSinceBoot.secure_disabled());
    assert!(DebugStatus::DisabledPermanently.secure_disabled());
    assert!(DebugStatus::DisabledFullyAndPermanently.secure_disabled());
}

#[test]
fn malformed_cbor_trailing_bytes_detached_payload_and_bad_tags_rejected() {
    let (claims, attester) = standard_claims();
    let key = attester.trust_key();
    let policy = policy_for(&claims, NOW);

    for raw in [b"\xff\xff".as_slice(), b"".as_slice()] {
        let appraisal = appraise(raw, &key, &policy);
        assert_eq!(appraisal.verdict, Verdict::Rejected);
        assert!(!appraisal.signature_valid);
        assert_eq!(appraisal.evidence_sha256, sha256_hex(raw));
        assert_eq!(appraisal.claims, Claims::default());
        assert!(issue_codes(&appraisal).contains(&"MALFORMED_TOKEN"));
    }

    let valid = attester.sign_token(&claims, TokenTag::Bare);
    let truncated = &valid[..valid.len() / 2];
    let appraisal = appraise(truncated, &key, &policy);
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(issue_codes(&appraisal).contains(&"MALFORMED_TOKEN"));

    let mut trailing = valid.clone();
    trailing.push(0x00);
    let appraisal = appraise(&trailing, &key, &policy);
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(issue_codes(&appraisal).contains(&"MALFORMED_TOKEN"));
    let issue = appraisal
        .issues
        .iter()
        .find(|issue| issue.code == "MALFORMED_TOKEN")
        .unwrap();
    assert!(
        issue.detail.contains("trailing"),
        "detail: {}",
        issue.detail
    );

    let wrong_tag = encode_with_outer_tag(attester.sign_claims(&claims), 99);
    let appraisal = appraise(&wrong_tag, &key, &policy);
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(issue_codes(&appraisal).contains(&"MALFORMED_TOKEN"));

    let detached = coset::CoseSign1Builder::new()
        .protected(
            coset::HeaderBuilder::new()
                .algorithm(iana::Algorithm::ES256)
                .build(),
        )
        .build();
    let detached_token = encode_sign1(detached, TokenTag::Bare);
    let appraisal = appraise(&detached_token, &key, &policy);
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(!appraisal.signature_valid);
    assert!(issue_codes(&appraisal).contains(&"DETACHED_PAYLOAD_UNSUPPORTED"));
}

#[test]
fn wrong_missing_or_conflicting_algorithm_rejected() {
    let (claims, es256_attester) = standard_claims();
    let es256_key = es256_attester.trust_key();
    let policy = policy_for(&claims, NOW);

    // EdDSA-signed token presented to an ES256-pinned appraiser.
    let eddsa_attester = SoftwareAttester::eddsa([0x61; 32]);
    let eddsa_token = eddsa_attester.sign_token(&claims, TokenTag::Tag18);
    let appraisal = appraise(&eddsa_token, &es256_key, &policy);
    let codes = issue_codes(&appraisal);
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(!appraisal.signature_valid);
    assert!(codes.contains(&"ALGORITHM_MISMATCH"), "codes: {codes:?}");
    // Claims are still reported for diagnostics, but unauthenticated.
    assert_eq!(appraisal.claims.iss, Some(claims.iss.clone()));

    // Protected header declares ES384 while the caller pins ES256.
    let wrong_alg_sign1 =
        es256_attester.sign_payload_with_wrong_alg(&claims.payload(), iana::Algorithm::ES384);
    let token = encode_sign1(wrong_alg_sign1, TokenTag::Bare);
    let appraisal = appraise(&token, &es256_key, &policy);
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(!appraisal.signature_valid);
    assert!(issue_codes(&appraisal).contains(&"ALGORITHM_MISMATCH"));

    // No protected alg header.
    let empty_protected = es256_attester.sign_payload_with_empty_protected(&claims.payload());
    let token = encode_sign1(empty_protected, TokenTag::Bare);
    let appraisal = appraise(&token, &es256_key, &policy);
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(!appraisal.signature_valid);
    assert!(issue_codes(&appraisal).contains(&"ALGORITHM_MISMATCH"));
    let issue = &appraisal.issues[0];
    assert!(issue.detail.contains("absent"), "detail: {}", issue.detail);

    // Conflicting unprotected alg header.
    let mut conflicting = es256_attester.sign_claims(&claims);
    conflicting.unprotected.alg = Some(coset::Algorithm::Assigned(iana::Algorithm::EdDSA));
    let token = encode_sign1(conflicting, TokenTag::Bare);
    let appraisal = appraise(&token, &es256_key, &policy);
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(!appraisal.signature_valid);
    assert!(issue_codes(&appraisal).contains(&"CONFLICTING_ALGORITHM"));
}

#[test]
fn malformed_or_incomplete_claims_rejected() {
    let (claims, attester) = standard_claims();
    let key = attester.trust_key();
    let policy = policy_for(&claims, NOW);
    let alg = attester.algorithm().cose_algorithm();

    // Duplicate known claim label 1.
    let CborValue::Map(mut entries) = claims.to_cbor() else {
        panic!("fixture claims must be a CBOR map");
    };
    entries.push((
        CborValue::Integer(1.into()),
        CborValue::Text("duplicate".into()),
    ));
    let payload = encode_cbor(&CborValue::Map(entries));
    let sign1 = attester.sign_payload(&payload, alg);
    let token = encode_sign1(sign1, TokenTag::Bare);
    let appraisal = appraise(&token, &key, &policy);
    assert!(
        appraisal.signature_valid,
        "signature over duplicate-key claims is still valid"
    );
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    let codes = issue_codes(&appraisal);
    assert!(codes.contains(&"MALFORMED_CLAIMS"), "codes: {codes:?}");
    assert!(appraisal.issues[0].detail.contains("duplicate"));
    assert_eq!(appraisal.claims, Claims::default());

    // subject_digest and report_data both present with different values.
    let CborValue::Map(mut entries) = claims.to_cbor() else {
        panic!("fixture claims must be a CBOR map");
    };
    entries.push((
        CborValue::Integer(1002.into()),
        CborValue::Bytes(vec![0xee; 48]),
    ));
    let payload = encode_cbor(&CborValue::Map(entries));
    let sign1 = attester.sign_payload(&payload, alg);
    let token = encode_sign1(sign1, TokenTag::Bare);
    let appraisal = appraise(&token, &key, &policy);
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    let codes = issue_codes(&appraisal);
    assert!(codes.contains(&"MALFORMED_CLAIMS"), "codes: {codes:?}");
    assert!(appraisal.issues[0].detail.contains("disagree"));

    // Missing nonce yields a specific NONCE_MISSING issue.
    let CborValue::Map(mut entries) = claims.to_cbor() else {
        panic!("fixture claims must be a CBOR map");
    };
    entries
        .retain(|(key, _)| !matches!(key, CborValue::Integer(number) if i128::from(*number) == 10));
    let payload = encode_cbor(&CborValue::Map(entries));
    assert!(parse_claims(&payload).unwrap().nonce.is_none());
    let sign1 = attester.sign_payload(&payload, alg);
    let token = encode_sign1(sign1, TokenTag::Bare);
    let appraisal = appraise(&token, &key, &policy);
    let codes = issue_codes(&appraisal);
    assert_eq!(appraisal.verdict, Verdict::Rejected);
    assert!(appraisal.signature_valid);
    assert!(!appraisal.nonce_matches);
    assert!(appraisal.measurement_matches);
    assert!(codes.contains(&"NONCE_MISSING"), "codes: {codes:?}");
}

#[test]
fn binding_export_offline_reappraisal_and_tamper_detection() {
    let (claims, attester) = standard_claims();
    let policy = policy_for(&claims, NOW).with_require_secure(true);
    let token = attester.sign_token(&claims, TokenTag::Tag61Tag18);
    let appraisal = appraise(&token, &attester.trust_key(), &policy);
    assert_eq!(appraisal.verdict, Verdict::Appraised);
    assert_eq!(appraisal.evaluated_at_unix_secs, NOW);
    assert_eq!(appraisal.clock_skew_secs, 0);
    assert!(appraisal.require_secure);

    let binding = export_binding(&appraisal, &token, &policy)
        .expect("approved appraisal exports self-contained binding");
    assert_eq!(binding.schema, BINDING_SCHEMA);
    assert_eq!(binding.evidence_sha256, sha256_hex(&token));
    assert_eq!(binding.evidence_format, EVIDENCE_FORMAT_COSE_SIGN1_CWT);
    assert_eq!(binding.evidence_base64, STANDARD.encode(&token));
    assert_eq!(binding.alg, AttestationAlgorithm::Es256);
    assert_eq!(
        binding.key_fingerprint,
        sha256_hex(&attester.public_key_bytes())
    );
    assert_eq!(binding.nonce, HexBytes(claims.nonce.clone()));
    assert_eq!(
        binding.subject_digest,
        HexBytes(claims.subject_digest.clone())
    );
    assert_eq!(binding.measurement, HexBytes(claims.measurement.clone()));
    assert_eq!(binding.expected_nonce, HexBytes(claims.nonce.clone()));
    assert_eq!(
        binding.expected_measurement,
        HexBytes(claims.measurement.clone())
    );
    assert_eq!(
        binding.expected_subject_digest,
        HexBytes(claims.subject_digest.clone())
    );
    assert!(binding.require_secure);
    assert_eq!(binding.clock_skew_secs, 0);
    assert_eq!(binding.evaluated_at_unix_secs, NOW);
    assert_eq!(binding.appraisal, appraisal);
    assert_eq!(
        binding.appraisal_digest,
        sha256_hex(appraisal.to_json().as_bytes())
    );
    assert_eq!(binding.appraisal_digest, appraisal.appraisal_digest());
    assert_eq!(binding.appraiser_version, APPRAISER_VERSION);
    assert!(binding.appraised.all_true());
    assert!(binding.appraised.signature_valid);
    assert!(binding.appraised.nonce_matches);
    assert!(binding.appraised.measurement_matches);
    assert!(binding.appraised.subject_digest_matches);
    assert!(binding.appraised.time_valid);
    assert!(binding.appraised.debug_disabled);

    // Offline verification needs no original token file, key file or policy:
    // the binding carries raw token bytes, embedded public key and policy.
    let recomputed = verify_binding(&binding).expect("binding verifies and re-appraises offline");
    assert_eq!(recomputed, appraisal);
    assert_eq!(binding.verify().unwrap(), appraisal);
    assert_eq!(binding.reappraise_at(NOW).unwrap(), appraisal);

    // Re-appraisal at a later time inside the validity window succeeds and
    // produces a new evaluation context/digest.
    let later = reappraise_binding(&binding, NOW + 30).unwrap();
    assert_eq!(later.verdict, Verdict::Appraised);
    assert_eq!(later.evaluated_at_unix_secs, NOW + 30);
    assert_ne!(later.appraisal_digest(), appraisal.appraisal_digest());
    assert!(later.time_valid);
    // After exp or before nbf, later re-appraisal rejects with the reason.
    let after_exp = reappraise_binding(&binding, NOW + 3600).unwrap_err();
    assert!(
        after_exp.to_string().contains("TOKEN_EXPIRED"),
        "error: {after_exp}"
    );
    let before_nbf = reappraise_binding(&binding, NOW - 61).unwrap_err();
    assert!(
        before_nbf.to_string().contains("TOKEN_NOT_YET_VALID"),
        "error: {before_nbf}"
    );

    // JSON roundtrip is deterministic and still verifies.
    let binding_json = binding.to_json();
    assert_eq!(binding_json, binding.to_json());
    let roundtrip: qat_attest::AttestationBinding = serde_json::from_str(&binding_json).unwrap();
    assert_eq!(roundtrip, binding);
    assert_eq!(verify_binding(&roundtrip).unwrap(), appraisal);
    let binding_value: serde_json::Value = serde_json::from_str(&binding_json).unwrap();
    assert_eq!(binding_value["schema"], BINDING_SCHEMA);
    assert_eq!(binding_value["evidence_format"], "cose-sign1-cwt");
    assert_eq!(binding_value["evidence_base64"], STANDARD.encode(&token));
    assert_eq!(binding_value["alg"], "es256");
    assert_eq!(binding_value["nonce"], hex::encode(&claims.nonce));
    assert_eq!(binding_value["expected_nonce"], hex::encode(&claims.nonce));
    assert_eq!(binding_value["evaluated_at_unix_secs"], NOW);
    assert_eq!(binding_value["appraisal"]["verdict"], "APPRAISED");
    assert_eq!(binding_value["appraisal"]["schema"], "qat-eat-appraisal/1");
    assert_eq!(binding_value["appraised"]["debug_disabled"], true);

    // Appraisal JSON roundtrip preserves the digest.
    let appraisal_json = appraisal.to_json();
    let parsed_appraisal: Appraisal = serde_json::from_str(&appraisal_json).unwrap();
    assert_eq!(
        parsed_appraisal.appraisal_digest(),
        appraisal.appraisal_digest()
    );
    assert_eq!(parsed_appraisal, appraisal);

    // Any modified binding field is detected.
    let mut tampered = binding.clone();
    tampered.schema.push_str("-tampered");
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.evidence_sha256 = "00".repeat(32);
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.evidence_format = "jwt-eat".into();
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    let mut altered_token = token.clone();
    altered_token[0] ^= 0xff;
    tampered.evidence_base64 = STANDARD.encode(&altered_token);
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.alg = AttestationAlgorithm::EdDsa;
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.key_fingerprint = "ff".repeat(32);
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.nonce = HexBytes(vec![0xaa; 32]);
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.subject_digest = HexBytes(vec![0xbb; 48]);
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.measurement = HexBytes(vec![0xcc; 32]);
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.expected_nonce = HexBytes(vec![0xaa; 32]);
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.expected_measurement = HexBytes(vec![0xcc; 32]);
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.expected_subject_digest = HexBytes(vec![0xbb; 48]);
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.require_secure = false;
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.clock_skew_secs = 5;
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.evaluated_at_unix_secs = NOW + 1;
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.appraisal_digest = "dd".repeat(32);
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.appraised.signature_valid = false;
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.appraised.debug_disabled = false;
    assert!(verify_binding(&tampered).is_err());
    let mut tampered = binding.clone();
    tampered.appraiser_version = "qat-attest/0.0.0".into();
    assert!(verify_binding(&tampered).is_err());

    // Modifying any field of the embedded appraisal is detected.
    let mut altered_appraisal = appraisal.clone();
    altered_appraisal.claims.measurement = Some(HexBytes(vec![0x99; 32]));
    let mut tampered = binding.clone();
    tampered.appraisal = altered_appraisal.clone();
    assert!(verify_binding(&tampered).is_err());
    let mut altered_appraisal = appraisal.clone();
    altered_appraisal.evidence_sha256 = "11".repeat(32);
    let mut tampered = binding.clone();
    tampered.appraisal = altered_appraisal.clone();
    assert!(verify_binding(&tampered).is_err());
    let mut altered_appraisal = appraisal.clone();
    altered_appraisal.evaluated_at_unix_secs = NOW + 1;
    let mut tampered = binding.clone();
    tampered.appraisal = altered_appraisal;
    assert!(verify_binding(&tampered).is_err());
    let mut altered_appraisal = appraisal.clone();
    altered_appraisal.verdict = Verdict::Rejected;
    let mut tampered = binding.clone();
    tampered.appraisal = altered_appraisal;
    assert!(verify_binding(&tampered).is_err());

    // REJECTED appraisals cannot be bound; mismatched policy/token inputs are
    // not exportable; an embedded rejected appraisal cannot verify.
    let mut reject_policy = policy_for(&claims, NOW);
    reject_policy.expected_nonce = vec![0x77; 32];
    let rejected = appraise(&token, &attester.trust_key(), &reject_policy);
    assert_eq!(rejected.verdict, Verdict::Rejected);
    assert!(export_binding(&rejected, &token, &reject_policy).is_err());
    assert!(export_binding(&appraisal, &token, &reject_policy).is_err());
    assert!(export_binding(&appraisal, &token, &policy_for(&claims, NOW)).is_err());
    let other_attester = SoftwareAttester::es256([0x99; 32]);
    let other_token = other_attester.sign_token(&claims, TokenTag::Bare);
    assert!(export_binding(&appraisal, &other_token, &policy).is_err());
    let mut rejected_embedded = binding.clone();
    rejected_embedded.appraisal = rejected;
    assert!(verify_binding(&rejected_embedded).is_err());

    // EdDSA binding carries the lowercase algorithm tag.
    let eddsa = SoftwareAttester::eddsa([0x71; 32]);
    let ed_token = eddsa.sign_token(&claims, TokenTag::Tag18);
    let ed_policy = policy_for(&claims, NOW);
    let ed_appraisal = appraise(&ed_token, &eddsa.trust_key(), &ed_policy);
    let ed_binding = export_binding(&ed_appraisal, &ed_token, &ed_policy).unwrap();
    assert_eq!(ed_binding.alg, AttestationAlgorithm::EdDsa);
    assert_eq!(
        serde_json::to_value(&ed_binding).unwrap()["alg"],
        serde_json::json!("eddsa")
    );
    assert_eq!(verify_binding(&ed_binding).unwrap(), ed_appraisal);
}

#[test]
fn trust_key_loading_canonicalization_and_invalid_inputs() {
    let attester = SoftwareAttester::es256([0x81; 32]);
    let public_key_hex = attester.public_key_hex();
    let public_key_bytes = attester.public_key_bytes();
    assert_eq!(public_key_bytes.len(), 65);
    assert_eq!(public_key_bytes[0], 0x04);

    let from_hex = TrustKey::from_hex(AttestationAlgorithm::Es256, &public_key_hex).unwrap();
    let from_prefixed =
        TrustKey::from_hex(AttestationAlgorithm::Es256, &format!("0x{public_key_hex}")).unwrap();
    assert_eq!(from_hex.fingerprint(), from_prefixed.fingerprint());
    assert_eq!(from_hex.public_key_hex(), public_key_hex);
    assert_eq!(from_hex.fingerprint(), sha256_hex(&public_key_bytes));
    assert_eq!(from_hex.algorithm(), AttestationAlgorithm::Es256);

    let temp = tempfile::tempdir().unwrap();
    let key_path = temp.path().join("trust-key.hex");
    std::fs::write(&key_path, format!("  {public_key_hex}\n")).unwrap();
    let from_file =
        TrustKey::from_hex_or_file(AttestationAlgorithm::Es256, key_path.to_str().unwrap())
            .unwrap();
    assert_eq!(from_file.fingerprint(), from_hex.fingerprint());

    // Raw 64-byte X||Y is canonicalized to the same 65-byte uncompressed point.
    let raw_xy = hex::encode(&public_key_bytes[1..]);
    assert_eq!(raw_xy.len(), 128);
    let from_raw = TrustKey::from_hex(AttestationAlgorithm::Es256, &raw_xy).unwrap();
    assert_eq!(from_raw.fingerprint(), from_hex.fingerprint());
    assert_eq!(from_raw.public_key_hex(), public_key_hex);

    let eddsa = SoftwareAttester::eddsa([0x82; 32]);
    let ed_key = TrustKey::from_hex(AttestationAlgorithm::EdDsa, &eddsa.public_key_hex()).unwrap();
    assert_eq!(ed_key.public_key_bytes().len(), 32);
    assert_eq!(ed_key.fingerprint(), sha256_hex(&eddsa.public_key_bytes()));
    assert_eq!(ed_key.algorithm(), AttestationAlgorithm::EdDsa);

    assert!(TrustKey::from_hex(AttestationAlgorithm::Es256, "").is_err());
    assert!(TrustKey::from_hex(AttestationAlgorithm::Es256, "not-hex").is_err());
    assert!(TrustKey::from_hex(AttestationAlgorithm::Es256, "00").is_err());
    assert!(TrustKey::from_hex(AttestationAlgorithm::EdDsa, "00").is_err());
    assert!(TrustKey::from_bytes(AttestationAlgorithm::EdDsa, &[0u8; 31]).is_err());
    assert!(TrustKey::from_hex_or_file(AttestationAlgorithm::Es256, "   ").is_err());
}
