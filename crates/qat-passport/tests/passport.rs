use qat_passport::model::{
    IssueSpec, OpeningsFile, PresentationRequest, VerifyOptions, VerifyReport,
};
use qat_passport::{
    issue_passport, prove_disclosure, prove_presentation, prove_range, public_key_from_seed,
    validate_openings, verify_document, verify_envelope_json, verify_json_str,
    verify_passport_self,
};
use serde_json::{json, Value};

const SEED_A: [u8; 32] = [7u8; 32];
const SEED_B: [u8; 32] = [9u8; 32];
const T0: u64 = 1_800_000_000;
const T_EXPIRED: u64 = T0 + 30 * 86_400;
const T_VALID: u64 = T0 + 100;

const PRIVATE_CLEARANCE_VALUE: u64 = 987_654_321;

fn spec_from_value(value: Value) -> IssueSpec {
    serde_json::from_value(value).expect("valid issue spec")
}

fn standard_spec() -> IssueSpec {
    spec_from_value(json!({
        "subject": "agent-demo-01",
        "issuer": "qat-demo-issuer",
        "expires_in_days": 30,
        "attributes": [
            {"path": "clearance", "kind": "numeric_private", "value": PRIVATE_CLEARANCE_VALUE, "bits": 32, "range": {"min": 900000000, "max": 999999999}},
            {"path": "residency_years", "value": 37, "range": {"min": 5, "max": 60}, "bits": 8},
            {"path": "jurisdiction", "kind": "public", "value": "JO"}
        ]
    }))
}

struct Setup {
    passport: qat_passport::Passport,
    openings: OpeningsFile,
    public_key: String,
}

fn setup() -> Setup {
    let output = issue_passport(&standard_spec(), &SEED_A, T0).expect("issue");
    Setup {
        passport: output.passport,
        openings: output.openings,
        public_key: output.public_key,
    }
}

fn assert_valid(report: &VerifyReport) {
    assert_eq!(
        report.verdict, "valid",
        "expected valid, errors: {:?}",
        report.errors
    );
}

fn assert_invalid(report: &VerifyReport) {
    assert_eq!(
        report.verdict, "invalid",
        "expected invalid, checks: {:?}",
        report.checks
    );
}

fn options(now: u64) -> VerifyOptions {
    VerifyOptions::at(now)
}

fn flip_hex(text: &str) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    assert!(!chars.is_empty());
    chars[0] = if chars[0] == '0' { '1' } else { '0' };
    chars.into_iter().collect()
}

fn has_key(value: &Value, key: &str) -> bool {
    match value {
        Value::Object(map) => map.contains_key(key) || map.values().any(|item| has_key(item, key)),
        Value::Array(items) => items.iter().any(|item| has_key(item, key)),
        _ => false,
    }
}

#[test]
fn issue_produces_signed_passport_and_private_openings() {
    let setup = setup();
    let passport = &setup.passport;
    assert_eq!(passport.schema, "qat-passport/2");
    assert_eq!(passport.version, 2);
    assert_eq!(passport.issuer.public_key, setup.public_key);
    assert_eq!(passport.issuer.id.as_deref(), Some("qat-demo-issuer"));
    assert_eq!(passport.subject.as_deref(), Some("agent-demo-01"));
    assert_eq!(passport.issuer_root.len(), 64);
    assert_eq!(passport.signature.len(), 128);
    assert_eq!(passport.attributes.len(), 3);
    let paths: Vec<&str> = passport
        .attributes
        .iter()
        .map(|attribute| attribute.path())
        .collect();
    assert_eq!(paths, vec!["clearance", "jurisdiction", "residency_years"]);
    assert_eq!(setup.openings.schema, "qat-passport.openings/1");
    assert_eq!(setup.openings.issuer_root, passport.issuer_root);
    assert_eq!(setup.openings.openings.len(), 2);
    assert_eq!(setup.openings.openings[0].path, "clearance");
    assert_eq!(setup.openings.openings[0].value, PRIVATE_CLEARANCE_VALUE);
    assert_eq!(setup.openings.openings[0].blinding.len(), 64);
    assert!(verify_passport_self(passport).is_ok());
    assert!(validate_openings(passport, &setup.openings).is_ok());

    let mut tampered = passport.clone();
    tampered.subject = Some("someone-else".to_string());
    assert!(
        verify_passport_self(&tampered).is_err(),
        "changing the subject must break the root/signature"
    );
    let mut tampered = passport.clone();
    tampered.issuer.public_key = hex::encode(public_key_from_seed(&SEED_B));
    assert!(verify_passport_self(&tampered).is_err());
}

#[test]
fn public_disclosure_verifies_without_passport_and_tampering_is_rejected() {
    let setup = setup();
    let disclosure = prove_disclosure(
        &setup.passport,
        None,
        &["jurisdiction".to_string()],
        Some("nonce-public".to_string()),
    )
    .expect("public disclosure needs no openings");
    let value = serde_json::to_value(&disclosure).unwrap();
    let text = serde_json::to_string(&value).unwrap();
    assert!(!has_key(&value, "attributes"));
    assert!(!has_key(&value, "openings"));
    assert!(!text.contains("agent-demo-01"));
    assert!(!text.contains("clearance"));

    let report = verify_json_str(&text, &options(T_VALID));
    assert_valid(&report);
    assert_eq!(report.mode, "disclosure");
    assert!(report.issuer_signature_valid);
    assert!(report.merkle_inclusion_valid);
    assert!(!report.zk_range_proof_valid);
    assert!(!report.zero_knowledge);
    assert!(report.disclosures_are_plaintext);
    assert!(!report.expired);
    assert_eq!(report.disclosure_count, 1);
    assert_eq!(report.range_count, 0);

    let mut wrong_nonce = options(T_VALID);
    wrong_nonce.expected_nonce = Some("other-nonce".to_string());
    let report = verify_document(&value, &wrong_nonce);
    assert_invalid(&report);
    assert_eq!(report.checks.expected_nonce_matches, Some(false));

    let mut pinned = options(T_VALID);
    pinned.expected_issuer_public_key = Some(setup.public_key.clone());
    pinned.expected_root = Some(setup.passport.issuer_root.clone());
    pinned.expected_nonce = Some("nonce-public".to_string());
    assert_valid(&verify_document(&value, &pinned));

    let mut tampered = value.clone();
    tampered["reveals"][0]["value"] = json!("US");
    let report = verify_document(&tampered, &options(T_VALID));
    assert_invalid(&report);
    assert!(!report.merkle_inclusion_valid);
    assert!(report.disclosures_are_plaintext);

    let mut tampered = value.clone();
    tampered["reveals"][0]["siblings"][0]["hash"] = json!(flip_hex(
        tampered["reveals"][0]["siblings"][0]["hash"]
            .as_str()
            .unwrap()
    ));
    let report = verify_document(&tampered, &options(T_VALID));
    assert_invalid(&report);
    assert!(!report.merkle_inclusion_valid);

    let mut tampered = value.clone();
    tampered["proof_path"] = json!("clearance");
    assert_invalid(&verify_document(&tampered, &options(T_VALID)));

    let mut tampered = value.clone();
    tampered["metadata"]["expires_at"] = json!(T_EXPIRED + 1);
    let report = verify_document(&tampered, &options(T_VALID));
    assert_invalid(&report);
    assert!(!report.checks.metadata_inclusion_valid);
    assert!(!report.merkle_inclusion_valid);

    let mut tampered = value.clone();
    tampered["issuer"] = json!(hex::encode(public_key_from_seed(&SEED_B)));
    let report = verify_document(&tampered, &options(T_VALID));
    assert_invalid(&report);
    assert!(!report.checks.metadata_binding_valid);
    assert!(!report.issuer_signature_valid);

    let mut wrong_key = options(T_VALID);
    wrong_key.expected_issuer_public_key = Some(hex::encode(public_key_from_seed(&SEED_B)));
    let report = verify_document(&value, &wrong_key);
    assert_invalid(&report);
    assert_eq!(report.checks.expected_issuer_matches, Some(false));
    assert!(report.issuer_signature_valid);
}

#[test]
fn numeric_private_disclosure_reveals_opening_and_rejects_tampering() {
    let setup = setup();
    let disclosure = prove_disclosure(
        &setup.passport,
        Some(&setup.openings),
        &["clearance".to_string()],
        Some("nonce-opening".to_string()),
    )
    .expect("numeric disclosure");
    let value = serde_json::to_value(&disclosure).unwrap();
    let reveal = &value["reveals"][0];
    assert_eq!(reveal["kind"], "numeric_private");
    assert_eq!(reveal["value"], PRIVATE_CLEARANCE_VALUE);
    assert_eq!(
        reveal["blinding"].as_str().unwrap(),
        setup.openings.openings[0].blinding
    );
    assert_eq!(
        reveal["commitment"].as_str().unwrap(),
        setup.openings.openings[0].commitment
    );

    let report = verify_document(&value, &options(T_VALID));
    assert_valid(&report);
    assert!(report.disclosures_are_plaintext);
    assert!(!report.zero_knowledge);
    assert!(!report.zk_range_proof_valid);

    let mut tampered = value.clone();
    tampered["reveals"][0]["value"] = json!(PRIVATE_CLEARANCE_VALUE + 1);
    assert_invalid(&verify_document(&tampered, &options(T_VALID)));

    let mut tampered = value.clone();
    tampered["reveals"][0]["blinding"] = json!(flip_hex(
        tampered["reveals"][0]["blinding"].as_str().unwrap()
    ));
    assert_invalid(&verify_document(&tampered, &options(T_VALID)));

    let mut tampered = value.clone();
    tampered["reveals"][0]["leaf_hash"] = json!(flip_hex(
        tampered["reveals"][0]["leaf_hash"].as_str().unwrap()
    ));
    assert_invalid(&verify_document(&tampered, &options(T_VALID)));

    let error = prove_disclosure(
        &setup.passport,
        None,
        &["clearance".to_string()],
        Some("no-opening".to_string()),
    );
    assert!(error.is_err());

    let mut bad_opening = setup.openings.clone();
    bad_opening.openings[0].value += 1;
    assert!(validate_openings(&setup.passport, &bad_opening).is_err());
    let mut bad_root = setup.openings.clone();
    bad_root.issuer_root = "00".repeat(32);
    assert!(validate_openings(&setup.passport, &bad_root).is_err());
}

#[test]
fn range_proof_is_real_zero_knowledge_and_hides_value_blinding_subject_and_other_claims() {
    let setup = setup();
    let proof = prove_range(
        &setup.passport,
        &setup.openings,
        "clearance",
        900_000_000,
        999_999_999,
    )
    .expect("range proof");
    let value = serde_json::to_value(&proof).unwrap();
    let text = serde_json::to_string_pretty(&value).unwrap();
    let blinding = &setup.openings.openings[0].blinding;

    assert_eq!(value["schema"], "qat-passport.range/1");
    assert_eq!(value["path"], "clearance");
    assert_eq!(value["min"], 900_000_000);
    assert_eq!(value["max"], 999_999_999);
    assert_eq!(value["bits"], 32);
    assert_ne!(value["proof_lower"], value["proof_upper"]);
    assert_eq!(value["proof_lower"].as_str().unwrap().len() % 64, 0);
    assert_eq!(value["proof_upper"].as_str().unwrap().len() % 64, 0);
    assert!(value["proof_lower"].as_str().unwrap().len() > 64);

    // Privacy scan over the complete serialized proof.
    assert!(!text.contains(&PRIVATE_CLEARANCE_VALUE.to_string()));
    assert!(!text.contains(blinding));
    assert!(!text.contains("agent-demo-01"));
    assert!(!text.contains("residency_years"));
    assert!(!text.contains("jurisdiction"));
    assert!(!text.contains("JO"));
    assert!(!has_key(&value, "value"));
    assert!(!has_key(&value, "blinding"));
    assert!(!has_key(&value, "openings"));
    assert!(!has_key(&value, "attributes"));
    assert!(text.contains("clearance"));
    assert!(text.contains(&setup.passport.issuer_root));

    let report = verify_json_str(&text, &options(T_VALID));
    assert_valid(&report);
    assert_eq!(report.mode, "zk_range");
    assert!(report.issuer_signature_valid);
    assert!(report.merkle_inclusion_valid);
    assert!(report.zk_range_proof_valid);
    assert!(report.zero_knowledge);
    assert!(!report.disclosures_are_plaintext);
    assert!(!report.expired);
    assert_eq!(report.range_count, 1);
    assert_eq!(report.disclosure_count, 0);
    assert_eq!(report.range_proofs.len(), 1);
    assert!(report.range_proofs[0].valid);
    assert!(report.range_proofs[0].proof_lower_valid);
    assert!(report.range_proofs[0].proof_upper_valid);
}

#[test]
fn range_tampering_negatives_are_all_rejected() {
    let setup = setup();
    let proof = prove_range(
        &setup.passport,
        &setup.openings,
        "clearance",
        900_000_000,
        999_999_999,
    )
    .unwrap();
    let value = serde_json::to_value(&proof).unwrap();
    assert_valid(&verify_document(&value, &options(T_VALID)));

    let mut tampered = value.clone();
    tampered["proof_lower"] = json!(flip_hex(tampered["proof_lower"].as_str().unwrap()));
    let report = verify_document(&tampered, &options(T_VALID));
    assert_invalid(&report);
    assert!(!report.zk_range_proof_valid);
    assert!(!report.zero_knowledge);
    assert!(!report.range_proofs[0].proof_lower_valid);
    assert!(report.range_proofs[0].proof_upper_valid);

    let mut tampered = value.clone();
    tampered["proof_upper"] = json!(flip_hex(tampered["proof_upper"].as_str().unwrap()));
    let report = verify_document(&tampered, &options(T_VALID));
    assert_invalid(&report);
    assert!(!report.zk_range_proof_valid);
    assert!(!report.range_proofs[0].proof_upper_valid);

    let mut tampered = value.clone();
    tampered["commitment"] = json!(flip_hex(tampered["commitment"].as_str().unwrap()));
    let report = verify_document(&tampered, &options(T_VALID));
    assert_invalid(&report);
    assert!(!report.zk_range_proof_valid);
    assert!(!report.merkle_inclusion_valid);

    let mut tampered = value.clone();
    tampered["path"] = json!("residency_years");
    let report = verify_document(&tampered, &options(T_VALID));
    assert_invalid(&report);
    assert!(!report.zk_range_proof_valid);
    assert!(!report.merkle_inclusion_valid);

    let mut tampered = value.clone();
    tampered["min"] = json!(900_000_001u64);
    let report = verify_document(&tampered, &options(T_VALID));
    assert_invalid(&report);
    assert!(!report.zk_range_proof_valid);
    assert!(report.range_proofs[0].merkle_inclusion_valid);

    let mut tampered = value.clone();
    tampered["max"] = json!(999_999_998u64);
    let report = verify_document(&tampered, &options(T_VALID));
    assert_invalid(&report);
    assert!(!report.zk_range_proof_valid);

    let mut tampered = value.clone();
    tampered["bits"] = json!(64);
    let report = verify_document(&tampered, &options(T_VALID));
    assert_invalid(&report);
    assert!(!report.zk_range_proof_valid);

    let mut tampered = value.clone();
    tampered["siblings"][0]["hash"] =
        json!(flip_hex(tampered["siblings"][0]["hash"].as_str().unwrap()));
    let report = verify_document(&tampered, &options(T_VALID));
    assert_invalid(&report);
    assert!(!report.merkle_inclusion_valid);
    assert!(
        report.range_proofs[0].proof_lower_valid && report.range_proofs[0].proof_upper_valid,
        "the Bulletproofs still verify against the original public statement"
    );
    assert!(
        !report.zk_range_proof_valid,
        "an un-included range item is not a valid range proof object"
    );
    assert!(
        !report.zero_knowledge,
        "Merkle failure must clear zero_knowledge"
    );

    let mut tampered = value.clone();
    tampered["expires_at"] = json!(T_EXPIRED + 1);
    let report = verify_document(&tampered, &options(T_VALID));
    assert_invalid(&report);
    assert!(!report.checks.metadata_binding_valid);

    let mut tampered = value.clone();
    tampered["metadata"]["expires_at"] = json!(T_EXPIRED + 1);
    let report = verify_document(&tampered, &options(T_VALID));
    assert_invalid(&report);
    assert!(!report.checks.metadata_inclusion_valid);

    let mut tampered = value.clone();
    tampered["proof_lower"] = json!("00");
    let report = verify_document(&tampered, &options(T_VALID));
    assert_invalid(&report);
    assert!(!report.zk_range_proof_valid);
}

#[test]
fn cross_passport_replay_is_rejected() {
    let setup = setup();
    let proof = prove_range(
        &setup.passport,
        &setup.openings,
        "clearance",
        900_000_000,
        999_999_999,
    )
    .unwrap();
    let value = serde_json::to_value(&proof).unwrap();

    // Passport B has a different subject and issuance time, hence a different
    // signed root. Move B's header (signature + metadata proof) onto A's range
    // proof item: B's signature and metadata are internally valid, but A's
    // commitment leaf/path do not belong to B's tree.
    let output_b = issue_passport(
        &spec_from_value(json!({
            "subject": "agent-demo-02",
            "issuer": "qat-demo-issuer",
            "expires_in_days": 30,
            "attributes": [
                {"path": "clearance", "kind": "numeric_private", "value": PRIVATE_CLEARANCE_VALUE, "bits": 32, "range": {"min": 900000000, "max": 999999999}},
                {"path": "residency_years", "value": 37, "range": {"min": 5, "max": 60}, "bits": 8},
                {"path": "jurisdiction", "kind": "public", "value": "JO"}
            ]
        })),
        &SEED_A,
        T0 + 1,
    )
    .unwrap();
    assert_ne!(output_b.passport.issuer_root, setup.passport.issuer_root);

    let mut replayed = value.clone();
    for field in ["issuer", "issuer_root", "signature", "expires_at"] {
        replayed[field] = json!(value_from_header_field(&output_b, field));
    }
    let header_b = make_header_from_passport(&output_b.passport, &output_b.openings);
    replayed["metadata"] = header_b["metadata"].clone();
    replayed["metadata_proof"] = header_b["metadata_proof"].clone();
    let report = verify_document(&replayed, &options(T_VALID));
    assert_invalid(&report);
    assert!(
        report.issuer_signature_valid,
        "B's header signature is valid for B's root"
    );
    assert!(
        !report.merkle_inclusion_valid,
        "A's commitment leaf is not in B's tree"
    );
    assert!(!report.zk_range_proof_valid);
    assert!(!report.zero_knowledge);

    let mut pinned = options(T_VALID);
    pinned.expected_root = Some(output_b.passport.issuer_root.clone());
    let report = verify_document(&value, &pinned);
    assert_invalid(&report);
    assert_eq!(report.checks.expected_root_matches, Some(false));
}

fn value_from_header_field(output: &qat_passport::IssueOutput, field: &str) -> Value {
    let passport = &output.passport;
    match field {
        "issuer" => json!(passport.issuer.public_key),
        "issuer_root" => json!(passport.issuer_root),
        "signature" => json!(passport.signature),
        "expires_at" => json!(passport.expires_at),
        _ => unreachable!(),
    }
}

fn make_header_from_passport(passport: &qat_passport::Passport, openings: &OpeningsFile) -> Value {
    let disclosure = prove_disclosure(
        passport,
        Some(openings),
        &["jurisdiction".to_string()],
        Some("header-b".to_string()),
    )
    .unwrap();
    let value = serde_json::to_value(disclosure).unwrap();
    json!({
        "metadata": value["metadata"],
        "metadata_proof": value["metadata_proof"]
    })
}

#[test]
fn range_boundaries_succeed_and_out_of_range_witnesses_fail() {
    let spec = spec_from_value(json!({
        "expires_in_days": 5,
        "attributes": [
            {"path": "low", "kind": "numeric_private", "value": 100, "bits": 8, "range": {"min": 100, "max": 110}},
            {"path": "high", "kind": "numeric_private", "value": 110, "bits": 8, "range": {"min": 100, "max": 110}},
            {"path": "outside_low", "kind": "numeric_private", "value": 99, "bits": 8, "range": {"min": 100, "max": 110}},
            {"path": "outside_high", "kind": "numeric_private", "value": 111, "bits": 8, "range": {"min": 100, "max": 110}}
        ]
    }));
    let output = issue_passport(&spec, &SEED_A, T0).unwrap();
    assert_eq!(output.passport.subject, None);
    assert_eq!(output.openings.openings.len(), 4);

    for path in ["low", "high"] {
        let proof = prove_range(&output.passport, &output.openings, path, 100, 110).unwrap();
        let value = serde_json::to_value(&proof).unwrap();
        let report = verify_document(&value, &options(T_VALID));
        assert_valid(&report);
        assert!(report.zero_knowledge);
    }

    // Subset predicates inside the issuer-allowed window work when satisfied.
    let proof = prove_range(&output.passport, &output.openings, "low", 100, 105).unwrap();
    assert_valid(&verify_document(
        &serde_json::to_value(proof).unwrap(),
        &options(T_VALID),
    ));
    let proof = prove_range(&output.passport, &output.openings, "high", 105, 110).unwrap();
    assert_valid(&verify_document(
        &serde_json::to_value(proof).unwrap(),
        &options(T_VALID),
    ));

    // Satisfaction failures and out-of-window requests are refused at prove time.
    assert!(prove_range(&output.passport, &output.openings, "outside_low", 100, 110).is_err());
    assert!(prove_range(&output.passport, &output.openings, "outside_high", 100, 110).is_err());
    assert!(prove_range(&output.passport, &output.openings, "low", 99, 110).is_err());
    assert!(prove_range(&output.passport, &output.openings, "low", 100, 111).is_err());
    assert!(prove_range(&output.passport, &output.openings, "low", 110, 100).is_err());
    assert!(prove_range(&output.passport, &output.openings, "high", 100, 109).is_err());
}

#[test]
fn expired_and_not_yet_valid_passports_are_rejected() {
    let setup = setup();
    let proof = prove_range(
        &setup.passport,
        &setup.openings,
        "clearance",
        900_000_000,
        999_999_999,
    )
    .unwrap();
    let value = serde_json::to_value(&proof).unwrap();

    assert_valid(&verify_document(&value, &options(T_VALID)));
    let last_valid = verify_document(&value, &options(T_EXPIRED - 1));
    assert_valid(&last_valid);
    assert!(!last_valid.expired);

    let expired = verify_document(&value, &options(T_EXPIRED));
    assert_invalid(&expired);
    assert!(expired.expired);
    assert!(!expired.checks.not_expired);
    assert!(!expired.zero_knowledge);
    assert!(expired.issuer_signature_valid);
    assert!(expired.zk_range_proof_valid);

    let early = verify_document(&value, &options(T0 - 1));
    assert_invalid(&early);
    assert!(!early.expired);
    assert!(!early.checks.issued_at_not_in_future);
    assert!(!early.zero_knowledge);
}

#[test]
fn combined_presentation_reports_plaintext_disclosures_and_zk_only_variant() {
    let setup = setup();
    let request: PresentationRequest = serde_json::from_value(json!({
        "disclose": ["jurisdiction"],
        "ranges": [
            {"path": "clearance", "min": 900000000, "max": 999999999},
            {"path": "residency_years", "min": 5, "max": 60}
        ]
    }))
    .unwrap();
    let presentation = prove_presentation(
        &setup.passport,
        Some(&setup.openings),
        &request,
        Some("nonce-combined".to_string()),
    )
    .unwrap();
    let value = serde_json::to_value(&presentation).unwrap();
    let text = serde_json::to_string(&value).unwrap();
    assert_eq!(value["schema"], "qat-passport.presentation/1");
    assert!(!text.contains(&PRIVATE_CLEARANCE_VALUE.to_string()));
    for opening in &setup.openings.openings {
        assert!(!text.contains(&opening.blinding));
    }
    assert!(!has_key(&value, "blinding"));
    assert_eq!(value["disclosures"][0]["value"], "JO");

    let report = verify_json_str(&text, &options(T_VALID));
    assert_valid(&report);
    assert_eq!(report.mode, "presentation");
    assert!(report.issuer_signature_valid);
    assert!(report.merkle_inclusion_valid);
    assert!(report.zk_range_proof_valid);
    assert!(!report.zero_knowledge);
    assert!(report.disclosures_are_plaintext);
    assert_eq!(report.disclosure_count, 1);
    assert_eq!(report.range_count, 2);
    assert!(report.range_proofs.iter().all(|item| item.valid));

    let mut tampered = value.clone();
    tampered["range_proofs"][1]["proof_upper"] = json!(flip_hex(
        tampered["range_proofs"][1]["proof_upper"].as_str().unwrap()
    ));
    let report = verify_document(&tampered, &options(T_VALID));
    assert_invalid(&report);
    assert!(!report.zk_range_proof_valid);
    assert!(report.disclosures_are_plaintext);

    // ZK-only combined presentation (two range proofs, no disclosures).
    let zk_request: PresentationRequest = serde_json::from_value(json!({
        "disclose": [],
        "ranges": [
            {"path": "clearance", "min": 900000000, "max": 999999999},
            {"path": "residency_years", "min": 5, "max": 60}
        ]
    }))
    .unwrap();
    let zk_presentation =
        prove_presentation(&setup.passport, Some(&setup.openings), &zk_request, None).unwrap();
    assert!(!zk_presentation.nonce.is_empty());
    let zk_value = serde_json::to_value(&zk_presentation).unwrap();
    let zk_report = verify_document(&zk_value, &options(T_VALID));
    assert_valid(&zk_report);
    assert_eq!(zk_report.mode, "presentation");
    assert!(zk_report.zero_knowledge);
    assert!(!zk_report.disclosures_are_plaintext);
    assert!(zk_report.zk_range_proof_valid);
    assert_eq!(zk_report.range_count, 2);
    assert_eq!(zk_report.disclosure_count, 0);

    // Duplicate and empty requests are refused.
    let duplicate: PresentationRequest = serde_json::from_value(json!({
        "disclose": ["clearance"],
        "ranges": [{"path": "clearance", "min": 900000000, "max": 999999999}]
    }))
    .unwrap();
    assert!(prove_presentation(&setup.passport, Some(&setup.openings), &duplicate, None).is_err());
    let empty = PresentationRequest::default();
    assert!(prove_presentation(&setup.passport, Some(&setup.openings), &empty, None).is_err());
}

#[test]
fn issuance_validation_rejects_bad_specs() {
    let check = |attributes: Value| -> bool {
        let spec = spec_from_value(json!({
            "expires_in_days": 30,
            "attributes": attributes
        }));
        issue_passport(&spec, &SEED_A, T0).is_err()
    };
    assert!(check(json!([
        {"path": "a", "kind": "numeric_private", "value": 10, "bits": 4, "range": {"min": 0, "max": 10}}
    ])));
    assert!(check(json!([
        {"path": "a", "kind": "numeric_private", "value": 300, "bits": 8, "range": {"min": 0, "max": 255}}
    ])));
    assert!(check(json!([
        {"path": "a", "kind": "numeric_private", "value": 5, "bits": 8, "range": {"min": 0, "max": 300}}
    ])));
    assert!(check(json!([
        {"path": "a", "kind": "numeric_private", "value": 5, "bits": 8, "range": {"min": 9, "max": 3}}
    ])));
    assert!(check(json!([
        {"path": "a", "kind": "public", "value": 1},
        {"path": "a", "kind": "public", "value": 2}
    ])));
    assert!(check(
        json!([{"path": "$metadata", "kind": "public", "value": "x"}])
    ));
    assert!(check(
        json!([{"path": "has space", "kind": "public", "value": "x"}])
    ));
    assert!(check(json!([
        {"path": "a", "kind": "public", "value": 1, "bits": 8}
    ])));
    assert!(check(json!([
        {"path": "a", "kind": "numeric_private", "value": "5", "bits": 8, "range": {"min": 0, "max": 255}}
    ])));

    let no_expiry = spec_from_value(json!({"attributes": []}));
    assert!(issue_passport(&no_expiry, &SEED_A, T0).is_err());
    let zero_days = spec_from_value(json!({"expires_in_days": 0, "attributes": []}));
    assert!(issue_passport(&zero_days, &SEED_A, T0).is_err());
    let absolute_expiry = spec_from_value(json!({
        "expires_at": T0 + 10,
        "attributes": [{"path": "public_claim", "kind": "public", "value": true}]
    }));
    let output = issue_passport(&absolute_expiry, &SEED_A, T0).unwrap();
    assert_eq!(output.passport.expires_at, T0 + 10);
}

#[test]
fn wasm_envelope_matches_native_verifier() {
    let setup = setup();
    let proof = prove_range(
        &setup.passport,
        &setup.openings,
        "clearance",
        900_000_000,
        999_999_999,
    )
    .unwrap();
    let value = serde_json::to_value(&proof).unwrap();

    let envelope = json!({
        "presentation": value,
        "now_unix": T_VALID,
        "expected_issuer_public_key": setup.public_key,
        "expected_root": setup.passport.issuer_root
    });
    let report: VerifyReport =
        serde_json::from_str(&verify_envelope_json(&envelope.to_string())).unwrap();
    assert_valid(&report);
    assert!(report.zero_knowledge);
    assert_eq!(report.checks.expected_issuer_matches, Some(true));
    assert_eq!(report.checks.expected_root_matches, Some(true));

    let mut tampered = value.clone();
    tampered["proof_upper"] = json!(flip_hex(tampered["proof_upper"].as_str().unwrap()));
    let envelope = json!({"presentation": tampered, "now_unix": T_VALID});
    let report: VerifyReport =
        serde_json::from_str(&verify_envelope_json(&envelope.to_string())).unwrap();
    assert_invalid(&report);
    assert!(!report.zk_range_proof_valid);

    let expired = json!({"presentation": value, "now_unix": T_EXPIRED});
    let report: VerifyReport =
        serde_json::from_str(&verify_envelope_json(&expired.to_string())).unwrap();
    assert_invalid(&report);
    assert!(report.expired);

    let missing_now = json!({"presentation": value});
    let report: VerifyReport =
        serde_json::from_str(&verify_envelope_json(&missing_now.to_string())).unwrap();
    assert_invalid(&report);
}

#[test]
fn canonical_json_is_sorted_compact_and_rejects_floats() {
    use qat_passport::util::canonical_json;
    let canonical =
        canonical_json(&json!({"b": 2, "a": [true, null, "x"], "c": {"z": 1, "y": -2}})).unwrap();
    assert_eq!(
        canonical,
        r#"{"a":[true,null,"x"],"b":2,"c":{"y":-2,"z":1}}"#
    );
    assert!(canonical_json(&json!({"x": 1.5})).is_err());
}
