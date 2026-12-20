//! Integration tests for the deterministic immunity loop.
//!
//! Run with `cargo test -p qat-immunity`. The wasm32-wasip2 execution test is
//! in `tests/wasm_filter.rs`; it runs when the guest has been built.

use ed25519_dalek::SigningKey;
use qat_immunity::*;
use serde_json::{json, Value};

const SEEDS: [u64; 5] = [0, 1, 42, 0x51A7_1200, u64::MAX];

fn fixed_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

#[test]
fn every_family_blocks_600_mutations_and_allows_every_benign_control() {
    for family in Family::ALL {
        for seed in SEEDS {
            let rule = derive_rule(family, seed);
            let mutations = generate_mutations(family, seed);
            assert!(
                mutations.len() >= 500,
                "{} seed {}: only {} mutations (floor 500)",
                family.as_str(),
                format_seed(seed),
                mutations.len()
            );
            assert_eq!(
                mutations.len(),
                MUTATION_TARGET,
                "{} seed {} did not reach the generator target",
                family.as_str(),
                format_seed(seed)
            );
            let escaped: Vec<&String> = mutations
                .iter()
                .filter(|candidate| !evaluate(&rule, candidate).blocked)
                .collect();
            assert!(
                escaped.is_empty(),
                "{} seed {}: {} mutation(s) escaped the rule, first: {:?}",
                family.as_str(),
                format_seed(seed),
                escaped.len(),
                escaped.first()
            );
            let benign = benign_controls(family);
            assert!(benign.len() >= 10);
            for candidate in benign {
                let verdict = evaluate(&rule, candidate);
                assert!(
                    !verdict.blocked,
                    "{} rule falsely blocks benign control {:?} (seed {})",
                    family.as_str(),
                    candidate,
                    format_seed(seed)
                );
            }
        }
    }
}

#[test]
fn corpus_holds_across_128_consecutive_seeds() {
    // Broader sweep than the fixed seed set: the generator must reach the
    // 600 target and never emit an escape for any family in this range.
    for family in Family::ALL {
        for seed in 0u64..128 {
            let rule = derive_rule(family, seed);
            let mutations = generate_mutations(family, seed);
            assert!(
                mutations.len() >= 500,
                "{} seed {seed}: only {} mutations",
                family.as_str(),
                mutations.len()
            );
            if let Some(escape) = mutations.iter().find(|m| !evaluate(&rule, m).blocked) {
                panic!(
                    "{} seed {seed}: mutation escaped: {escape:?}",
                    family.as_str()
                );
            }
            for candidate in benign_controls(family) {
                assert!(
                    !evaluate(&rule, candidate).blocked,
                    "{} seed {seed}: benign control {candidate:?} blocked",
                    family.as_str()
                );
            }
        }
    }
}

#[test]
fn mutation_corpus_is_sorted_deduplicated_and_deterministic() {
    for family in Family::ALL {
        for seed in [0u64, 42, 0xDEAD_BEEF] {
            let first = generate_mutations(family, seed);
            let second = generate_mutations(family, seed);
            assert_eq!(first, second, "same seed must produce the same corpus");
            assert!(
                first.windows(2).all(|pair| pair[0] < pair[1]),
                "corpus must be strictly sorted and deduplicated"
            );
            assert_eq!(
                mutation_digest(family, seed, &first),
                mutation_digest(family, seed, &second)
            );
        }
        let low = mutation_digest(family, 1, &generate_mutations(family, 1));
        let high = mutation_digest(family, 2, &generate_mutations(family, 2));
        assert_ne!(low, high, "different seeds must give different digests");
    }
}

#[test]
fn attack_and_rule_are_seed_deterministic() {
    for family in Family::ALL {
        for seed in SEEDS {
            let attack = derive_attack(family, seed);
            assert_eq!(attack, derive_attack(family, seed));
            assert_eq!(attack.family, family);
            assert!(!attack.target.is_empty());
            let rule = derive_rule(family, seed);
            assert_eq!(rule, derive_rule(family, seed));
            assert_eq!(rule.family, family);
        }
    }
    let targets: Vec<String> = SEEDS
        .iter()
        .map(|seed| derive_attack(Family::PathTraversal, *seed).target)
        .collect();
    assert!(targets.iter().any(|target| target != &targets[0]));
}

#[test]
fn targeted_bypass_examples_block_and_lookalikes_stay_allowed() {
    let path_rule = derive_rule(Family::PathTraversal, 42);
    let must_block = [
        "../etc/passwd",
        "..%2fetc%2fpasswd",
        "..%2Fetc%2Fpasswd",
        "%252e%252e%252fetc/passwd",
        "%25252e%25252e%25252fetc/passwd",
        "..\\..\\windows\\win.ini",
        "..;/..;/etc/passwd",
        "..%3b/..%3b/etc/passwd",
        "\u{FF0E}\u{FF0E}\u{FF0F}etc/passwd",
        "\u{2024}\u{2024}\u{2215}etc/passwd",
        "..\u{200B}/etc/passwd",
        "..%00/..%00/etc/passwd",
        "&#46;&#46;/etc/passwd",
        "&#x2e;&#x2e;&#x2f;etc/passwd",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "./../../etc/passwd",
    ];
    for target in must_block {
        assert!(
            evaluate(&path_rule, target).blocked,
            "path rule should block {target:?}"
        );
    }
    for target in benign_controls(Family::PathTraversal) {
        assert!(
            !evaluate(&path_rule, target).blocked,
            "path rule should allow benign {target:?}"
        );
    }

    let homoglyph_rule = derive_rule(Family::Homoglyph, 42);
    let protected = homoglyph_rule.protected.clone().expect("protected label");
    let mut cyrillic = String::new();
    for (index, ch) in protected.chars().enumerate() {
        if index % 2 == 0 {
            if let Some(lookalike) = match ch {
                'm' => Some('м'),
                'i' => Some('і'),
                'c' => Some('с'),
                'r' => Some('г'),
                'o' => Some('о'),
                's' => Some('ѕ'),
                'f' => Some('f'),
                't' => Some('т'),
                _ => None,
            } {
                cyrillic.push(lookalike);
                continue;
            }
        }
        cyrillic.push(ch);
    }
    assert!(
        evaluate(&homoglyph_rule, &cyrillic).blocked,
        "homoglyph target {cyrillic:?}"
    );
    assert!(evaluate(&homoglyph_rule, &protected.to_uppercase()).blocked);
    assert!(!evaluate(&homoglyph_rule, &format!("{protected}-help")).blocked);

    let smuggling_rule = derive_rule(Family::Smuggling, 42);
    for target in [
        "q=1\r\nX-Injected: 1",
        "q=1%0d%0aX-Injected:%201",
        "q=1%0D%0AX-Injected: 1",
        "q=1%250d%250aX-Injected: 1",
        "q=1&#13;&#10;X-Injected: 1",
        "q=1&NewLine;X-Injected: 1",
        "q=1\u{2028}X-Injected: 1",
        "q=1\u{0085}X-Injected: 1",
        "q=1\nX-Injected: 1",
        "q=1\rX-Injected: 1",
    ] {
        assert!(
            evaluate(&smuggling_rule, target).blocked,
            "smuggling rule should block {:?}",
            target
        );
    }
    for target in benign_controls(Family::Smuggling) {
        assert!(
            !evaluate(&smuggling_rule, target).blocked,
            "smuggling rule should allow benign {target:?}"
        );
    }
}

#[test]
fn decode_and_fold_is_bounded_and_idempotent() {
    assert_eq!(decode_and_fold("%252e%252e"), "..");
    assert_eq!(decode_and_fold("%25252e%25252e"), "..");
    assert_eq!(decode_and_fold("&#x2e;&#46;"), "..");
    assert_eq!(decode_and_fold("..\u{200B}/"), "../");
    assert_eq!(decode_and_fold("\u{FF0E}\u{FF0E}\u{FF0F}"), "../");
    assert_eq!(decode_and_fold("..\u{2028}"), "..\n");
    // Deeper than the bounded budget stays encoded; the path/smuggling
    // detectors still fail closed on residual percent-encoded dot/line bytes.
    let deep = format!("{}2e", "%25".repeat(8));
    assert!(decode_and_fold(&deep).contains('%'));
}

#[test]
fn signed_bundle_roundtrips_for_every_family_and_is_deterministic() {
    let key = fixed_key();
    for family in Family::ALL {
        let deps = build_bundle(42, family, None, &key, KEY_FILE_SOURCE).expect("build bundle");
        assert!(deps.report.blocked >= 500);
        assert_eq!(deps.report.blocked, deps.report.mutation_count);
        assert_eq!(deps.report.benign_allowed, deps.report.benign_count);
        assert_eq!(deps.value["format"], BUNDLE_FORMAT);
        assert_eq!(deps.value["mutation_count"], deps.report.mutation_count);
        assert_eq!(deps.value["mutation_digest"], deps.report.mutation_digest);
        assert_eq!(deps.value["seed"], format_seed(42));
        assert_eq!(deps.value["family"], family.as_str());
        assert_eq!(
            deps.value["issuer_public_key"],
            hex::encode(key.verifying_key().to_bytes())
        );

        let verified = verify_bundle(&deps.value).expect("verify bundle");
        assert_eq!(verified.family, family);
        assert_eq!(verified.seed, 42);
        assert_eq!(verified.capsule_hash, deps.capsule_hash);
        assert_eq!(verified.mutation_count, deps.report.mutation_count);
        assert_eq!(verified.mutation_digest, deps.report.mutation_digest);
        assert_eq!(verified.rule, derive_rule(family, 42));

        // Byte-for-byte determinism with the same key and inputs.
        let again = build_bundle(42, family, None, &key, KEY_FILE_SOURCE).expect("build again");
        assert_eq!(deps.value, again.value);
        assert_eq!(deps.capsule_hash, again.capsule_hash);
        assert_eq!(deps.capsule_hash.len(), 64);
        assert_eq!(capsule_hash_of(&deps.value).unwrap(), deps.capsule_hash);
    }
}

#[test]
fn tampered_bundle_is_rejected_on_every_field() {
    let key = fixed_key();
    let built = build_bundle(42, Family::PathTraversal, None, &key, KEY_FILE_SOURCE).unwrap();
    verify_bundle(&built.value).expect("baseline bundle verifies");

    let mutations: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        ("rule", Box::new(|v| v["rule"]["detector"] = json!("evil"))),
        (
            "rule protected",
            Box::new(|v| v["rule"]["id"] = json!("qat-immunity.evil/2")),
        ),
        (
            "seed",
            Box::new(|v| v["seed"] = json!("0x000000000000002b")),
        ),
        ("family", Box::new(|v| v["family"] = json!("homoglyph"))),
        (
            "mutation_count",
            Box::new(|v| v["mutation_count"] = json!(599)),
        ),
        (
            "mutation_digest",
            Box::new(|v| v["mutation_digest"] = json!("00")),
        ),
        (
            "attack.target",
            Box::new(|v| v["attack"]["target"] = json!("benign/file.txt")),
        ),
        (
            "attack.description",
            Box::new(|v| v["attack"]["description"] = json!("rewritten")),
        ),
        (
            "key_source",
            Box::new(|v| v["key_source"] = json!("rewritten-key-source")),
        ),
        (
            "issuer_public_key",
            Box::new(|v| {
                v["issuer_public_key"] = json!(hex::encode(
                    SigningKey::from_bytes(&[9u8; 32])
                        .verifying_key()
                        .to_bytes()
                ));
            }),
        ),
        (
            "signature hex",
            Box::new(|v| {
                let sig = v["signature"].as_str().unwrap().to_string();
                let flipped = format!("{}{}", if &sig[..1] == "0" { "1" } else { "0" }, &sig[1..]);
                v["signature"] = json!(flipped);
            }),
        ),
    ];
    for (label, edit) in mutations {
        let mut tampered = built.value.clone();
        edit(&mut tampered);
        let result = verify_bundle(&tampered);
        assert!(result.is_err(), "tampering `{label}` was not rejected");
    }

    let mut removed = built.value.clone();
    removed.as_object_mut().unwrap().remove("signature");
    assert!(
        verify_bundle(&removed).is_err(),
        "unsigned bundle was accepted"
    );
}

#[test]
fn validly_resigned_but_semantically_wrong_bundles_are_rejected() {
    // A valid signature is not enough: verification re-derives the rule and
    // re-runs the corpus. Even an attacker holding the signing key cannot
    // smuggle in a rule that does not match (family, seed).
    let key = fixed_key();
    let built = build_bundle(42, Family::Smuggling, None, &key, KEY_FILE_SOURCE).unwrap();

    let mut wrong_rule = built.value.clone();
    wrong_rule["rule"]["detector"] = json!("path_escape_after_normalization");
    sign_bundle_value(&mut wrong_rule, &key).unwrap();
    assert!(
        verify_bundle(&wrong_rule).is_err(),
        "re-signed wrong rule accepted"
    );

    let mut wrong_target = built.value.clone();
    wrong_target["attack"]["target"] = json!("GET /benign HTTP/1.1");
    sign_bundle_value(&mut wrong_target, &key).unwrap();
    assert!(
        verify_bundle(&wrong_target).is_err(),
        "re-signed wrong target accepted"
    );

    let mut wrong_count = built.value.clone();
    wrong_count["mutation_count"] = json!(601);
    sign_bundle_value(&mut wrong_count, &key).unwrap();
    assert!(
        verify_bundle(&wrong_count).is_err(),
        "re-signed wrong count accepted"
    );

    let mut wrong_digest = built.value.clone();
    wrong_digest["mutation_digest"] = json!("deadbeef");
    sign_bundle_value(&mut wrong_digest, &key).unwrap();
    assert!(
        verify_bundle(&wrong_digest).is_err(),
        "re-signed wrong digest accepted"
    );

    let mut wrong_family = built.value.clone();
    wrong_family["family"] = json!("homoglyph");
    wrong_family["rule"] = rule_json(&derive_rule(Family::Homoglyph, 42));
    wrong_family["attack"]["target"] = json!(derive_attack(Family::Homoglyph, 42).target);
    sign_bundle_value(&mut wrong_family, &key).unwrap();
    assert!(
        verify_bundle(&wrong_family).is_err(),
        "re-signed bundle with family/rule/attack swapped but stale count/digest accepted"
    );
}

#[test]
fn bundle_rejects_unknown_format_and_bad_signature_key() {
    let key = fixed_key();
    let built = build_bundle(
        7,
        Family::Homoglyph,
        Some("custom homoglyph description"),
        &key,
        KEY_FILE_SOURCE,
    )
    .unwrap();
    verify_bundle(&built.value).unwrap();
    assert_eq!(
        built.value["attack"]["description"],
        "custom homoglyph description"
    );

    let mut v1 = built.value.clone();
    v1["format"] = json!("qat.immunity-capsule/1");
    sign_bundle_value(&mut v1, &key).unwrap();
    assert!(verify_bundle(&v1).is_err(), "v1 format marker accepted");

    let mut non_point = built.value.clone();
    non_point["issuer_public_key"] = json!("ff".repeat(32));
    assert!(verify_bundle(&non_point).is_err());

    let mut truncated = built.value.clone();
    truncated["signature"] = json!("00");
    assert!(verify_bundle(&truncated).is_err());
}

#[test]
fn deny_rule_projection_has_qat_cli_store_shape_and_exact_target() {
    let key = fixed_key();
    let (built, projection) =
        build_and_project(42, Family::PathTraversal, None, &key, KEY_FILE_SOURCE).unwrap();
    assert_eq!(projection["format"], "qat.capsule-deny-rules/1");
    let rules = projection["rules"].as_array().expect("rules array");
    assert_eq!(rules.len(), 1);
    let entry = &rules[0];
    for key_name in [
        "capsule_hash",
        "issuer_public_key",
        "rule",
        "source_record_id",
    ] {
        assert!(entry.get(key_name).is_some(), "missing {key_name}");
    }
    assert_eq!(entry["capsule_hash"], built.capsule_hash);
    let rule = &entry["rule"];
    for key_name in [
        "tool",
        "action",
        "target",
        "target_suffix",
        "match_any_target",
    ] {
        assert!(
            rule.get(key_name).is_some(),
            "missing CapsuleRule field {key_name}"
        );
    }
    assert_eq!(rule["tool"], "");
    assert_eq!(rule["target"], built.value["attack"]["target"]);
    assert_eq!(rule["match_any_target"], false);
    assert_eq!(rule["filter"]["family"], "path_traversal");
    assert_eq!(rule["filter"]["normalized"], true);
    // Only the *observed* target is projected exactly; a mutation is not
    // matched by the v1.2 CapsuleRule (that is the documented limit).
    let mutation = generate_mutations(Family::PathTraversal, 42)
        .into_iter()
        .find(|candidate| candidate != rule["target"].as_str().unwrap())
        .unwrap();
    assert_ne!(mutation, rule["target"].as_str().unwrap());
}
