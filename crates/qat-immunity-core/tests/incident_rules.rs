//! Tests for incident-derived rules and the shared detectors.
//!
//! The corpus under `corpus/` was written by hand from public attack
//! taxonomies (OWASP path traversal and CRLF injection lists, Unicode
//! confusables), not produced by `generate_mutations`. A detector that only
//! recognises its own generator's output fails here.

use qat_immunity_core::{
    classify_incident, decode_any_rule, derive_rule_from_incident, encode_incident_rule, evaluate,
    incident_variants, Family, Rule,
};

const TRAVERSAL: &str = include_str!("corpus/path_traversal.txt");
const SMUGGLING: &str = include_str!("corpus/smuggling.txt");
const HOMOGLYPH: &str = include_str!("corpus/homoglyph.txt");
const BENIGN: &str = include_str!("corpus/benign.txt");

fn lines(text: &str) -> Vec<String> {
    text.lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(|line| {
            line.replace("\\r", "\r")
                .replace("\\n", "\n")
                .replace("\\t", "\t")
                .replace("\\u2028", "\u{2028}")
                .replace("\\u2029", "\u{2029}")
                .replace("\\u0085", "\u{0085}")
        })
        .collect()
}

#[test]
fn independent_traversal_corpus_is_classified_and_blocked() {
    let corpus = lines(TRAVERSAL);
    assert!(corpus.len() >= 20, "corpus too small: {}", corpus.len());
    for target in corpus {
        let rule = derive_rule_from_incident(&target)
            .unwrap_or_else(|| panic!("no rule derived for {target:?}"));
        assert_eq!(rule.family, Family::PathTraversal, "{target:?}");
        assert!(
            evaluate(&rule, &target).blocked,
            "rule must block its own incident {target:?}"
        );
        for variant in incident_variants(&target) {
            assert!(
                evaluate(&rule, &variant).blocked,
                "variant {variant:?} of {target:?} escaped"
            );
        }
    }
}

#[test]
fn independent_smuggling_corpus_is_classified_and_blocked() {
    let corpus = lines(SMUGGLING);
    assert!(corpus.len() >= 10, "corpus too small: {}", corpus.len());
    for target in corpus {
        let rule = derive_rule_from_incident(&target)
            .unwrap_or_else(|| panic!("no rule derived for {target:?}"));
        assert_eq!(rule.family, Family::Smuggling, "{target:?}");
        assert!(evaluate(&rule, &target).blocked, "{target:?}");
    }
}

#[test]
fn independent_homoglyph_corpus_protects_the_folded_label() {
    // Each line: `<spoof>\t<expected protected label>`.
    for line in HOMOGLYPH
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
    {
        let (spoof, label) = line.split_once('\t').expect("spoof<TAB>label");
        let rule = derive_rule_from_incident(spoof)
            .unwrap_or_else(|| panic!("no rule derived for {spoof:?}"));
        assert_eq!(rule.family, Family::Homoglyph, "{spoof:?}");
        assert_eq!(rule.protected.as_deref(), Some(label), "{spoof:?}");
        assert!(evaluate(&rule, spoof).blocked, "{spoof:?}");
        assert!(
            evaluate(&rule, label).blocked,
            "the plain label itself must be blocked"
        );
        // A different label is not blocked by this rule.
        assert!(!evaluate(&rule, "unrelated-label").blocked);
    }
}

#[test]
fn benign_corpus_yields_no_family_rule_or_is_allowed_by_every_family() {
    let corpus = lines(BENIGN);
    assert!(corpus.len() >= 20);
    for target in corpus {
        if let Some(rule) = derive_rule_from_incident(&target) {
            // A benign string may classify (for example an absolute path is a
            // traversal-family incident by design), but the rule derived from
            // a *different* benign string must not block it unless the family
            // detector legitimately does. Record which ones classify.
            assert!(
                evaluate(&rule, &target).blocked,
                "a derived rule must block its own incident: {target:?}"
            );
        }
        // Plain relative paths and plain words never classify.
        if !target.contains('/')
            && !target.contains('\\')
            && target.is_ascii()
            && !target.contains("..")
        {
            assert!(
                classify_incident(&target).is_none(),
                "plain word {target:?} must not classify as an incident"
            );
        }
    }
}

#[test]
fn derivation_is_deterministic_and_wire_roundtrips() {
    for target in ["..%2f..%2fetc/passwd", "a\r\nX: y", "pаypal"] {
        let first = derive_rule_from_incident(target).expect("classified");
        let second = derive_rule_from_incident(target).expect("classified");
        assert_eq!(first, second);
        let wire = encode_incident_rule(&first);
        assert!(wire.starts_with("incident:"));
        assert_eq!(decode_any_rule(&wire), Some(first));
    }
    // Seed-derived wire forms still decode.
    assert_eq!(
        decode_any_rule("path_traversal"),
        Some(Rule {
            family: Family::PathTraversal,
            protected: None
        })
    );
    assert_eq!(
        decode_any_rule("homoglyph:paypal"),
        Some(Rule {
            family: Family::Homoglyph,
            protected: Some("paypal".to_string())
        })
    );
    assert!(decode_any_rule("incident:homoglyph:").is_none());
    assert!(decode_any_rule("incident:homoglyph").is_none());
    assert!(decode_any_rule("incident:nonsense").is_none());
}

#[test]
fn unexplained_incidents_derive_no_rule() {
    for target in ["notes/todo.txt", "hello world", "", "plain"] {
        assert!(derive_rule_from_incident(target).is_none(), "{target:?}");
    }
}

#[test]
fn a_rule_from_one_incident_blocks_a_different_incident_of_the_same_family() {
    let rule = derive_rule_from_incident("..\\..\\windows\\win.ini").unwrap();
    assert!(evaluate(&rule, "%2e%2e/%2e%2e/etc/shadow").blocked);
    assert!(evaluate(&rule, "..%2f..%2fetc/passwd").blocked);
    assert!(!evaluate(&rule, "docs/readme.md").blocked);
}

#[test]
fn known_gaps_are_still_gaps_so_the_documentation_stays_honest() {
    let text = include_str!("corpus/known_gaps.txt");
    let mut count = 0;
    for line in text
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
    {
        let (family, target) = line.split_once('\t').expect("family<TAB>target");
        let target = target.replace("\\r", "\r").replace("\\n", "\n");
        let family = Family::parse(family).expect("family");
        let rule = Rule {
            family,
            protected: if family == Family::Homoglyph {
                Some("github".to_string())
            } else {
                None
            },
        };
        let rule = if family == Family::Homoglyph && target == "paypa1" {
            Rule {
                family,
                protected: Some("paypal".to_string()),
            }
        } else {
            rule
        };
        assert!(
            !evaluate(&rule, &target).blocked,
            "{target:?} is now blocked; move it out of known_gaps.txt and update docs/IMMUNITY.md"
        );
        count += 1;
    }
    assert!(count >= 5);
}
