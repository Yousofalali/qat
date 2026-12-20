//! # qat-immunity — self-healing WASI immunity loop (v2.0.0 P1)
//!
//! ```text
//! seed / attack description
//!         │
//!         ▼
//!   derive attack vector ──► derive deterministic filter rule
//!         │                          │
//!         ▼                          ▼
//!   600 deterministic mutations ──► evaluate on host (all must BLOCK)
//!                                     │  benign controls (all must ALLOW)
//!                                     ▼
//!                          Ed25519-sign canonical bundle
//!                                     │
//!                                     ▼
//!                   dist/immunity-<id>.capsule.json
//!                   dist/immunity-<id>.deny-rules.json (exact-target projection)
//!                                     │
//!                                     ▼
//!          wasm32-wasip2 guest (qat:immunity/filter) re-evaluates the
//!          *same* corpus under Wasmtime with fuel metering and an empty linker
//! ```
//!
//! The detection logic is shared source (`qat-immunity-core`) compiled into
//! both the native host and the `#![no_std]` wasm guest. Verification is
//! re-executed on apply: [`verify_bundle`] re-derives the rule, regenerates
//! the mutation corpus, checks the digest and re-evaluates every candidate.
//!
//! Honest limits are documented in `docs/IMMUNITY.md` at the repository root.

#![forbid(unsafe_op_in_unsafe_fn)]

pub mod bundle;
pub mod incident;
pub mod wasm;

pub use qat_immunity_core::{
    benign_controls, decode_and_fold, derive_attack, derive_rule, evaluate, generate_mutations,
    Attack, Family, Rule, Verdict, IMMUNITY_VERSION, MAX_DECODE_PASSES, MUTATION_TARGET,
};

pub use bundle::{
    benign_digest, build_and_project, build_bundle, capsule_hash_of, demo_signing_key,
    deny_rules_store, format_seed, load_signing_key, mutation_digest, parse_seed, rule_json,
    sign_bundle_value, verify_bundle, verify_bundle_file, BuiltBundle, LoopReport, VerifiedBundle,
    BUNDLE_FORMAT, BUNDLE_VERSION, DEMO_KEY_SOURCE, KEY_FILE_SOURCE, MIN_MUTATION_COUNT,
};

pub use wasm::{
    default_guest_wasm, guest_wasm_candidates, stage_guest_wasm, verify_with_wasm, HostState,
    WasmEvidence, WasmFilter, WasmVerdict, DEFAULT_FUEL, MAX_INPUT_BYTES, MAX_MEMORY_BYTES,
    MAX_TABLE_ELEMENTS,
};

pub use qat_immunity_core::{
    classify_incident, decode_any_rule, derive_rule_from_incident, encode_incident_rule,
    incident_variants, INCIDENT_RULE_PREFIX,
};

pub use incident::{
    learn_from_incident, load_pinned_incident_bundle, verify_incident_bundle, VerifiedIncident,
    INCIDENT_BUNDLE_FORMAT, INCIDENT_BUNDLE_VERSION,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_and_guest_wit_are_byte_identical() {
        let host = include_str!("../wit/filter.wit");
        let guest = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("guest/wit/filter.wit"),
        )
        .expect("guest wit/filter.wit");
        assert_eq!(host, guest, "host and guest WIT drifted");
        assert!(host.contains("world filter"));
        assert!(host.contains("export evaluate: func(input: string, rule: string) -> string;"));
    }

    #[test]
    fn rule_wire_roundtrip() {
        for family in Family::ALL {
            let rule = derive_rule(family, 42);
            let encoded = rule.encode();
            let decoded = Rule::decode(&encoded).expect("decode");
            assert_eq!(decoded, rule);
        }
        assert!(Rule::decode("homoglyph:").is_none());
        assert!(Rule::decode("nonsense").is_none());
    }

    #[test]
    fn seed_parsing_accepts_decimal_and_hex() {
        assert_eq!(parse_seed("42").unwrap(), 42);
        assert_eq!(parse_seed("0x2a").unwrap(), 42);
        assert_eq!(parse_seed("0X51A71200").unwrap(), 0x51A7_1200);
        assert!(parse_seed("not-a-seed").is_err());
        assert!(parse_seed("0x").is_err());
    }

    #[test]
    fn family_parsing_variants() {
        assert_eq!(Family::parse("path-traversal"), Some(Family::PathTraversal));
        assert_eq!(Family::parse("Homoglyph"), Some(Family::Homoglyph));
        assert_eq!(Family::parse("crlf"), Some(Family::Smuggling));
        assert_eq!(Family::parse("quantum"), None);
    }
}
