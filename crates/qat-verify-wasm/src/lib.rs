//! # qat-verify-wasm — client-side Sijill `.qat-proof` verification
//!
//! An independent, dependency-light re-implementation of the verification
//! subset of `qat-ledger` that compiles to `wasm32-wasip1` and runs in the
//! browser (see `docs/verify.html`). It verifies a signed Sijill bundle
//! (`qat-sijill/1`) entirely from the JSON document:
//!
//! * canonical JSON preimages (compact, keys sorted at every level);
//! * per-record BLAKE3 content id / `blake3` field and SHA-256 digest;
//! * per-record Ed25519 signatures via `verify_strict`;
//! * contiguous sequence numbers, the `prev_hash` chain from the genesis hash,
//!   non-decreasing timestamps, unique ids and the embedded ledger key;
//! * the node parent DAG and edge endpoints (earlier nodes / earlier nodes);
//! * the `snapshot.nodes` / `snapshot.edges` mirrors, `head`, `as_of_us`;
//! * the bundle BLAKE3 `bundle_hash` and Ed25519 bundle signature.
//!
//! It performs **no** SQLite / ledger-database work, needs no `QAT_HOME`, no
//! private key and no network. A self-consistent bundle is not a full pass.
//! `ok` is true only when the caller pins the ledger key and that pin matches.
//!
//! The JSON report (schema [`REPORT_SCHEMA`]) carries a top-level verdict,
//! bundle-level checks, the exact `qat-ledger` diagnostics, and one row per
//! record with the individual digest / signature / chain / DAG checks, tamper
//! flags and recomputed hashes.
//!
//! ```
//! use qat_verify_wasm::inspect_json;
//!
//! let report = inspect_json("{ this is not a proof }");
//! assert!(!report.ok);
//! assert_eq!(report.verdict, "error");
//! assert!(report.error.unwrap().contains("cannot parse sijill proof JSON"));
//! ```
//!
//! The crate is also usable natively:
//!
//! ```
//! use qat_verify_wasm::{canonical_json, record_preimage, SijillBundle};
//! let value = serde_json::json!({"b": 1, "a": {"y": 2, "x": 3}});
//! assert_eq!(canonical_json(&value), r#"{"a":{"x":3,"y":2},"b":1}"#);
//! let _ = (SijillBundle::from_json, record_preimage);
//! ```

#![forbid(unsafe_code)]

pub mod canonical;
pub mod model;
pub mod report;
pub mod verify;

pub use canonical::{
    blake3_digest_of, blake3_hex_of, canonical_json, is_hash_hex, record_preimage, sha256_hex_of,
    verify_signature,
};
pub use model::{
    EvidenceClass, LedgerEdge, LedgerNode, LedgerRecord, NodeKind, SijillBundle, Snapshot,
    BODY_VERSION, GENESIS_HASH, SIJILL_FORMAT,
};
pub use report::{
    Check, RecordChecks, RecordReport, SnapshotSummary, VerifyReport, REPORT_SCHEMA, VERDICT_ERROR,
    VERDICT_INVALID, VERDICT_UNPINNED, VERDICT_VALID, VERIFIER,
};
pub use verify::{
    analyze_bundle, analyze_bundle_with_pin, inspect_json, inspect_json_with_public_key,
    verify_bundle, VerifyError,
};
