//! `qat-exec` — a capability-safe WebAssembly execution kernel.
//!
//! An untrusted core Wasm module (WASI preview1) runs in a Wasmtime sandbox
//! with **no ambient authority**: no preopened directories, no inherited
//! environment or arguments, no host stdio, no sockets. The only non-WASI
//! imports are the QAT-gated capabilities `qat:cap.constant` and
//! `qat:cap.now`. Each host call verifies a valid, unexpired Ed25519 decision
//! certificate (pinned issuer key, signature, validity window, action scope,
//! and a request hash binding module SHA-256 + action + argument) before it
//! computes or returns anything.
//!
//! # Certificate in one paragraph
//!
//! A [`DecisionCertificate`] is JSON with `version`, `cert_id`,
//! `request_hash`, `allowed_actions`, `not_before_us`, `expires_at_us`,
//! `issuer_public_key` and `signature`. The signature covers
//! `b"qat-exec.decision.v1\0"` followed by the canonical JSON of every field
//! except `signature`. `request_hash` is
//! `BLAKE3(b"qat-exec.capability-request.v1\0" || {"action":...,"arg":...,"module_sha256":...})`.
//! The trust anchor (issuer public key) is supplied out of band — a
//! certificate is *not* trusted merely because it names a key. See
//! [`cert`] for the exact canonical encodings and [`gate`] for the checks.
//!
//! # Guest ABI
//!
//! * A WASI command module exports `_start() -> ()`; a `proc_exit(code)` becomes
//!   [`RunOutcome::Exit`].
//! * Otherwise the module may export `run() -> i64`; its return value becomes
//!   [`RunOutcome::Return`].
//!
//! Guest imports:
//!
//! * `wasi_snapshot_preview1.*` — linked to an **empty** WASI context.
//! * `qat:cap.constant() -> i32` — returns `0x5154` when authorized.
//! * `qat:cap.now() -> i64` — returns the run-start Unix time in seconds when
//!   authorized.
//!
//! A denied call returns a negative [`DenyCode`] to the guest and is recorded
//! in [`ExecReport::capabilities`]; it is not a trap.
//!
//! # Example
//!
//! ```
//! use qat_exec::{
//!     capability_request_hash, execute_at, DecisionCertificate, ExecLimits, RunOutcome,
//! };
//! use ed25519_dalek::SigningKey;
//!
//! let key = SigningKey::from_bytes(&[7u8; 32]);
//! let wasm = br#"(module
//!   (import "qat:cap" "constant" (func $cap (result i32)))
//!   (func (export "run") (result i64) (i64.extend_i32_s (call $cap))))"#;
//! let now_us = 1_800_000_000_000_000i64;
//! let hash = capability_request_hash(&qat_exec::module_sha256_hex(wasm), "constant", 0).unwrap();
//! let cert = DecisionCertificate::sign(
//!     &key, "demo", hash, vec!["constant".into()], now_us - 1, now_us + 60_000_000,
//! ).unwrap();
//! let cert_json = serde_json::to_vec(&cert).unwrap();
//! let issuer = hex::encode(key.verifying_key().to_bytes());
//! let report = execute_at(wasm, Some(&cert_json), Some(&issuer), now_us, &ExecLimits::default()).unwrap();
//! assert_eq!(report.outcome, RunOutcome::Return { result: 0x5154 });
//! ```
//!
//! *Honest scope:* this is a Wasm sandbox inside the host process, not an OS
//! sandbox. See `docs/EXEC.md` in the repository for the threat model and
//! limits.

#![forbid(unsafe_code)]

pub mod cert;
pub mod error;
pub mod gate;
pub mod runtime;

pub use cert::{
    capability_request_hash, module_sha256_hex, parse_signing_key_hex, parse_verifying_key_hex,
    DecisionCertificate, CERT_VERSION,
};
pub use error::{ExecError, ExecResult};
pub use gate::{CapabilityGate, DenyCode};
pub use runtime::{
    execute, execute_at, now_unix_us, CapabilityEvent, ExecLimits, ExecReport, RunOutcome,
    ACTION_CONSTANT, ACTION_NOW, CAP_CONSTANT, MAX_CAPABILITY_EVENTS,
};
