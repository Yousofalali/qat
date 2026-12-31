//! Browser verifier ABI. The same Rust verifier is compiled to
//! `wasm32-unknown-unknown` with default features disabled (verification only)
//! and driven through four small exported functions:
//!
//! * `qat_passport_alloc(len) -> ptr`
//! * `qat_passport_dealloc(ptr, len)`
//! * `qat_passport_verify(ptr, len) -> ptr_to_u32le_len_prefixed_json`
//! * `qat_passport_result_free(ptr)`
//!
//! The request envelope is JSON:
//! `{ "presentation": <object>, "now_unix": <u64>, "expected_issuer_public_key": "...", "expected_root": "...", "expected_nonce": "..." }`.

use serde::Deserialize;
use serde_json::Value;

use crate::model::{VerifyOptions, VERIFY_REPORT_SCHEMA};
use crate::verify::{invalid_report, verify_document};

#[derive(Deserialize)]
struct VerifyEnvelope {
    #[serde(alias = "document", alias = "proof")]
    presentation: Value,
    #[serde(default)]
    now_unix: Option<u64>,
    #[serde(default)]
    expected_issuer_public_key: Option<String>,
    #[serde(default)]
    expected_root: Option<String>,
    #[serde(default)]
    expected_nonce: Option<String>,
    /// Optional 32-byte hex verifier randomness for Bulletproof batching in
    /// the portable WASM verifier. Browser/Node callers should always supply
    /// fresh random bytes; deterministic fallback is only for tests.
    #[serde(default)]
    rng_seed: Option<String>,
}

fn invalid_report_json(now_unix: u64, error: impl Into<String>) -> String {
    let report = invalid_report("unknown", now_unix, error);
    serde_json::to_string(&report).unwrap_or_else(|_| {
        format!(
            "{{\"schema\":\"{VERIFY_REPORT_SCHEMA}\",\"verdict\":\"invalid\",\"issuer_signature_valid\":false,\"merkle_inclusion_valid\":false,\"zk_range_proof_valid\":false,\"zero_knowledge\":false,\"disclosures_are_plaintext\":false,\"expired\":false,\"errors\":[\"report serialization failed\"]}}"
        )
    })
}

/// Verify a JSON envelope (see module docs) and return the JSON report.
pub fn verify_envelope_json(input: &str) -> String {
    let envelope: VerifyEnvelope = match serde_json::from_str(input) {
        Ok(envelope) => envelope,
        Err(error) => {
            return invalid_report_json(0, format!("invalid verification request JSON: {error}"))
        }
    };
    let now_unix = match envelope.now_unix {
        Some(now_unix) => now_unix,
        None => return invalid_report_json(0, "verification request requires integer now_unix"),
    };
    let rng_seed = match envelope.rng_seed {
        Some(seed) => match crate::util::parse_hex_exact::<32>(&seed, "rng_seed") {
            Ok(seed) => Some(seed),
            Err(error) => return invalid_report_json(now_unix, error.to_string()),
        },
        None => None,
    };
    let options = VerifyOptions {
        now_unix,
        expected_issuer_public_key: envelope.expected_issuer_public_key,
        expected_root: envelope.expected_root,
        expected_nonce: envelope.expected_nonce,
        rng_seed,
    };
    let report = verify_document(&envelope.presentation, &options);
    serde_json::to_string(&report).unwrap_or_else(|error| {
        invalid_report_json(now_unix, format!("report serialization failed: {error}"))
    })
}

#[cfg(target_arch = "wasm32")]
mod abi {
    use std::mem;

    use super::{invalid_report_json, verify_envelope_json};

    #[no_mangle]
    pub extern "C" fn qat_passport_alloc(len: usize) -> *mut u8 {
        if len == 0 {
            return std::ptr::null_mut();
        }
        let mut buffer = vec![0u8; len].into_boxed_slice();
        let pointer = buffer.as_mut_ptr();
        mem::forget(buffer);
        pointer
    }

    #[no_mangle]
    pub unsafe extern "C" fn qat_passport_dealloc(pointer: *mut u8, len: usize) {
        if pointer.is_null() || len == 0 {
            return;
        }
        let raw = std::ptr::slice_from_raw_parts_mut(pointer, len);
        drop(Box::from_raw(raw));
    }

    fn frame_json(result: String) -> *mut u8 {
        let bytes = result.into_bytes();
        let Ok(length) = u32::try_from(bytes.len()) else {
            return frame_json(invalid_report_json(0, "verification report is too large"));
        };
        let mut frame = Vec::with_capacity(4 + bytes.len());
        frame.extend_from_slice(&length.to_le_bytes());
        frame.extend_from_slice(&bytes);
        let mut boxed = frame.into_boxed_slice();
        let pointer = boxed.as_mut_ptr();
        mem::forget(boxed);
        pointer
    }

    /// Verify a UTF-8 JSON envelope. Input bytes remain owned by the caller.
    /// The returned buffer starts with a little-endian u32 JSON length and
    /// must be released with `qat_passport_result_free`.
    #[no_mangle]
    pub unsafe extern "C" fn qat_passport_verify(input: *const u8, len: usize) -> *mut u8 {
        if input.is_null() || len == 0 {
            return frame_json(verify_envelope_json(""));
        }
        let bytes = std::slice::from_raw_parts(input, len);
        match std::str::from_utf8(bytes) {
            Ok(text) => frame_json(verify_envelope_json(text)),
            Err(error) => frame_json(invalid_report_json(
                0,
                format!("verification request is not UTF-8: {error}"),
            )),
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn qat_passport_result_free(pointer: *mut u8) {
        if pointer.is_null() {
            return;
        }
        let length_bytes = std::slice::from_raw_parts(pointer, 4);
        let mut length_array = [0u8; 4];
        length_array.copy_from_slice(length_bytes);
        let length = u32::from_le_bytes(length_array) as usize;
        let raw = std::ptr::slice_from_raw_parts_mut(pointer, 4 + length);
        drop(Box::from_raw(raw));
    }
}
